//! `tessera doctor`: whether this machine can run the harness, and what to do where it cannot.
//!
//! Every other command finds a missing prerequisite when it trips over it, one at a time. This
//! one asks for all of them and prints a line each. It changes nothing on the machine, with one
//! exception that has to be asked for: `--load` puts the eBPF programs into the kernel and takes
//! them out again, which is the only way to learn whether this kernel's verifier accepts them.

use std::{fmt::Write as _, io::Write, path::Path, time::Duration};

use anyhow::bail;
use tessera_agent::{RunId, TOOL_PATH, TOOL_PROGRAMS};
use tessera_enforcer::{Check, EbpfConfig, EbpfEnforcer, Hook, Status, User, prerequisites};

use crate::{
    cli::DoctorArguments,
    config::{Config, load_policy},
    setup::{Model, tool_user},
};

/// How long a model server may take to say which models it has.
const PATIENCE: Duration = Duration::from_secs(10);

/// Runs the checks and writes a line for each to `out`.
///
/// Fails, after everything is written, if a check failed. A warning is not a failure.
pub(crate) fn doctor(arguments: &DoctorArguments, mut out: impl Write) -> anyhow::Result<()> {
    let mut checks = prerequisites();
    let user = tool_user(arguments.tool_user, arguments.root_tools);
    checks.push(privileges(&user));
    checks.push(tool_programs(TOOL_PATH));
    if arguments.load {
        checks.push(load(user.ok().flatten()));
    }
    if let Some(path) = &arguments.config {
        checks.extend(configuration(path, arguments));
    }

    for check in &checks {
        writeln!(out, "{}", line(check))?;
    }
    if !arguments.load {
        writeln!(
            out,
            "note      the programs were not loaded. Whether this kernel's verifier accepts them \
             shows with: sudo tessera doctor --load"
        )?;
    }
    if arguments.config.is_none() {
        writeln!(
            out,
            "note      no configuration was named. Its policy and its model are checked with: \
             --config FILE"
        )?;
    }

    let count = |status| checks.iter().filter(|check| check.status == status).count();
    let (warnings, failed) = (count(Status::Warning), count(Status::Failed));
    writeln!(
        out,
        "\n{} checks: {} ok, {warnings} with a warning, {failed} failed",
        checks.len(),
        count(Status::Ok)
    )?;
    if failed > 0 {
        bail!("{failed} of {} checks failed", checks.len());
    }
    Ok(())
}

/// One check as a line, and what to do about it on a second one.
fn line(check: &Check) -> String {
    let mark = match check.status {
        Status::Ok => "ok",
        Status::Warning => "warning",
        Status::Failed => "FAILED",
    };
    let mut text = format!("{mark:<9} {:<14} {}", check.name, check.detail);
    if let Some(fix) = &check.fix {
        write!(text, "\n{:<25}fix: {fix}", "").ok();
    }
    text
}

/// Who the harness is, and who its tools would be.
fn privileges(user: &anyhow::Result<Option<User>>) -> Check {
    const NAME: &str = "privileges";
    match user {
        Ok(Some(user)) => Check::ok(
            NAME,
            format!("root; tools run as {}:{}", user.uid(), user.gid()),
        ),
        Ok(None) => Check::warning(
            NAME,
            "not root: only the configurations without the kernel side can run",
            "run `tessera` with sudo: loading eBPF programs and making cgroups need root",
        ),
        Err(error) => Check::failed(
            NAME,
            format!("{error:#}"),
            "run `sudo tessera` as an ordinary user, or pass --tool-user UID:GID",
        ),
    }
}

/// Whether the programs the tools start are where tool processes look for them.
fn tool_programs(path: &str) -> Check {
    const NAME: &str = "tool programs";
    let found = |program: &&str| {
        path.split(':')
            .any(|dir| Path::new(dir).join(program).is_file())
    };
    let missing: Vec<&str> = TOOL_PROGRAMS
        .into_iter()
        .filter(|program| !found(program))
        .collect();
    if missing.is_empty() {
        Check::ok(NAME, format!("{} in {path}", TOOL_PROGRAMS.join(", ")))
    } else {
        Check::failed(
            NAME,
            format!("{} not in {path}", missing.join(", ")),
            "install them: a tool process looks for programs in those directories only",
        )
    }
}

/// Loads the programs as a run would, with nothing for them to judge, and removes them.
fn load(user: Option<User>) -> Check {
    const NAME: &str = "loading";
    if !User::harness_is_root() {
        return Check::failed(
            NAME,
            "the programs were not loaded: that needs root",
            "sudo tessera doctor --load",
        );
    }
    // Audit mode and no tool call: the programs are attached and return at their first check
    // for every process on the machine.
    let config = EbpfConfig::new(RunId::new().as_str(), user);
    match EbpfEnforcer::start(&config) {
        Ok(enforcer) => {
            drop(enforcer);
            Check::ok(
                NAME,
                format!(
                    "the verifier accepted all {} programs and they attached; removed again",
                    Hook::ALL.len()
                ),
            )
        }
        Err(error) => Check::failed(
            NAME,
            format!("{:#}", anyhow::Error::from(error)),
            "the reason is above. If the verifier refused a program, this kernel is not \
             supported as it is",
        ),
    }
}

/// What a configuration file names: its policy, and its model.
fn configuration(path: &Path, arguments: &DoctorArguments) -> Vec<Check> {
    match Config::load(path) {
        Ok(config) => vec![policy(&config), model(&config, arguments)],
        Err(error) => vec![Check::failed(
            "configuration",
            format!("{error:#}"),
            "correct the file, or name another with --config",
        )],
    }
}

fn policy(config: &Config) -> Check {
    const NAME: &str = "policy";
    let Some(path) = &config.policy else {
        return Check::warning(
            NAME,
            "the configuration names no policy file",
            "set `policy` in the configuration, or pass --policy to `exec` and `run`",
        );
    };
    match load_policy(path) {
        // Written on purpose or by mistake, it is the one grant that makes the rest of the
        // policy, and the kernel side with it, decide nothing about files.
        Ok((_, grants))
            if grants
                .iter()
                .any(|grant| grant.resource.to_string() == "/**") =>
        {
            Check::warning(
                NAME,
                format!("{}: a grant on /** covers every file", path.display()),
                "grant the directories the tools need, by name",
            )
        }
        Ok((workspace, grants)) => Check::ok(
            NAME,
            format!(
                "{}: workspace {}, {} grants",
                path.display(),
                workspace.as_path().display(),
                grants.len()
            ),
        ),
        Err(error) => Check::failed(
            NAME,
            format!("{error:#}"),
            "correct the policy file; the workspace it names must exist",
        ),
    }
}

/// Whether the model of the configuration can answer: a recording must be readable, a server
/// must be there and take the key.
fn model(config: &Config, arguments: &DoctorArguments) -> Check {
    const NAME: &str = "model";
    const FIX: &str = "start the model server (docs/prerequisites.md, step 3), or correct \
                       `base_url` and `api_key_env` under [model]";
    let server = config.model.provider.is_a_server()
        || arguments.base_url.is_some()
        || arguments.model.is_some();
    if !server {
        let Some(recording) = config.model.replay.clone() else {
            return Check::warning(
                NAME,
                "the configuration names no model",
                "name a recording or a server under [model], or pass --replay to `exec` and `run`",
            );
        };
        return match Model::Replay(recording.clone()).provider() {
            Ok(_) => Check::ok(NAME, format!("the recording {}", recording.display())),
            Err(error) => Check::failed(
                NAME,
                format!("{error:#}"),
                "name a recording that exists under [model]",
            ),
        };
    }

    let chosen = Model::live(
        arguments.base_url.clone(),
        arguments.model.clone(),
        &config.model,
    );
    let chosen = match chosen {
        Ok(chosen) => chosen,
        Err(error) => return Check::failed(NAME, format!("{error:#}"), FIX),
    };
    let Some((base_url, name)) = chosen.server() else {
        return Check::failed(NAME, "a recording where a server was asked for", FIX);
    };
    let name = name.to_owned();
    match offered(&chosen) {
        Ok(models) if models.contains(&name) => {
            Check::ok(NAME, format!("{base_url} offers `{name}`"))
        }
        Ok(models) => {
            let some: Vec<&str> = models.iter().take(5).map(String::as_str).collect();
            Check::warning(
                NAME,
                format!(
                    "{base_url} answers, but does not list `{name}`. It lists: {}",
                    some.join(", ")
                ),
                "nothing, if the server answers under any name, as `llama-server` does; else \
                 set `model` under [model] to a name it lists",
            )
        }
        Err(error) => Check::failed(NAME, format!("{error:#}"), FIX),
    }
}

/// The names of the models a server says it has.
fn offered(model: &Model) -> anyhow::Result<Vec<String>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(model.offered(PATIENCE))
}

#[cfg(test)]
mod tests {
    use std::{fs, io::Read as _, net::TcpListener, thread};

    use anyhow::anyhow;

    use super::*;

    fn arguments(config: Option<&Path>, base_url: Option<String>) -> DoctorArguments {
        DoctorArguments {
            config: config.map(Path::to_path_buf),
            base_url,
            model: None,
            load: false,
            tool_user: None,
            root_tools: false,
        }
    }

    /// A directory with a workspace, a policy, a recording, and the configuration `text`.
    fn configured(text: &str) -> (tempfile::TempDir, DoctorArguments) {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("workspace")).unwrap();
        fs::write(
            dir.path().join("policy.toml"),
            "workspace = \"workspace\"\n",
        )
        .unwrap();
        fs::write(dir.path().join("task.jsonl"), "").unwrap();
        let config = dir.path().join("tessera.toml");
        fs::write(&config, text).unwrap();
        let arguments = arguments(Some(&config), None);
        (dir, arguments)
    }

    fn checked(arguments: &DoctorArguments) -> Vec<Check> {
        configuration(arguments.config.as_deref().unwrap(), arguments)
    }

    /// A server on this machine that answers one request with `body`.
    fn serve_once(body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            // A request without a body ends with an empty line.
            let mut received = Vec::new();
            while !received.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                if stream.read(&mut byte).unwrap() == 0 {
                    break;
                }
                received.push(byte[0]);
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: \
                 {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
        });
        format!("http://{address}/v1")
    }

    #[test]
    fn a_check_is_one_aligned_line_and_its_fix_a_second() {
        assert_eq!(
            line(&Check::ok("kernel", "7.3.4")),
            "ok        kernel         7.3.4"
        );
        assert_eq!(
            line(&Check::failed("BPF LSM", "not active", "add it")),
            "FAILED    BPF LSM        not active\n                         fix: add it"
        );
        assert!(line(&Check::warning("model", "odd", "look")).starts_with("warning   model "));
    }

    #[test]
    fn privileges_say_who_tools_run_as_or_why_nobody_can() {
        let root = privileges(&Ok(Some(User::new(1000, 1000))));
        assert_eq!(
            (root.status, root.detail.as_str()),
            (Status::Ok, "root; tools run as 1000:1000")
        );
        assert_eq!(privileges(&Ok(None)).status, Status::Warning);
        let unknown = privileges(&Err(anyhow!("started as root, but not through sudo")));
        assert_eq!(unknown.status, Status::Failed);
        assert!(unknown.detail.contains("not through sudo"));
    }

    #[test]
    fn a_program_no_tool_process_would_find_is_named() {
        let dir = tempfile::tempdir().unwrap();
        let (first, second) = (dir.path().join("a"), dir.path().join("b"));
        fs::create_dir(&first).unwrap();
        fs::create_dir(&second).unwrap();
        for program in ["cat", "dd"] {
            fs::write(first.join(program), "").unwrap();
        }
        fs::write(second.join("sh"), "").unwrap();
        let path = format!("{}:{}", first.display(), second.display());

        let check = tool_programs(&path);
        assert_eq!(check.status, Status::Failed);
        assert_eq!(check.detail, format!("curl not in {path}"));

        fs::write(second.join("curl"), "").unwrap();
        assert_eq!(tool_programs(&path).status, Status::Ok);
    }

    #[test]
    fn a_configuration_with_a_policy_and_a_recording_passes() {
        let (_dir, arguments) = configured(
            "policy = \"policy.toml\"\n[model]\nprovider = \"replay\"\nreplay = \"task.jsonl\"\n",
        );
        let checks = checked(&arguments);
        let names: Vec<&str> = checks.iter().map(|check| check.name).collect();
        assert_eq!(names, ["policy", "model"]);
        for check in &checks {
            assert_eq!(check.status, Status::Ok, "{check:?}");
        }
        assert!(
            checks[0].detail.ends_with("workspace, 0 grants"),
            "{checks:?}"
        );
    }

    #[test]
    fn a_policy_that_grants_every_file_is_worth_a_warning() {
        let (dir, arguments) = configured(
            "policy = \"policy.toml\"\n[model]\nprovider = \"replay\"\nreplay = \"task.jsonl\"\n",
        );
        let policy = "workspace = \"workspace\"\n[[grant]]\npath = \"/**\"\nrights = [\"read\"]\n";
        fs::write(dir.path().join("policy.toml"), policy).unwrap();

        let checks = checked(&arguments);

        assert_eq!(checks[0].status, Status::Warning, "{checks:?}");
        assert!(checks[0].detail.contains("covers every file"), "{checks:?}");
    }

    #[test]
    fn what_a_configuration_names_and_is_not_there_fails() {
        let (_dir, arguments) = configured(
            "policy = \"other.toml\"\n[model]\nprovider = \"replay\"\nreplay = \"lost.jsonl\"\n",
        );
        let checks = checked(&arguments);
        assert_eq!(checks[0].status, Status::Failed);
        assert!(checks[0].detail.contains("could not read the policy file"));
        assert_eq!(checks[1].status, Status::Failed);
        assert!(checks[1].detail.contains("lost.jsonl"), "{checks:?}");

        // A file that is no configuration is one failure, not two.
        let (_dir, arguments) = configured("no_such_key = 1\n");
        let checks = checked(&arguments);
        assert_eq!(checks.len(), 1);
        assert_eq!(
            (checks[0].name, checks[0].status),
            ("configuration", Status::Failed)
        );

        // An empty one names nothing: worth saying, and nothing is wrong.
        let (_dir, arguments) = configured("");
        let statuses: Vec<Status> = checked(&arguments).iter().map(|c| c.status).collect();
        assert_eq!(statuses, [Status::Warning, Status::Warning]);
    }

    #[test]
    fn a_model_server_is_asked_what_it_offers() {
        let text = "[model]\nprovider = \"openai-compat\"\nmodel = \"qwen\"\n";
        let (_dir, mut arguments) = configured(text);

        arguments.base_url = Some(serve_once(r#"{"data": [{"id": "qwen"}]}"#));
        let check = &checked(&arguments)[1];
        assert_eq!(check.status, Status::Ok, "{check:?}");
        assert!(check.detail.ends_with("/v1 offers `qwen`"), "{check:?}");

        arguments.base_url = Some(serve_once(r#"{"data": [{"id": "llama"}, {"id": "phi"}]}"#));
        let check = &checked(&arguments)[1];
        assert_eq!(check.status, Status::Warning, "{check:?}");
        assert!(check.detail.ends_with("It lists: llama, phi"), "{check:?}");

        // Bound and dropped: the port exists and nothing listens on it.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        arguments.base_url = Some(format!("http://{address}/v1"));
        let check = &checked(&arguments)[1];
        assert_eq!(check.status, Status::Failed, "{check:?}");
        assert!(check.detail.contains("no answer from"), "{check:?}");
    }

    #[test]
    fn the_anthropic_api_is_asked_which_models_the_key_may_use() {
        // The key is whatever a variable holds that is set on every machine: the stand-in
        // server does not look at it.
        let text = "[model]\nprovider = \"anthropic\"\nmodel = \"claude-opus-5-5\"\n\
                    api_key_env = \"PATH\"\n";
        let (_dir, mut arguments) = configured(text);

        let listed = r#"{"data": [{"id": "claude-opus-5-5"}], "has_more": false}"#;
        arguments.base_url = Some(serve_once(listed));
        let check = &checked(&arguments)[1];
        assert_eq!(check.status, Status::Ok, "{check:?}");
        assert!(
            check.detail.ends_with("/v1 offers `claude-opus-5-5`"),
            "{check:?}"
        );
    }

    #[test]
    fn without_its_key_the_anthropic_api_is_not_asked() {
        let text = "[model]\nprovider = \"anthropic\"\nmodel = \"claude-opus-5-5\"\n\
                    api_key_env = \"TESSERA_TEST_NO_SUCH_KEY\"\n";
        let (_dir, arguments) = configured(text);
        let check = &checked(&arguments)[1];
        assert_eq!(check.status, Status::Failed);
        assert!(
            check.detail.contains("$TESSERA_TEST_NO_SUCH_KEY"),
            "{check:?}"
        );
    }

    #[test]
    fn a_key_that_is_not_in_the_environment_fails_before_anything_is_sent() {
        let text = "[model]\nprovider = \"openai-compat\"\nbase_url = \"http://192.0.2.1/v1\"\n\
                    model = \"m\"\napi_key_env = \"TESSERA_TEST_NO_SUCH_KEY\"\n";
        let (_dir, arguments) = configured(text);
        let check = &checked(&arguments)[1];
        assert_eq!(check.status, Status::Failed);
        assert!(
            check.detail.contains("$TESSERA_TEST_NO_SUCH_KEY"),
            "{check:?}"
        );
    }

    #[test]
    fn the_whole_command_prints_every_check_and_counts_them() {
        let (_dir, arguments) = configured(
            "policy = \"policy.toml\"\n[model]\nprovider = \"replay\"\nreplay = \"task.jsonl\"\n",
        );
        let mut out = Vec::new();
        // Whether it passes depends on the machine the tests run on. What it prints does not.
        let _passed = doctor(&arguments, &mut out).is_ok();
        let out = String::from_utf8(out).unwrap();
        for name in [
            "kernel",
            "BPF LSM",
            "cgroups",
            "privileges",
            "tool programs",
            "policy",
        ] {
            assert!(out.contains(&format!(" {name} ")), "{name} in {out}");
        }
        assert!(
            out.contains("note      the programs were not loaded"),
            "{out}"
        );
        assert!(!out.contains("no configuration was named"), "{out}");
        assert!(out.contains(" checks: "), "{out}");
    }
}
