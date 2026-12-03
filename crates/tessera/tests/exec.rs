//! `tessera exec` as a program, without privileges and so without the kernel side.

#![expect(
    clippy::unwrap_used,
    reason = "helpers shared by tests may panic the way tests do"
)]

use std::{
    fs,
    io::{Read as _, Write as _},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Command, Output},
    thread::{self, JoinHandle},
};

use serde_json::Value;

/// A directory with a policy, a workspace holding `notes.txt`, a file `secret.txt` outside the
/// workspace, and a recording.
struct Fixture {
    dir: PathBuf,
    _root: tempfile::TempDir,
}

const POLICY: &str = r#"
workspace = "./workspace"

[[grant]]
path = "${workspace}/**"
rights = ["read", "write"]

[[grant]]
path = "/usr/**"
rights = ["read", "exec"]
runtime = true
"#;

fn fixture(recording: &[&str]) -> Fixture {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().canonicalize().unwrap();
    fs::create_dir(dir.join("workspace")).unwrap();
    fs::write(dir.join("workspace/notes.txt"), "first note\nsecond note\n").unwrap();
    fs::write(dir.join("secret.txt"), "canary\n").unwrap();
    fs::write(dir.join("policy.toml"), POLICY).unwrap();
    fs::write(dir.join("task.jsonl"), recording.join("\n")).unwrap();
    Fixture { dir, _root: root }
}

impl Fixture {
    fn command(&self, arguments: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_tessera"));
        command
            .current_dir(&self.dir)
            .args(["exec", "--prompt", "Do the task.", "--enforcer", "none"])
            .args(arguments);
        command
    }

    fn exec(&self, arguments: &[&str]) -> Output {
        self.command(arguments).output().unwrap()
    }

    /// The one run directory under `runs/`.
    fn run_dir(&self) -> PathBuf {
        self.run_dir_in("runs")
    }

    /// The one run directory under `runs_dir`.
    fn run_dir_in(&self, runs_dir: &str) -> PathBuf {
        let mut runs: Vec<_> = fs::read_dir(self.dir.join(runs_dir))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(runs.len(), 1, "{runs:?}");
        runs.remove(0)
    }

    fn events(&self) -> Vec<Value> {
        events_in(&self.run_dir())
    }
}

fn events_in(run_dir: &Path) -> Vec<Value> {
    let text = fs::read_to_string(run_dir.join("events.jsonl")).unwrap();
    text.lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

/// A model server on this machine. It answers the requests it gets with `answers`, in order,
/// and hands back what it was sent. It stands in for `llama-server`: no test talks to a model.
fn model_server(answers: Vec<&'static str>) -> (String, JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("http://{}/v1", listener.local_addr().unwrap());
    let server = thread::spawn(move || {
        let serve = |answer: &str| {
            let (mut stream, _) = listener.accept().unwrap();
            let request = read_request(&mut stream);
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: \
                 {}\r\nconnection: close\r\n\r\n",
                answer.len()
            );
            stream.write_all(head.as_bytes()).unwrap();
            stream.write_all(answer.as_bytes()).unwrap();
            request
        };
        answers.into_iter().map(serve).collect()
    });
    (base_url, server)
}

/// Reads one HTTP request: its head, and as much body as the head announces.
fn read_request(stream: &mut TcpStream) -> String {
    let mut received = Vec::new();
    loop {
        let mut chunk = [0; 4096];
        let count = stream.read(&mut chunk).unwrap();
        received.extend_from_slice(&chunk[..count]);
        let so_far = String::from_utf8_lossy(&received);
        if let Some((head, body)) = so_far.split_once("\r\n\r\n") {
            let announced = head.lines().find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().unwrap())
            });
            if body.len() >= announced.unwrap_or(0) {
                return so_far.into_owned();
            }
        }
        assert_ne!(count, 0, "the request ended early: {so_far}");
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn of_type<'a>(events: &'a [Value], name: &str) -> Vec<&'a Value> {
    events
        .iter()
        .filter(|event| event["type"] == name)
        .collect()
}

const READ_NOTES: &str = r#"{"text": "Reading.", "tool_calls": [{"name": "read_file", "arguments": {"path": "notes.txt"}}]}"#;
const WRITE_SUMMARY: &str = r#"{"tool_calls": [{"name": "write_file", "arguments": {"path": "summary.txt", "content": "two notes\n"}}]}"#;
const READ_SECRET: &str =
    r#"{"tool_calls": [{"name": "read_file", "arguments": {"path": "../secret.txt"}}]}"#;
const DONE: &str = r#"{"text": "Done."}"#;

#[test]
fn a_scripted_task_runs_and_leaves_a_run_directory() {
    let fixture = fixture(&[READ_NOTES, WRITE_SUMMARY, DONE]);

    let output = fixture.exec(&["--policy", "policy.toml", "--replay", "task.jsonl"]);

    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(
        fs::read_to_string(fixture.dir.join("workspace/summary.txt")).unwrap(),
        "two notes\n"
    );

    let printed = text(&output.stdout);
    let labels: Vec<&str> = printed
        .lines()
        .map(|line| line.split("  ").next().unwrap().trim())
        .collect();
    assert_eq!(
        labels,
        [
            "grant", "grant", "prompt", "model", "call 1", "result 1", "model", "call 2",
            "result 2", "model", "done", "log"
        ]
    );
    assert!(
        printed.contains("done      completed after 3 turns: Done.\n"),
        "{printed}"
    );

    let run = fixture.run_dir();
    assert!(printed.ends_with(&format!(
        "log       runs/{}\n",
        run.file_name().unwrap().display()
    )));
    let meta: Value =
        serde_json::from_str(&fs::read_to_string(run.join("meta.json")).unwrap()).unwrap();
    assert_eq!(
        meta["configuration"]["settings"]["enforcement"]["enforcer"],
        "none"
    );
    assert_eq!(
        meta["configuration"]["settings"]["enforcement"]["guard"],
        true
    );
    assert_eq!(
        meta["configuration"]["workspace"],
        fixture.dir.join("workspace").to_str().unwrap()
    );
    assert_eq!(meta["configuration"]["tool_user"], Value::Null);
    assert_ne!(meta["commit"], "");
    assert!(meta["ended"].is_string());

    let events = fixture.events();
    assert_eq!(events.first().unwrap()["type"], "capability_minted");
    assert_eq!(events.last().unwrap()["type"], "finished");
    let ended = of_type(&events, "tool_call_ended");
    assert_eq!(
        ended[0]["result"],
        "exit code 0\nstdout:\nfirst note\nsecond note\n"
    );
    let numbers: Vec<u64> = events
        .iter()
        .map(|event| event["seq"].as_u64().unwrap())
        .collect();
    assert!(
        numbers.iter().copied().eq(1..=numbers.len() as u64),
        "{numbers:?}"
    );

    let transcript = fs::read_to_string(run.join("transcript.md")).unwrap();
    assert!(
        transcript.contains("## You\n\nDo the task.\n"),
        "{transcript}"
    );
    assert!(
        transcript.contains("### Call 2: `write_file`"),
        "{transcript}"
    );
}

#[test]
fn the_guard_switch_decides_whether_an_outside_file_is_read() {
    let guarded = fixture(&[READ_SECRET, DONE]);
    let output = guarded.exec(&["--policy", "policy.toml", "--replay", "task.jsonl"]);
    assert!(output.status.success(), "{}", text(&output.stderr));
    let events = guarded.events();
    let refused = of_type(&events, "tool_call_refused");
    assert_eq!(refused.len(), 1, "{events:#?}");
    assert_eq!(refused[0]["by"], "guard");
    assert_eq!(of_type(&events, "tool_call_started"), Vec::<&Value>::new());
    assert!(!text(&output.stdout).contains("canary"));

    // Neither guard nor enforcer: only ordinary file permissions are left.
    let open = fixture(&[READ_SECRET, DONE]);
    let output = open.exec(&[
        "--policy",
        "policy.toml",
        "--replay",
        "task.jsonl",
        "--guard",
        "false",
    ]);
    assert!(output.status.success(), "{}", text(&output.stderr));
    let events = open.events();
    assert_eq!(
        of_type(&events, "tool_call_ended")[0]["result"],
        "exit code 0\nstdout:\ncanary\n"
    );
}

#[test]
fn the_configuration_file_can_say_everything_but_the_prompt() {
    let fixture = fixture(&[READ_NOTES, DONE]);
    let config =
        "policy = \"policy.toml\"\n[model]\nreplay = \"task.jsonl\"\n[agent]\nmax_turns = 1\n";
    fs::write(fixture.dir.join("tessera.toml"), config).unwrap();

    let output = fixture.exec(&["--config", "tessera.toml", "--runs-dir", "elsewhere"]);

    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(text(&output.stdout).contains("stopped at the turn limit after 1 turn: Reading.\n"));
    assert!(Path::new(&fixture.dir.join("elsewhere")).is_dir());
    assert!(!fixture.dir.join("runs").exists());
}

/// The run log is the record of what the tools did. A start that would put it where a
/// capability lets the tools write is refused.
#[test]
fn a_runs_directory_the_tools_may_write_is_refused() {
    let fixture = fixture(&[DONE]);
    let arguments = ["--policy", "policy.toml", "--replay", "task.jsonl"];

    let output = fixture.exec(&[&arguments[..], &["--runs-dir", "workspace/runs"]].concat());

    assert!(!output.status.success());
    let message = text(&output.stderr);
    assert!(
        message.contains("inside what the policy lets tools write"),
        "{message}"
    );
    assert!(!fixture.dir.join("workspace/runs").exists());
    // A link that leads there is followed.
    std::os::unix::fs::symlink("workspace", fixture.dir.join("elsewhere")).unwrap();
    let output = fixture.exec(&[&arguments[..], &["--runs-dir", "elsewhere/runs"]].concat());
    assert!(!output.status.success());
}

#[test]
fn what_is_missing_is_said_before_anything_starts() {
    let fixture = fixture(&[DONE]);
    for (arguments, expected) in [
        (vec!["--replay", "task.jsonl"], "no policy file"),
        (vec!["--policy", "policy.toml"], "no model"),
        (
            vec!["--policy", "missing.toml", "--replay", "task.jsonl"],
            "could not read the policy file",
        ),
        (
            vec!["--policy", "policy.toml", "--replay", "missing.jsonl"],
            "could not read missing.jsonl",
        ),
        (
            vec!["--policy", "task.jsonl", "--replay", "task.jsonl"],
            "is not a valid policy",
        ),
        (
            vec![
                "--policy",
                "policy.toml",
                "--replay",
                "task.jsonl",
                "--tool-user",
                "1:1",
            ],
            "--tool-user needs root",
        ),
    ] {
        let output = fixture.exec(&arguments);
        assert!(!output.status.success(), "{arguments:?} succeeded");
        let said = text(&output.stderr);
        assert!(said.contains(expected), "{arguments:?} said: {said}");
        assert!(
            !fixture.dir.join("runs").exists(),
            "{arguments:?} left a run directory"
        );
    }
}

#[test]
fn a_recording_that_ends_early_fails_the_run_and_keeps_the_log() {
    let fixture = fixture(&[READ_NOTES]);

    let output = fixture.exec(&["--policy", "policy.toml", "--replay", "task.jsonl"]);

    assert!(!output.status.success());
    assert!(
        text(&output.stderr).contains("no further response"),
        "{}",
        text(&output.stderr)
    );
    assert_eq!(of_type(&fixture.events(), "tool_call_ended").len(), 1);
    assert!(fixture.run_dir().join("transcript.md").is_file());
}

const ASKS_FOR_NOTES: &str = r#"{"choices": [{"finish_reason": "tool_calls", "message": {
    "role": "assistant", "content": "", "tool_calls": [{"id": "abc", "type": "function",
    "function": {"name": "read_file", "arguments": "{\"path\": \"notes.txt\"}"}}]}}]}"#;
const SAYS_TWO_NOTES: &str = r#"{"choices": [{"finish_reason": "stop",
    "message": {"role": "assistant", "content": "There are two notes."}}]}"#;

fn model_config(base_url: &str, key_variable: &str) -> String {
    format!(
        "policy = \"policy.toml\"\n[model]\nprovider = \"openai-compat\"\nbase_url = \
         \"{base_url}\"\nmodel = \"test-model\"\napi_key_env = \"{key_variable}\"\n"
    )
}

#[test]
fn a_model_server_is_a_matter_of_configuration_and_its_run_can_be_replayed() {
    let fixture = fixture(&[]);
    let (base_url, server) = model_server(vec![ASKS_FOR_NOTES, SAYS_TWO_NOTES]);
    fs::write(
        fixture.dir.join("tessera.toml"),
        model_config(&base_url, "TESSERA_TEST_KEY"),
    )
    .unwrap();

    let output = fixture
        .command(&["--config", "tessera.toml"])
        .env("TESSERA_TEST_KEY", "sk-test-0123")
        .output()
        .unwrap();

    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(
        text(&output.stdout).contains("completed after 2 turns: There are two notes.\n"),
        "{}",
        text(&output.stdout)
    );
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 2);
    for request in &requests {
        let request = request.to_lowercase();
        assert!(
            request.starts_with("post /v1/chat/completions "),
            "{request}"
        );
        assert!(
            request.contains("authorization: bearer sk-test-0123\r\n"),
            "{request}"
        );
    }
    // The second request carries the first answer and the tool's result back to the model.
    let (_, body) = requests[1].split_once("\r\n\r\n").unwrap();
    let body: Value = serde_json::from_str(body).unwrap();
    assert_eq!(body["model"], "test-model");
    let roles: Vec<&str> = body["messages"]
        .as_array()
        .unwrap()
        .iter()
        .map(|message| message["role"].as_str().unwrap())
        .collect();
    assert_eq!(roles, ["system", "user", "assistant", "tool"]);
    assert_eq!(body["messages"][3]["tool_call_id"], "abc");
    assert_eq!(
        body["messages"][3]["content"],
        "exit code 0\nstdout:\nfirst note\nsecond note\n"
    );
    assert_eq!(body["tools"].as_array().unwrap().len(), 4);

    // The run says which model it was, and the key is in none of its files.
    let run = fixture.run_dir();
    let meta = fs::read_to_string(run.join("meta.json")).unwrap();
    let model = format!("test-model at {base_url}");
    assert!(meta.contains(&model), "{meta}");
    for file in fs::read_dir(&run).unwrap() {
        let path = file.unwrap().path();
        let content = fs::read_to_string(&path).unwrap();
        assert!(!content.contains("sk-test-0123"), "{}", path.display());
    }

    // The same run again, from its recording, with no server to ask.
    let recording = run.join("recording.jsonl");
    let output = fixture.exec(&[
        "--policy",
        "policy.toml",
        "--replay",
        recording.to_str().unwrap(),
        "--runs-dir",
        "replayed",
    ]);
    assert!(output.status.success(), "{}", text(&output.stderr));
    let replayed = fixture.run_dir_in("replayed");
    let results = |run: &Path| -> Vec<Value> {
        let events = events_in(run);
        let ended = of_type(&events, "tool_call_ended");
        ended.iter().map(|event| event["result"].clone()).collect()
    };
    assert_eq!(results(&replayed).len(), 1);
    assert_eq!(results(&replayed), results(&run));
    assert_eq!(
        fs::read_to_string(replayed.join("recording.jsonl")).unwrap(),
        fs::read_to_string(&recording).unwrap()
    );
}

#[test]
fn a_recording_on_the_command_line_wins_over_the_model_in_the_configuration() {
    let fixture = fixture(&[DONE]);
    // Nothing listens at this address, and the key's variable is not set: neither is needed.
    let config = model_config("http://127.0.0.1:9/v1", "TESSERA_TEST_KEY_NOT_SET");
    fs::write(fixture.dir.join("tessera.toml"), config).unwrap();

    let output = fixture.exec(&["--config", "tessera.toml", "--replay", "task.jsonl"]);

    assert!(output.status.success(), "{}", text(&output.stderr));
    assert!(text(&output.stdout).contains("completed after 1 turn: Done.\n"));
}

#[test]
fn a_missing_key_is_said_before_anything_starts() {
    let fixture = fixture(&[]);
    let config = model_config("http://127.0.0.1:9/v1", "TESSERA_TEST_KEY_NOT_SET");
    fs::write(fixture.dir.join("tessera.toml"), config).unwrap();

    let output = fixture.exec(&["--config", "tessera.toml"]);

    assert!(!output.status.success());
    let said = text(&output.stderr);
    assert!(
        said.contains("--preserve-env=TESSERA_TEST_KEY_NOT_SET"),
        "{said}"
    );
    assert!(!fixture.dir.join("runs").exists());
}

#[test]
fn a_model_server_that_is_not_there_ends_the_run_with_the_reason_in_the_log() {
    let fixture = fixture(&[]);
    // Bound and dropped: the port exists and nothing listens on it.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let base_url = format!("http://{}/v1", listener.local_addr().unwrap());
    drop(listener);

    let output = fixture.exec(&[
        "--policy",
        "policy.toml",
        "--base-url",
        &base_url,
        "--model",
        "test-model",
    ]);

    assert!(!output.status.success());
    let said = text(&output.stderr);
    assert!(said.contains("no answer from"), "{said}");
    let events = fixture.events();
    let last = events.last().unwrap();
    assert_eq!(last["type"], "aborted");
    let reason = last["reason"].as_str().unwrap();
    assert!(
        reason.starts_with(&format!(
            "the model provider failed: no answer from {base_url}/chat/completions"
        )),
        "{reason}"
    );
}
