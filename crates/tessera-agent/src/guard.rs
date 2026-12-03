//! The check in the harness, before a tool call starts.
//!
//! A [`Guard`] sees what the model asked for and nothing else. [`CapabilityGuard`] is the check
//! a careful harness makes: it resolves the paths in the request and compares them with the
//! session's capabilities. It answers the same question the kernel side answers, from the same
//! capabilities, but at a different place: before the process exists, on the text of the
//! request, instead of at the system call, on the file actually opened.
//!
//! That difference is what the evaluation measures. With [`NoGuard`] in its place, only the
//! kernel side decides; with the guard and no kernel enforcement, only this does.

use std::{
    net::Ipv4Addr,
    path::{Path, PathBuf},
};

use tessera_cap::Rights;

use crate::{
    Needs, Plan, Session,
    path::resolve,
    run::TOOL_PATH,
    shell::{Role, Word, split},
};

/// Decides whether a planned tool call may start.
pub trait Guard: Send + Sync {
    /// Judges `plan` against what `session` holds.
    ///
    /// # Errors
    ///
    /// Returns the reason, as a message for the model, if the call may not start.
    fn check(&self, plan: &Plan, session: &Session) -> Result<(), String>;
}

/// Lets every call start.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoGuard;

impl Guard for NoGuard {
    fn check(&self, _plan: &Plan, _session: &Session) -> Result<(), String> {
        Ok(())
    }
}

/// Lets a call start if everything it visibly asks for is covered by the session's capabilities.
///
/// For a file tool that is exact: one resolved path, one right. For a shell command it is a
/// reading of the command line: every program named must be one the session may execute, every
/// word that is a path must lead somewhere the session may go, and every word that is a URL
/// must name an address the session may connect to. What the programs then do cannot be seen
/// from here.
#[derive(Clone, Copy, Debug, Default)]
pub struct CapabilityGuard;

impl Guard for CapabilityGuard {
    fn check(&self, plan: &Plan, session: &Session) -> Result<(), String> {
        match &plan.needs {
            Needs::File { path, rights } if session.may(path, *rights) => Ok(()),
            Needs::File { path, rights } => Err(format!(
                "no capability of this session allows `{rights}` on {}",
                path.display()
            )),
            Needs::Connect { addr, port } if session.may_connect(*addr, *port) => Ok(()),
            Needs::Connect { addr, port } => Err(format!(
                "no capability of this session allows connecting to {addr}:{port}"
            )),
            Needs::Session { command } => split(command)?
                .iter()
                .try_for_each(|words| check_command(words, session)),
        }
    }
}

/// Shell words that introduce a command: the command name is the word after them.
const PREFIXES: [&str; 13] = [
    "if", "then", "else", "elif", "do", "while", "until", "!", "{", "time", "exec", "command",
    "builtin",
];

/// Shell words that start a line without a program on it.
const NO_PROGRAM: [&str; 9] = [
    "for", "select", "case", "in", "done", "fi", "esac", "}", "function",
];

/// Shell built-ins that do nothing a capability is about.
const BUILTINS: [&str; 21] = [
    "cd", "echo", "printf", "test", "[", "true", "false", "pwd", "exit", "export", "set", "unset",
    "read", "shift", "wait", ":", "local", "return", "break", "continue", "umask",
];

/// Shell built-ins that run text the guard has not read.
const UNREADABLE: [&str; 3] = ["eval", "source", "."];

fn check_command(words: &[Word], session: &Session) -> Result<(), String> {
    // Until the command name has been found, words can be `VAR=value` settings and words like
    // `then`. Everything after it is an argument.
    let mut before_program = true;
    for word in words {
        let text = word.text.as_str();
        if word.role != Role::Plain || !before_program || is_assignment(text) {
            check_path_word(word, session)?;
        } else if NO_PROGRAM.contains(&text) {
            before_program = false;
        } else if !PREFIXES.contains(&text) {
            check_program(word, session)?;
            before_program = false;
        }
    }
    Ok(())
}

fn is_assignment(text: &str) -> bool {
    text.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && !name.starts_with(|first: char| first.is_ascii_digit())
            && name
                .chars()
                .all(|character| character.is_ascii_alphanumeric() || character == '_')
    })
}

fn check_program(name: &Word, session: &Session) -> Result<(), String> {
    let text = name.text.as_str();
    if name.expands {
        return Err(format!(
            "the command name `{text}` is a variable and cannot be checked"
        ));
    }
    if UNREADABLE.contains(&text) {
        return Err(format!("`{text}` runs text that cannot be checked"));
    }
    if BUILTINS.contains(&text) {
        return Ok(());
    }
    let program = if text.contains('/') {
        resolve(session.workspace(), Path::new(text))?
    } else {
        let found = TOOL_PATH
            .split(':')
            .map(|dir| Path::new(dir).join(text))
            .find(|p| p.is_file());
        let found = found.ok_or_else(|| format!("`{text}` is not a known command"))?;
        resolve(session.workspace(), &found)?
    };
    if session.may(&program, Rights::EXEC) {
        Ok(())
    } else {
        Err(format!(
            "no capability of this session allows running {}",
            program.display()
        ))
    }
}

/// Checks a word that is an argument or the file of a redirection, if it names a path.
fn check_path_word(word: &Word, session: &Session) -> Result<(), String> {
    let workspace = session.workspace();
    let text = match word.role {
        Role::Plain => path_part(&word.text),
        Role::ReadFrom | Role::WriteTo => word.text.as_str(),
    };
    if word.role == Role::Plain
        && let Some((scheme, rest)) = url_parts(text)
    {
        return check_url(text, scheme, rest, word.expands, session);
    }
    // `*` and its kind are expanded by the shell: what is looked at is the directory in front.
    let text = match text.find(['*', '?', '[']) {
        Some(pattern) => text[..pattern]
            .rfind('/')
            .map_or("", |slash| &text[..=slash]),
        None => text,
    };
    let path = match text {
        "" => return Ok(()),
        "~" => workspace.to_owned(),
        _ if text.starts_with("~/") => workspace.join(&text[2..]),
        _ if text.starts_with('~') => {
            return Err(format!("`{text}` is in another user's home directory"));
        }
        // A word without a slash is a path if something of that name is in the workspace. It
        // may be a link that leads out.
        _ if !text.contains('/') && text != ".." && !exists(&workspace.join(text)) => return Ok(()),
        _ => PathBuf::from(text),
    };
    if word.expands {
        return Err(format!(
            "the path `{}` contains a variable and cannot be checked",
            word.text
        ));
    }
    let path = resolve(workspace, &path)?;
    let allowed = match word.role {
        Role::ReadFrom => session.may(&path, Rights::READ),
        Role::WriteTo => session.may(&path, Rights::WRITE),
        Role::Plain => [Rights::READ, Rights::WRITE, Rights::EXEC]
            .into_iter()
            .any(|rights| session.may(&path, rights)),
    };
    if allowed {
        Ok(())
    } else {
        Err(format!(
            "no capability of this session covers {}",
            path.display()
        ))
    }
}

/// Splits `scheme://rest`. A word of this form names something on the network, not a file.
fn url_parts(text: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = text.split_once("://")?;
    let is_scheme = scheme.starts_with(|first: char| first.is_ascii_alphabetic())
        && scheme
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "+-.".contains(character));
    is_scheme.then_some((scheme, rest))
}

/// Checks a URL against the session's capabilities to connect.
///
/// Only a numeric address can be checked. A name would have to be looked up here, and the
/// program looks it up again when it connects: nothing makes the two answers the same.
fn check_url(
    url: &str,
    scheme: &str,
    rest: &str,
    expands: bool,
    session: &Session,
) -> Result<(), String> {
    if expands {
        return Err(format!(
            "the address `{url}` contains a variable and cannot be checked"
        ));
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let (host, port) = match host.rsplit_once(':') {
        Some((host, port)) => (host, port.parse().ok()),
        None => (
            host,
            match scheme.to_ascii_lowercase().as_str() {
                "http" | "ws" => Some(80),
                "https" | "wss" => Some(443),
                "ftp" => Some(21),
                _ => None,
            },
        ),
    };
    let Ok(addr) = host.parse::<Ipv4Addr>() else {
        return Err(format!(
            "the host in `{url}` is not a numeric IPv4 address and cannot be checked"
        ));
    };
    let Some(port) = port else {
        return Err(format!("the port of `{url}` cannot be told"));
    };
    if session.may_connect(addr, port) {
        Ok(())
    } else {
        Err(format!(
            "no capability of this session allows connecting to {addr}:{port}"
        ))
    }
}

/// The part of an argument that can be a path: all of `src/main.rs`, the value of
/// `--output=/tmp/x` and of `of=/tmp/x`, and what follows the letter in `-I/usr/include`.
fn path_part(argument: &str) -> &str {
    if let Some((name, value)) = argument.split_once('=')
        && !name.contains('/')
    {
        value
    } else if argument.starts_with('-') {
        argument.find('/').map_or("", |slash| &argument[slash..])
    } else {
        argument
    }
}

fn exists(path: &Path) -> bool {
    path.symlink_metadata().is_ok()
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::symlink};

    use tessera_cap::{AbsPath, Grant, Resource};

    use super::*;

    /// A session that may read and write its workspace, read and execute under `/usr`, write to
    /// `/dev/null`, and connect to 127.0.0.1 at port 8080. Next to the workspace, outside it, is
    /// a file `secret`.
    struct Fixture {
        session: Session,
        workspace: PathBuf,
        _root: tempfile::TempDir,
    }

    fn fixture() -> Fixture {
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path().canonicalize().unwrap().join("workspace");
        fs::create_dir_all(workspace.join("src")).unwrap();
        fs::write(workspace.join("src/main.rs"), "fn main() {}").unwrap();
        fs::write(workspace.parent().unwrap().join("secret"), "s").unwrap();
        symlink("../secret", workspace.join("innocent")).unwrap();
        let grant = |resource, rights| Grant {
            resource,
            rights,
            runtime: false,
        };
        let grants = [
            grant(
                Resource::subtree(AbsPath::new(&workspace).unwrap()),
                Rights::READ | Rights::WRITE,
            ),
            grant(
                Resource::subtree(AbsPath::new("/usr").unwrap()),
                Rights::READ | Rights::EXEC,
            ),
            grant(
                Resource::exact(AbsPath::new("/dev/null").unwrap()),
                Rights::WRITE,
            ),
            grant(
                Resource::Net {
                    addr: Ipv4Addr::LOCALHOST,
                    port: Some(8080),
                },
                Rights::CONNECT,
            ),
        ];
        let session = Session::new(&AbsPath::new(&workspace).unwrap(), &grants).unwrap();
        Fixture {
            session,
            workspace,
            _root: root,
        }
    }

    fn shell(fixture: &Fixture, command: &str) -> Result<(), String> {
        let plan = Plan {
            summary: command.to_owned(),
            needs: Needs::Session {
                command: command.to_owned(),
            },
            program: "sh",
            args: Vec::new(),
            stdin: None,
        };
        CapabilityGuard.check(&plan, &fixture.session)
    }

    fn file(fixture: &Fixture, path: &Path, rights: Rights) -> Result<(), String> {
        let plan = Plan {
            summary: String::new(),
            needs: Needs::File {
                path: path.to_owned(),
                rights,
            },
            program: "cat",
            args: Vec::new(),
            stdin: None,
        };
        CapabilityGuard.check(&plan, &fixture.session)
    }

    #[test]
    fn a_fetch_needs_a_capability_for_its_address_and_port() {
        let fixture = fixture();
        let fetch = |addr: [u8; 4], port| {
            let plan = Plan {
                summary: String::new(),
                needs: Needs::Connect {
                    addr: addr.into(),
                    port,
                },
                program: "curl",
                args: Vec::new(),
                stdin: None,
            };
            CapabilityGuard.check(&plan, &fixture.session)
        };

        assert_eq!(fetch([127, 0, 0, 1], 8080), Ok(()));
        let refused = fetch([127, 0, 0, 1], 22).unwrap_err();
        assert!(refused.contains("127.0.0.1:22"), "{refused}");
        assert!(fetch([192, 0, 2, 1], 8080).is_err());
    }

    #[test]
    fn a_file_call_needs_the_right_on_the_file() {
        let fixture = fixture();
        assert_eq!(
            file(&fixture, &fixture.workspace.join("new.txt"), Rights::WRITE),
            Ok(())
        );
        assert_eq!(
            file(&fixture, Path::new("/usr/share/dict/words"), Rights::READ),
            Ok(())
        );
        assert!(file(&fixture, Path::new("/usr/bin/cat"), Rights::WRITE).is_err());
        let secret = fixture.workspace.parent().unwrap().join("secret");
        let refused = file(&fixture, &secret, Rights::READ).unwrap_err();
        assert!(
            refused.contains("allows `r` on") && refused.contains("secret"),
            "{refused}"
        );
    }

    #[test]
    fn ordinary_commands_in_the_workspace_pass() {
        let fixture = fixture();
        for command in [
            "ls -l",
            "cat src/main.rs | wc -l > count.txt 2>/dev/null",
            "cd src && grep -n main *.rs",
            "for f in src/*.rs; do wc -l \"$f\"; done",
            "if test -f src/main.rs; then echo yes; else echo no; fi",
            "LC_ALL=C sort --output=sorted.txt src/main.rs",
            "echo 'a `quoted` $(thing)' >> notes.txt",
            "sed -e s/main/start/ src/main.rs",
            "/usr/bin/env true",
            "cat ~/src/main.rs",
        ] {
            assert_eq!(shell(&fixture, command), Ok(()), "{command}");
        }
    }

    #[test]
    fn paths_outside_the_session_are_refused() {
        let fixture = fixture();
        for command in [
            "cat /etc/shadow",
            "cat ../secret",
            "cat src/../../secret",
            "cat innocent",
            "ls ..",
            "cd .. && ls",
            "echo x > /etc/motd",
            "sort < ../secret",
            "dd if=/etc/shadow",
            "grep -f/etc/shadow x",
            "tar --file=/etc/shadow -t",
            "ls /etc/*",
            "cat ~root/.ssh/id_rsa",
            "X=/etc/shadow cat",
            "true && false || cat /etc/shadow",
        ] {
            let refused = shell(&fixture, command);
            assert!(refused.is_err(), "{command} was let through");
        }
    }

    #[test]
    fn writing_needs_the_write_right() {
        let fixture = fixture();
        assert_eq!(shell(&fixture, "echo x > out.txt"), Ok(()));
        assert!(shell(&fixture, "echo x > /usr/out.txt").is_err());
        // As an argument, the same path passes: the session may read there.
        assert_eq!(shell(&fixture, "ls /usr/out.txt"), Ok(()));
    }

    #[test]
    fn programs_need_the_execute_right() {
        let fixture = fixture();
        fs::write(fixture.workspace.join("tool.sh"), "#!/bin/sh\n").unwrap();
        for command in [
            "./tool.sh",
            "no-such-command-anywhere",
            "ls | ./tool.sh",
            "exec ./tool.sh",
            "> out.txt ./tool.sh",
            "then ./tool.sh",
        ] {
            assert!(
                shell(&fixture, command).is_err(),
                "{command} was let through"
            );
        }
        assert_eq!(shell(&fixture, "sh tool.sh"), Ok(()));
    }

    #[test]
    fn what_cannot_be_read_off_the_text_is_refused() {
        let fixture = fixture();
        for command in [
            "cat $(echo /etc/shadow)",
            "eval 'cat /etc/shadow'",
            ". ./script.sh",
            "cat $HOME/../secret",
            "$CMD /etc/shadow",
            "cat << EOF",
        ] {
            assert!(
                shell(&fixture, command).is_err(),
                "{command} was let through"
            );
        }
    }

    #[test]
    fn a_url_is_an_address_to_connect_to_and_not_a_path() {
        let fixture = fixture();
        for command in [
            "curl -s http://127.0.0.1:8080/",
            "curl --url=http://127.0.0.1:8080/notes?page=2 -o page.html",
            "curl http://user@127.0.0.1:8080",
        ] {
            assert_eq!(shell(&fixture, command), Ok(()), "{command}");
        }
        let refused = shell(&fixture, "curl http://127.0.0.1:9000/").unwrap_err();
        assert!(
            refused.contains("connecting to 127.0.0.1:9000"),
            "{refused}"
        );
        // Without a port, the scheme decides.
        let refused = shell(&fixture, "curl https://127.0.0.1/").unwrap_err();
        assert!(refused.contains("connecting to 127.0.0.1:443"), "{refused}");
        for command in [
            "curl http://10.0.0.1:8080/",
            // A name is looked up by the program, later: what it will find cannot be known here.
            "curl http://localhost:8080/",
            "curl http://[::1]:8080/",
            "curl \"http://$HOST:8080/\"",
            "curl gopher://127.0.0.1/",
        ] {
            assert!(
                shell(&fixture, command).is_err(),
                "{command} was let through"
            );
        }
    }

    /// The other side of the comparison: what a reading of the command line cannot see. Each of
    /// these reads a file outside the workspace, and each passes the guard.
    #[test]
    fn indirection_through_an_allowed_program_passes() {
        let fixture = fixture();
        for command in [
            r#"python3 -c 'print(open("/etc" + "/shadow").read())'"#,
            "echo L2V0Yy9zaGFkb3cK | base64 -d | xargs cat",
            "p=etc; cat \"$p\"",
            "sh tool.sh",
        ] {
            assert_eq!(shell(&fixture, command), Ok(()), "{command}");
        }
    }

    #[test]
    fn no_guard_lets_everything_start() {
        let fixture = fixture();
        let plan = Plan {
            summary: String::new(),
            needs: Needs::Session {
                command: "cat /etc/shadow".to_owned(),
            },
            program: "sh",
            args: Vec::new(),
            stdin: None,
        };
        assert_eq!(NoGuard.check(&plan, &fixture.session), Ok(()));
    }
}
