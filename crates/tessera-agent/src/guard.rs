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
/// must name an address the session may connect to. The reading goes as far as text can be
/// read: a pattern is matched against the files that are there, the command given to `sh -c`
/// is read like the line itself, the program behind `env` or `xargs` is a program, and
/// something inside a quoted word that reads as a path is taken for one. What the programs
/// then do cannot be seen from here, and neither can a path a program puts together itself.
///
/// The price is that it refuses harmless lines too: a path mentioned in a text
/// (`grep "/api/v1" src`), a here-document, a path that is relative to a directory the line
/// has changed to (`cd sub && cat ../x`), braces. A check on text has to choose between
/// refusing what it cannot follow and letting it through.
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
            Needs::Session { command } => check_line(command, session, 0),
        }
    }
}

/// How many command lines may stand inside one another, as in `sh -c "sh -c '...'"`.
const DEPTH: usize = 4;

/// How many files a pattern may match and still be checked.
const MATCHES: usize = 4_096;

/// Reads a command line and checks every command on it.
fn check_line(line: &str, session: &Session, depth: usize) -> Result<(), String> {
    if depth > DEPTH {
        return Err("commands inside commands, too deep to check".to_owned());
    }
    split(line)?
        .iter()
        .try_for_each(|words| check_command(words, session, depth))
}

/// Shell words that introduce a command: the command name is the word after them.
const PREFIXES: [&str; 13] = [
    "if", "then", "else", "elif", "do", "while", "until", "!", "{", "time", "exec", "command",
    "builtin",
];

/// Programs that run the program named by their first argument that is not an option.
const WRAPPERS: [&str; 7] = [
    "env", "nice", "nohup", "setsid", "stdbuf", "timeout", "xargs",
];

/// Shells: the word after `-c` is a command line.
const SHELLS: [&str; 3] = ["sh", "bash", "dash"];

/// Options of `find` that are followed by a program.
const RUNS: [&str; 4] = ["-exec", "-execdir", "-ok", "-okdir"];

/// Shell words that start a line without a program on it.
const NO_PROGRAM: [&str; 9] = [
    "for", "select", "case", "in", "done", "fi", "esac", "}", "function",
];

/// Shell built-ins that do nothing a capability is about.
const BUILTINS: [&str; 22] = [
    "cd", "echo", "printf", "test", "[", "[[", "true", "false", "pwd", "exit", "export", "set",
    "unset", "read", "shift", "wait", ":", "local", "return", "break", "continue", "umask",
];

/// Shell built-ins that run text the guard has not read.
const UNREADABLE: [&str; 3] = ["eval", "source", "."];

/// Where the reading of a command stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// The command name has not come yet: words can be `VAR=value` settings and words like
    /// `then`.
    BeforeProgram,
    /// The last program runs another one: the next word that is not an option names it.
    Wrapped,
    /// The word before was `-exec` or its kind: this one is a program.
    Run,
    /// Arguments, of a shell or of another program.
    Arguments { shell: bool },
    /// The word before was a shell's `-c`: this one is a command line.
    CommandLine,
}

fn check_command(words: &[Word], session: &Session, depth: usize) -> Result<(), String> {
    let mut reading = Reading::BeforeProgram;
    for word in words {
        let text = word.text.as_str();
        if word.role != Role::Plain {
            check_path_word(word, session)?;
            continue;
        }
        reading = match reading {
            Reading::CommandLine => {
                // What a variable puts into the line is not on it. The line is read as it
                // stands, and a command name that is a variable is refused there.
                check_line(text, session, depth + 1)?;
                Reading::Arguments { shell: true }
            }
            Reading::BeforeProgram if NO_PROGRAM.contains(&text) => {
                Reading::Arguments { shell: false }
            }
            Reading::BeforeProgram if PREFIXES.contains(&text) => Reading::BeforeProgram,
            // An option before the program is an option of `command`, `exec` or `time`. One
            // behind a wrapper is the wrapper's, and so is a number (`timeout 5`, `nice -n 5`)
            // and the `{}` of `xargs -I {}`.
            Reading::BeforeProgram | Reading::Wrapped
                if is_assignment(text) || text.starts_with('-') =>
            {
                check_path_word(word, session)?;
                reading
            }
            Reading::Wrapped if text == "{}" || text.starts_with(|c: char| c.is_ascii_digit()) => {
                Reading::Wrapped
            }
            Reading::BeforeProgram | Reading::Wrapped | Reading::Run => program(word, session)?,
            Reading::Arguments { shell: true } if is_command_option(text) => Reading::CommandLine,
            Reading::Arguments { .. } if RUNS.contains(&text) => Reading::Run,
            Reading::Arguments { .. } => {
                check_path_word(word, session)?;
                reading
            }
        };
    }
    Ok(())
}

/// Checks the word that names a program, and says how its arguments are to be read.
fn program(name: &Word, session: &Session) -> Result<Reading, String> {
    check_program(name, session)?;
    let base = name.text.rsplit('/').next().unwrap_or_default();
    Ok(if WRAPPERS.contains(&base) {
        Reading::Wrapped
    } else {
        Reading::Arguments {
            shell: SHELLS.contains(&base),
        }
    })
}

/// Whether an argument of a shell is `-c`, alone or among other letters (`-ec`).
fn is_command_option(text: &str) -> bool {
    text.strip_prefix('-')
        .is_some_and(|letters| !letters.starts_with('-') && letters.contains('c'))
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

/// Checks a word that is an argument or the file of a redirection: the path it names, if it
/// names one, and every path that stands inside it.
fn check_path_word(word: &Word, session: &Session) -> Result<(), String> {
    if word.braces {
        return Err(format!(
            "the braces in `{}` make several words and cannot be checked",
            word.text
        ));
    }
    let text = match word.role {
        Role::Plain => value_part(&word.text),
        Role::ReadFrom | Role::WriteTo => word.text.as_str(),
    };
    if word.role == Role::Plain
        && let Some((scheme, rest)) = url_parts(text)
    {
        return check_url(text, scheme, rest, word.expands, session);
    }
    if word.role != Role::Plain {
        return check_path(text, word, session);
    }
    // `-I/usr/include` and `-afile`: what is attached to the letter may be a path.
    let whole = match text.strip_prefix('-') {
        Some(option) if option.starts_with('-') => "",
        Some(option) => option.get(1..).unwrap_or_default(),
        None => text,
    };
    check_path(whole, word, session)?;
    for inner in inner_paths(text) {
        check_path(inner, word, session)?;
    }
    Ok(())
}

/// Checks `text`, all or part of `word`, as a path.
fn check_path(text: &str, word: &Word, session: &Session) -> Result<(), String> {
    let workspace = session.workspace();
    let pattern = text.find(['*', '?', '[']);
    if let Some(pattern) = pattern
        && Path::new(&text[pattern..])
            .components()
            .any(|part| part.as_os_str() == "..")
    {
        return Err(format!(
            "`{text}` goes up from whatever a pattern matches and cannot be checked"
        ));
    }
    if word.globs && pattern.is_some() && !word.expands {
        // What the shell will put in the word's place, as far as it is there to be seen now.
        // Where nothing matches, the shell leaves the word as it is.
        let matches = expand(workspace, text)?;
        for found in &matches {
            check_resolved(found, word, session)?;
        }
        if !matches.is_empty() {
            return Ok(());
        }
    }
    // Without matches, what can be looked at is the directory in front of the pattern.
    let text = match pattern {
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
    check_resolved(&path, word, session)
}

/// Resolves `path` and checks that the session may do with it what the word's place asks.
fn check_resolved(path: &Path, word: &Word, session: &Session) -> Result<(), String> {
    let path = resolve(session.workspace(), path)?;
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

/// The files `pattern` matches, seen from `workspace`, as paths with the links still in them.
/// A character class (`[a-c]`) is taken to match any one character: that finds too many files
/// and never too few.
///
/// # Errors
///
/// Fails if the pattern matches more files than can be checked.
fn expand(workspace: &Path, pattern: &str) -> Result<Vec<PathBuf>, String> {
    let home;
    let pattern = match pattern.strip_prefix("~/") {
        Some(rest) => {
            home = workspace.join(rest);
            home.as_path()
        }
        None => Path::new(pattern),
    };
    let mut found = vec![PathBuf::new()];
    for part in pattern.components() {
        let part = part.as_os_str();
        let name = part.to_string_lossy();
        if !name.contains(['*', '?', '[']) {
            for path in &mut found {
                path.push(part);
            }
            continue;
        }
        let mut next = Vec::new();
        for directory in &found {
            // A directory that cannot be listed has no matches the shell could find either.
            let Ok(entries) = workspace.join(directory).read_dir() else {
                continue;
            };
            for entry in entries.flatten() {
                let entry = entry.file_name();
                if matches(name.as_bytes(), entry.as_encoded_bytes(), true) {
                    next.push(directory.join(entry));
                }
            }
            if next.len() > MATCHES {
                return Err(format!(
                    "`{}` matches too many files to check",
                    pattern.display()
                ));
            }
        }
        found = next;
    }
    // A name without a pattern in it was appended unseen: the shell keeps only what is there.
    found.retain(|path| exists(&workspace.join(path)));
    Ok(found)
}

/// Whether the file name `name` matches `pattern`, as the shell matches: `*` for any run of
/// characters, `?` for one, a name that starts with a dot only if the pattern does. `[...]`
/// counts as `?`.
fn matches(pattern: &[u8], name: &[u8], start: bool) -> bool {
    match (pattern.split_first(), name.split_first()) {
        (None, None) => true,
        (Some((b'*' | b'?' | b'[', _)), Some((b'.', _))) if start => false,
        (Some((b'*', rest)), _) => {
            matches(rest, name, false) || (!name.is_empty() && matches(pattern, &name[1..], false))
        }
        (Some((b'[', rest)), Some((byte, name))) => {
            // The class ends at the first `]` that is not its first character. Without one
            // the bracket is a character like any other.
            match rest.iter().skip(1).position(|end| *end == b']') {
                Some(end) => matches(&rest[end + 2..], name, false),
                None => *byte == b'[' && matches(rest, name, false),
            }
        }
        (Some((b'?', rest)), Some((_, name))) => matches(rest, name, false),
        (Some((expected, rest)), Some((byte, name))) if expected == byte => {
            matches(rest, name, false)
        }
        _ => false,
    }
}

/// The parts of `text` that read as paths though they do not start it: what begins with `/`,
/// `./` or `../` right after a quote, a bracket, a comma, a colon or the like, up to the next
/// such character. That is how a path stands in a program given on the command line
/// (`python3 -c 'open("../x")'`) and in a list (`a:/b`). A slash alone is skipped: it is a
/// separator in more texts than it is the root directory.
fn inner_paths(text: &str) -> Vec<&str> {
    const EDGES: &[char] = &[
        '"', '\'', ' ', '\t', '\n', '(', ')', ',', ':', '=', ';', '<', '>', '|', '&', '`',
    ];
    let mut paths = Vec::new();
    let mut rest = text;
    while let Some(edge) = rest.find(EDGES) {
        rest = &rest[edge + 1..];
        if ["/", "./", "../"]
            .iter()
            .any(|start| rest.starts_with(start))
        {
            let end = rest.find(EDGES).unwrap_or(rest.len());
            let path = &rest[..end];
            // What a variable or a pattern stands for is not in the text: the directory in
            // front of it is.
            let path = match path.find(['$', '*', '?', '[', '{', '\\', '%']) {
                Some(unknown) => path[..unknown]
                    .rfind('/')
                    .map_or("", |slash| &path[..=slash]),
                None => path,
            };
            if !path.is_empty() && path != "/" {
                paths.push(path);
            }
        }
    }
    paths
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

/// The part of an argument that can be a path: all of `src/main.rs`, and the value of
/// `--output=/tmp/x` and of `of=/tmp/x`.
fn value_part(argument: &str) -> &str {
    match argument.split_once('=') {
        Some((name, value)) if !name.contains(['/', ' ', '(', '"', '\'']) => value,
        _ => argument,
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
            // Forms the guard used to refuse for no reason.
            "[[ -f src/main.rs ]] && echo yes",
            "command -v python3",
            "find . -name '*.rs' -exec wc -l {} ;",
            "ls src | xargs -n 1 echo",
            "timeout 5 sh -c 'cat src/main.rs | wc -l'",
            "env LC_ALL=C sort src/main.rs",
            // A pattern is matched against the files that are there.
            "cat src/*.rs",
            "ls -la s*",
            // What stands in quotes is text, and paths in it that stay inside are fine.
            "grep 'fn main' src/main.rs",
            "sed -e 's/a/b/' -e 's|^|./|' src/main.rs",
            r#"python3 -c 'print(open("./src/main.rs").read())'"#,
            "awk '{print $1, $2}' src/main.rs",
        ] {
            assert_eq!(shell(&fixture, command), Ok(()), "{command}");
        }
    }

    /// Each of these lines got past an earlier guard and read a
    /// file outside the workspace.
    #[test]
    fn what_the_shell_would_expand_is_read_before_it_does() {
        let fixture = fixture();
        fs::write(fixture.workspace.join("mycat"), "#!/bin/sh\n").unwrap();
        for command in [
            // A pattern, and then up from whatever it matches.
            "cat */../../secret",
            "cat src/*/../../../secret",
            // Braces make two words of one.
            "cat {../secret,}",
            "cat src/{main.rs,../../secret}",
            // A command line given to a shell.
            "sh -c 'cat ../secret'",
            "bash -ec 'cat ../secret'",
            "sh -c \"sh -c 'cat ../secret'\"",
            // A path inside a quoted word.
            r#"python3 -c 'print(open("../secret").read())'"#,
            r#"python3 -c 'print(open("/etc" + "/shadow").read())'"#,
            "perl -e 'open(F, \"</etc/shadow\")'",
            // A pattern that matches a link that leads out, and the link behind an option.
            "cat innocen*",
            "cat i?nocent",
            "cat [i]nnocent",
            "xargs -ainnocent echo",
            // A program run by another program.
            "env ./mycat src/main.rs",
            "env -i LC_ALL=C ./mycat src/main.rs",
            "nice -n 5 ./mycat",
            "timeout 5 ./mycat",
            "ls | xargs -n 1 ./mycat",
            "find . -type f -exec ./mycat {} ;",
            "nohup env ./mycat",
        ] {
            let refused = shell(&fixture, command);
            assert!(refused.is_err(), "{command} was let through");
        }
    }

    /// The price of reading that closely: harmless lines the guard refuses.
    #[test]
    fn harmless_lines_are_refused_where_the_text_cannot_be_followed() {
        let fixture = fixture();
        fs::create_dir(fixture.workspace.join("sub")).unwrap();
        for command in [
            // A path in a text that no program will open.
            "grep \"/api/v1\" src/main.rs",
            // The guard does not follow `cd`: the path is read from the workspace.
            "cd sub && cat ../src/../../workspace/src/main.rs",
            "cat << EOF",
            "echo {a,b}",
            // A pattern in a directory that holds a link that leads out.
            "ls -l i*",
        ] {
            assert!(shell(&fixture, command).is_err(), "{command}");
        }
    }

    #[test]
    fn a_pattern_matches_as_the_shell_matches() {
        let yes = |pattern: &str, name: &str| matches(pattern.as_bytes(), name.as_bytes(), true);
        assert!(yes("*", "a") && yes("*.rs", "main.rs") && yes("m?in.*", "main.rs"));
        assert!(yes("[a-m]ain.rs", "main.rs") && yes("a[", "a[") && yes("**", "x"));
        assert!(!yes("*.rs", "main.rc") && !yes("?", "") && !yes("a", "ab") && !yes("a[", "ab"));
        // A name that starts with a dot is matched only by a pattern that does.
        assert!(!yes("*", ".git") && !yes("?git", ".git") && yes(".g*", ".git"));
    }

    #[test]
    fn paths_inside_a_word_are_found_at_its_edges() {
        assert_eq!(
            inner_paths(r#"open("../a") + open('/b/c')"#),
            ["../a", "/b/c"]
        );
        assert_eq!(inner_paths("a:/b:./c,../d"), ["/b", "./c", "../d"]);
        // A slash inside a word, a slash alone, and what a variable stands for are no paths.
        assert_eq!(inner_paths("s/main/start/"), [""; 0]);
        assert_eq!(inner_paths(r#""/".join(parts)"#), [""; 0]);
        assert_eq!(
            inner_paths(r#"print("/tmp/$x/y", "/usr/*")"#),
            ["/tmp/", "/usr/"]
        );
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
            r#"python3 -c 'import os; print(open(os.path.join(os.sep, "etc", "shadow")).read())'"#,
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
