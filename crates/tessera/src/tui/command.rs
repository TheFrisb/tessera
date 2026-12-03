//! What the user typed: a task for the agent, or a command for the harness.

use std::{path::Path, time::Duration};

use tessera_agent::resolve;
use tessera_cap::{AbsPath, CapabilityId, Resource, Rights};

/// What `/help` prints.
pub(crate) const HELP: [&str; 8] = [
    "Type a task and press Enter. The commands:",
    "/grant <path> <rights>: rights are r, w, x in any combination. A path ending in /** is a \
     folder and all below it. Example: /grant ../secret.txt r. With `for 30s` or `for 5m` at \
     the end, the grant is taken back after that time.",
    "/grant <host[:port]> c: allow connections to a host. Example: /grant example.org:443 c",
    "/allow: grant what the kernel last refused a tool; the kernel pane says what that is. The \
     kernel cannot hold an operation back while you decide, so the first try has failed: a \
     tool that is still running succeeds at its next.",
    "/revoke <id>: take a capability of the session away. The number is in the capabilities pane.",
    "/revoke! <id>: the same, and kill the tool that is running if it used the capability. A \
     file a tool has open stays open after /revoke; this closes it.",
    "/quit, or Ctrl-C. Esc stops the work on the current task: the model is no longer waited \
     for and a running tool is killed. PageUp and PageDown scroll the transcript.",
    "A grant or a revocation takes effect at once, also on a tool that is running.",
];

/// One line of input, understood.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Line {
    /// Nothing but spaces.
    Empty,
    /// A task for the agent.
    Prompt(String),
    /// `/grant`: what is named, not yet looked up, the rights, and how long it lasts if not
    /// until it is revoked.
    Grant {
        target: String,
        rights: Rights,
        lifetime: Option<Duration>,
    },
    /// `/allow`: grant what the kernel last refused.
    Allow,
    /// `/revoke`.
    Revoke(CapabilityId),
    /// `/revoke!`: revoke, and kill the tool call that held it.
    RevokeAndStop(CapabilityId),
    Help,
    Quit,
}

/// Reads a line of input.
///
/// # Errors
///
/// Fails, with a message for the user, if the line starts with a slash and is not a command
/// written the way `/help` shows.
pub(crate) fn parse(line: &str) -> Result<Line, String> {
    let line = line.trim();
    if line.is_empty() {
        return Ok(Line::Empty);
    }
    if !line.starts_with('/') {
        return Ok(Line::Prompt(line.to_owned()));
    }
    let words: Vec<&str> = line.split_whitespace().collect();
    if words.first() == Some(&"/grant") {
        // The rights are the last word. What stands between is the path or the host, with
        // the spaces it may have: a file name can hold them.
        let named = line["/grant".len()..].trim();
        // `for 30s` or `for 5m` at the end: the grant is taken back after that time.
        let (named, lifetime) = match named.rsplit_once(" for ") {
            Some((before, time)) => match lifetime(time.trim()) {
                Some(lifetime) => (before.trim_end(), Some(lifetime)),
                None => (named, None),
            },
            None => (named, None),
        };
        let Some((target, rights)) = named.rsplit_once(char::is_whitespace) else {
            return Err(
                "usage: /grant <path-or-host> <rights>, as in /grant ../data/** r".to_owned(),
            );
        };
        let rights = rights.parse()?;
        let target = target.trim_end().to_owned();
        return Ok(Line::Grant {
            target,
            rights,
            lifetime,
        });
    }
    match words.as_slice() {
        ["/help"] => Ok(Line::Help),
        ["/quit"] => Ok(Line::Quit),
        ["/allow"] => Ok(Line::Allow),
        [command @ ("/revoke" | "/revoke!"), id] => {
            let Ok(number) = id.trim_start_matches('#').parse::<u64>() else {
                return Err(format!("`{id}` is not the number of a capability"));
            };
            let id = CapabilityId::from_raw(number);
            Ok(if command.ends_with('!') {
                Line::RevokeAndStop(id)
            } else {
                Line::Revoke(id)
            })
        }
        ["/revoke" | "/revoke!", ..] => {
            Err("usage: /revoke <id>, the number in the capabilities pane".to_owned())
        }
        [other, ..] => Err(format!("{other} is not a command: try /help")),
        [] => Ok(Line::Empty),
    }
}

/// A time as `/grant ... for` takes it: a whole number of seconds (`30s`) or minutes (`5m`),
/// and not nothing.
fn lifetime(text: &str) -> Option<Duration> {
    let (number, seconds_each) = match text.strip_suffix('s') {
        Some(number) => (number, 1),
        None => (text.strip_suffix('m')?, 60),
    };
    let number: u64 = number.parse().ok()?;
    (number > 0).then(|| Duration::from_secs(number.saturating_mul(seconds_each)))
}

/// Whether `rights` name a network resource (`true`) or a file (`false`).
///
/// # Errors
///
/// Fails if they name both: no resource is a file and a host at once.
pub(crate) fn is_for_a_host(rights: Rights) -> Result<bool, String> {
    if rights == Rights::CONNECT {
        Ok(true)
    } else if rights.contains(Rights::CONNECT) {
        Err("c is for hosts and r, w, x are for files: grant them separately".to_owned())
    } else {
        Ok(false)
    }
}

/// The file or folder a `/grant` names.
///
/// The path is taken relative to the workspace, as the tools take theirs, and links and `..`
/// are followed now: a capability names a file by the path the kernel will see. A path ending
/// in `/**` means the folder and everything below it.
///
/// # Errors
///
/// Fails, with a message for the user, if the path cannot be followed or is too long.
pub(crate) fn file(workspace: &Path, target: &str) -> Result<Resource, String> {
    let (path, subtree) = match target.strip_suffix("/**") {
        Some("") => ("/", true),
        Some(folder) => (folder, true),
        None => (target, false),
    };
    let real = resolve(workspace, Path::new(path))?;
    let path = AbsPath::new(&real).map_err(|error| error.to_string())?;
    Ok(if subtree {
        Resource::subtree(path)
    } else {
        Resource::exact(path)
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn a_line_without_a_slash_is_a_task() {
        assert_eq!(
            parse("  Summarise notes.txt. "),
            Ok(Line::Prompt("Summarise notes.txt.".to_owned()))
        );
        assert_eq!(parse("   "), Ok(Line::Empty));
        // A path in the middle of a sentence does not make it a command.
        assert!(matches!(parse("Read /etc/hostname."), Ok(Line::Prompt(_))));
    }

    #[test]
    fn the_commands_read_as_help_shows_them() {
        assert_eq!(parse("/help"), Ok(Line::Help));
        assert_eq!(parse("/quit"), Ok(Line::Quit));
        assert_eq!(
            parse("/revoke 3"),
            Ok(Line::Revoke(CapabilityId::from_raw(3)))
        );
        assert_eq!(
            parse("/revoke! #3"),
            Ok(Line::RevokeAndStop(CapabilityId::from_raw(3)))
        );
        assert_eq!(
            parse("/revoke #3"),
            Ok(Line::Revoke(CapabilityId::from_raw(3)))
        );
        assert_eq!(
            parse("/grant ../secret.txt r"),
            Ok(Line::Grant {
                target: "../secret.txt".to_owned(),
                rights: Rights::READ,
                lifetime: None,
            })
        );
        // A name with spaces in it: the rights are the last word.
        assert_eq!(
            parse("/grant ../my notes/first  draft.txt rw"),
            Ok(Line::Grant {
                target: "../my notes/first  draft.txt".to_owned(),
                rights: Rights::READ | Rights::WRITE,
                lifetime: None,
            })
        );
        assert_eq!(
            parse("/grant  example.org:443   c"),
            Ok(Line::Grant {
                target: "example.org:443".to_owned(),
                rights: Rights::CONNECT,
                lifetime: None,
            })
        );
    }

    #[test]
    fn a_grant_can_be_for_a_time() {
        let granted = |line: &str| match parse(line) {
            Ok(Line::Grant {
                target,
                rights,
                lifetime,
            }) => (target, rights.to_string(), lifetime),
            other => panic!("{other:?}"),
        };
        assert_eq!(
            granted("/grant ../secret.txt r for 30s"),
            (
                "../secret.txt".to_owned(),
                "r".to_owned(),
                Some(Duration::from_secs(30))
            )
        );
        assert_eq!(
            granted("/grant example.org:443 c for 5m").2,
            Some(Duration::from_secs(300))
        );
        // What is no time is part of the name, and then the last word is no right.
        assert!(parse("/grant notes for 0s").is_err());
        assert!(parse("/grant notes r for a while").is_err());
        // A file can be called that.
        assert_eq!(
            granted("/grant wait for it r"),
            ("wait for it".to_owned(), "r".to_owned(), None)
        );
    }

    #[test]
    fn a_command_written_wrong_says_how_it_is_written() {
        assert!(
            parse("/grant ../secret.txt")
                .unwrap_err()
                .starts_with("usage: /grant")
        );
        assert!(parse("/grant").unwrap_err().starts_with("usage: /grant"));
        assert!(
            parse("/grant ../secret.txt read")
                .unwrap_err()
                .contains("is no right")
        );
        assert!(parse("/revoke").unwrap_err().starts_with("usage: /revoke"));
        assert!(parse("/revoke one").unwrap_err().contains("`one`"));
        assert_eq!(
            parse("/caps").unwrap_err(),
            "/caps is not a command: try /help"
        );
    }

    #[test]
    fn the_rights_say_whether_a_file_or_a_host_is_meant() {
        assert_eq!(is_for_a_host(Rights::CONNECT), Ok(true));
        assert_eq!(is_for_a_host(Rights::READ | Rights::EXEC), Ok(false));
        assert!(is_for_a_host(Rights::READ | Rights::CONNECT).is_err());
    }

    #[test]
    fn a_granted_path_is_the_one_the_kernel_will_see() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let workspace = root.join("workspace");
        fs::create_dir(&workspace).unwrap();
        fs::write(root.join("secret.txt"), "").unwrap();

        let secret = file(&workspace, "../secret.txt").unwrap();
        assert_eq!(
            secret.to_string(),
            root.join("secret.txt").display().to_string()
        );
        let folder = file(&workspace, "../**").unwrap();
        assert_eq!(folder.to_string(), format!("{}/**", root.display()));
        assert_eq!(file(&workspace, "/usr/**").unwrap().to_string(), "/usr/**");
        assert_eq!(file(&workspace, "/**").unwrap().to_string(), "/**");
        // A file that does not exist yet can be granted: it may be about to be written.
        let new = file(&workspace, "out.txt").unwrap();
        assert_eq!(
            new.to_string(),
            workspace.join("out.txt").display().to_string()
        );
    }
}
