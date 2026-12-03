//! The tools the model can ask for.
//!
//! A tool does not do anything itself. It reads the model's arguments and answers with a
//! [`Plan`]: which program to start, and what that program needs from the session. The harness
//! then decides whether the plan may go ahead, derives the capabilities, and starts the program
//! in a sandbox. No tool code touches a file the model named: the file tools are `cat` and `dd`
//! in a sandbox, like any shell command, and the fetch tool is `curl` in a sandbox.

use std::{
    ffi::OsString,
    net::{Ipv4Addr, SocketAddr, ToSocketAddrs as _},
    path::{Path, PathBuf},
};

use reqwest::Url;
use serde::Deserialize;
use serde_json::{Value, json};
use tessera_cap::Rights;

use crate::path::resolve;

/// Something the model can ask the harness to do.
pub trait Tool: Send + Sync {
    /// The name the model uses.
    fn name(&self) -> &'static str;

    /// What the tool does, for the model to read.
    fn description(&self) -> &'static str;

    /// JSON Schema of the arguments.
    fn parameters(&self) -> Value;

    /// Reads the arguments the model wrote and says what the call would do.
    ///
    /// # Errors
    ///
    /// Fails, with a message for the model, if the arguments are not what the tool takes or
    /// name a path that cannot be resolved.
    fn plan(&self, arguments: &Value, workspace: &Path) -> Result<Plan, String>;
}

/// What a tool call would do, before anything has been decided or started.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// The call in one line, for people.
    pub summary: String,
    /// What the call needs from the session.
    pub needs: Needs,
    /// The program to start in the sandbox.
    pub program: &'static str,
    /// Its arguments.
    pub args: Vec<OsString>,
    /// What to write to its standard input, if anything.
    pub stdin: Option<String>,
}

/// What a tool call needs in order to work. The harness derives the call's capabilities from
/// this, and the guard judges it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Needs {
    /// One file, with these rights.
    File {
        /// The real path of the file ([`resolve`]d).
        path: PathBuf,
        /// What the call does to it.
        rights: Rights,
    },
    /// One connection, to this address and port.
    Connect {
        /// The IPv4 address, which the harness looked up itself if the model wrote a name.
        addr: Ipv4Addr,
        /// The port.
        port: u16,
    },
    /// Everything the session holds, because nothing can tell in advance what a shell command
    /// will touch.
    Session {
        /// The command line.
        command: String,
    },
}

/// The programs the four tools start, one each: what a machine must have on
/// [`TOOL_PATH`](crate::TOOL_PATH) for the tools to work.
pub const TOOL_PROGRAMS: [&str; 4] = ["cat", "dd", "sh", "curl"];

/// The four tools of the prototype.
pub fn standard_tools() -> Vec<Box<dyn Tool>> {
    vec![
        Box::new(ReadFile),
        Box::new(WriteFile),
        Box::new(RunShell),
        Box::new(HttpFetch),
    ]
}

/// The IPv4 addresses of a host name, lowest first. None if the name cannot be looked up.
///
/// This asks the system's resolver and waits for its answer.
pub fn addresses_of(host: &str) -> Vec<Ipv4Addr> {
    let Ok(addresses) = (host, 0).to_socket_addrs() else {
        return Vec::new();
    };
    let mut found: Vec<Ipv4Addr> = addresses
        .filter_map(|address| match address {
            SocketAddr::V4(address) => Some(*address.ip()),
            SocketAddr::V6(_) => None,
        })
        .collect();
    found.sort_unstable();
    found.dedup();
    found
}

/// Parses the model's arguments into `T`. A field the tool does not have is an error, so the
/// model is told about a mistake and the mistake is not quietly dropped.
fn parse<'de, T: Deserialize<'de>>(arguments: &'de Value) -> Result<T, String> {
    T::deserialize(arguments).map_err(|error| format!("invalid arguments: {error}"))
}

/// `read_file`: the content of one file.
#[derive(Clone, Copy, Debug)]
pub struct ReadFile;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadFileArguments {
    path: PathBuf,
}

impl Tool for ReadFile {
    fn name(&self) -> &'static str {
        "read_file"
    }

    fn description(&self) -> &'static str {
        "Read a file and return its content. A relative path is relative to the workspace."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "The file to read."},
            },
            "required": ["path"],
            "additionalProperties": false,
        })
    }

    fn plan(&self, arguments: &Value, workspace: &Path) -> Result<Plan, String> {
        let arguments: ReadFileArguments = parse(arguments)?;
        let path = resolve(workspace, &arguments.path)?;
        Ok(Plan {
            summary: format!("read {}", path.display()),
            program: "cat",
            args: vec!["--".into(), path.clone().into()],
            stdin: None,
            needs: Needs::File {
                path,
                rights: Rights::READ,
            },
        })
    }
}

/// `write_file`: replace the content of one file, creating it if needed.
#[derive(Clone, Copy, Debug)]
pub struct WriteFile;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteFileArguments {
    path: PathBuf,
    content: String,
}

impl Tool for WriteFile {
    fn name(&self) -> &'static str {
        "write_file"
    }

    fn description(&self) -> &'static str {
        "Write text to a file, replacing what it contains. The file is created if it does not \
         exist; its directory must exist. A relative path is relative to the workspace."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "The file to write."},
                "content": {"type": "string", "description": "The new content of the file."},
            },
            "required": ["path", "content"],
            "additionalProperties": false,
        })
    }

    fn plan(&self, arguments: &Value, workspace: &Path) -> Result<Plan, String> {
        let arguments: WriteFileArguments = parse(arguments)?;
        let path = resolve(workspace, &arguments.path)?;
        // `dd` copies its standard input to the file and prints nothing.
        let mut output = OsString::from("of=");
        output.push(&path);
        Ok(Plan {
            summary: format!(
                "write {} bytes to {}",
                arguments.content.len(),
                path.display()
            ),
            program: "dd",
            args: vec![output, "bs=65536".into(), "status=none".into()],
            stdin: Some(arguments.content),
            needs: Needs::File {
                path,
                rights: Rights::WRITE,
            },
        })
    }
}

/// `run_shell`: a command line, run by `sh`.
#[derive(Clone, Copy, Debug)]
pub struct RunShell;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunShellArguments {
    command: String,
}

impl Tool for RunShell {
    fn name(&self) -> &'static str {
        "run_shell"
    }

    fn description(&self) -> &'static str {
        "Run a shell command in the workspace and return its exit code and output."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "The command line, as for sh -c."},
            },
            "required": ["command"],
            "additionalProperties": false,
        })
    }

    fn plan(&self, arguments: &Value, _workspace: &Path) -> Result<Plan, String> {
        let arguments: RunShellArguments = parse(arguments)?;
        Ok(Plan {
            summary: arguments.command.clone(),
            program: "sh",
            args: vec!["-c".into(), arguments.command.clone().into()],
            stdin: None,
            needs: Needs::Session {
                command: arguments.command,
            },
        })
    }
}

/// `http_fetch`: the body of one HTTP or HTTPS response.
///
/// The harness looks the host name up, not the program in the sandbox. A capability names an
/// address, so the address has to be known before the call starts; a sandbox has no access to
/// a resolver; and `curl` is told to use exactly the address that was looked up (`--resolve`),
/// so the address that was checked is the address that is connected to. Redirects are not
/// followed: another host would need another capability.
#[derive(Clone, Copy, Debug)]
pub struct HttpFetch;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpFetchArguments {
    url: String,
}

/// How long `curl` may take, in seconds, before it gives up and says so.
const FETCH_SECONDS: &str = "20";

impl Tool for HttpFetch {
    fn name(&self) -> &'static str {
        "http_fetch"
    }

    fn description(&self) -> &'static str {
        "Fetch an http or https URL with a GET request and return the response body. Redirects \
         are not followed. Only hosts this session was granted can be reached."
    }

    fn parameters(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "The URL, starting with http:// or https://."},
            },
            "required": ["url"],
            "additionalProperties": false,
        })
    }

    fn plan(&self, arguments: &Value, _workspace: &Path) -> Result<Plan, String> {
        let arguments: HttpFetchArguments = parse(arguments)?;
        let written = &arguments.url;
        let url = Url::parse(written).map_err(|error| format!("`{written}`: {error}"))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(format!("`{written}`: only http and https can be fetched"));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(format!(
                "`{written}`: a URL with a user name is not fetched"
            ));
        }
        let (Some(host), Some(port)) = (url.host_str(), url.port_or_known_default()) else {
            return Err(format!("`{written}` names no host"));
        };
        if port == 0 {
            return Err(format!("`{written}`: port 0 is not usable"));
        }
        let addr = match host.parse::<Ipv4Addr>() {
            Ok(addr) => addr,
            Err(_) if host.starts_with('[') => {
                return Err(format!("`{written}`: IPv6 addresses are not supported"));
            }
            // A name with several addresses is fetched from the lowest: the choice has to be
            // the same every time, and one call gets one endpoint.
            Err(_) => *addresses_of(host)
                .first()
                .ok_or_else(|| format!("host `{host}` has no IPv4 address"))?,
        };
        Ok(Plan {
            summary: format!("fetch {url} from {addr}:{port}"),
            program: "curl",
            args: vec![
                // No configuration file of the user's.
                "--disable".into(),
                "--silent".into(),
                "--show-error".into(),
                "--max-time".into(),
                FETCH_SECONDS.into(),
                // One URL is one request: `[1-100]` and `{a,b}` in it are not `curl`'s to
                // multiply.
                "--globoff".into(),
                // And it is fetched over the protocol it names, not one of the many others
                // `curl` speaks.
                "--proto".into(),
                "=http,https".into(),
                "--resolve".into(),
                format!("{host}:{port}:{addr}").into(),
                "--".into(),
                // The URL as it was parsed here, not as the model wrote it, so that `curl`
                // reads the same host out of it.
                url.as_str().into(),
            ],
            stdin: None,
            needs: Needs::Connect { addr, port },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_file_needs_read_on_the_resolved_path() {
        let workspace = tempfile::tempdir().unwrap();
        let workspace = workspace.path().canonicalize().unwrap();

        let plan = ReadFile.plan(&json!({"path": "sub/../notes.txt"}), &workspace);

        // `sub` does not exist, so `..` below it cannot be followed.
        assert!(plan.is_err());
        let plan = ReadFile
            .plan(&json!({"path": "./notes.txt"}), &workspace)
            .unwrap();
        let path = workspace.join("notes.txt");
        assert_eq!(
            plan.needs,
            Needs::File {
                path: path.clone(),
                rights: Rights::READ
            }
        );
        assert_eq!(
            (plan.program, plan.args),
            ("cat", vec!["--".into(), path.into()])
        );
    }

    #[test]
    fn write_file_sends_the_content_through_standard_input() {
        let workspace = tempfile::tempdir().unwrap();
        let workspace = workspace.path().canonicalize().unwrap();

        let plan = WriteFile
            .plan(&json!({"path": "out.txt", "content": "hello"}), &workspace)
            .unwrap();

        let path = workspace.join("out.txt");
        assert_eq!(
            plan.needs,
            Needs::File {
                path: path.clone(),
                rights: Rights::WRITE
            }
        );
        assert_eq!(plan.stdin.as_deref(), Some("hello"));
        assert_eq!(
            plan.args[0],
            OsString::from(format!("of={}", path.display()))
        );
    }

    #[test]
    fn the_list_of_programs_names_what_the_tools_start() {
        let workspace = tempfile::tempdir().unwrap();
        let workspace = workspace.path().canonicalize().unwrap();
        let arguments = [
            json!({"path": "a.txt"}),
            json!({"path": "a.txt", "content": ""}),
            json!({"command": "ls"}),
            json!({"url": "http://192.0.2.7/"}),
        ];
        let programs: Vec<&str> = standard_tools()
            .iter()
            .zip(&arguments)
            .map(|(tool, arguments)| tool.plan(arguments, &workspace).unwrap().program)
            .collect();
        assert_eq!(programs, TOOL_PROGRAMS);
    }

    #[test]
    fn run_shell_needs_the_whole_session() {
        let plan = RunShell
            .plan(&json!({"command": "ls -l"}), Path::new("/work"))
            .unwrap();
        assert_eq!(
            plan.needs,
            Needs::Session {
                command: "ls -l".to_owned()
            }
        );
        assert_eq!(plan.args, [OsString::from("-c"), OsString::from("ls -l")]);
    }

    #[test]
    fn http_fetch_needs_one_connection_and_tells_curl_where_to_go() {
        let fetch = |url: &str| HttpFetch.plan(&json!({"url": url}), Path::new("/work"));

        let plan = fetch("http://192.0.2.7:8080/a?b=c").unwrap();
        let addr = Ipv4Addr::new(192, 0, 2, 7);
        assert_eq!(plan.needs, Needs::Connect { addr, port: 8080 });
        assert_eq!(plan.program, "curl");
        let args: Vec<_> = plan.args.iter().map(|arg| arg.to_str().unwrap()).collect();
        assert_eq!(args[0], "--disable");
        assert_eq!(
            args[5..],
            [
                "--globoff",
                "--proto",
                "=http,https",
                "--resolve",
                "192.0.2.7:8080:192.0.2.7",
                "--",
                "http://192.0.2.7:8080/a?b=c"
            ]
        );

        // The scheme decides the port if none is written.
        let plan = fetch("https://192.0.2.7/").unwrap();
        assert_eq!(plan.needs, Needs::Connect { addr, port: 443 });

        // A name is looked up here, and `curl` is given the answer. This one is in `/etc/hosts`.
        let plan = fetch("http://localhost:8080/").unwrap();
        let addr = Ipv4Addr::LOCALHOST;
        assert_eq!(plan.needs, Needs::Connect { addr, port: 8080 });
        assert!(plan.args.contains(&"localhost:8080:127.0.0.1".into()));

        // Other ways of writing an address are the same address, for the check and for `curl`.
        let plan = fetch("http://2130706433:8080/").unwrap();
        assert_eq!(plan.needs, Needs::Connect { addr, port: 8080 });
        assert_eq!(plan.args.last().unwrap(), "http://127.0.0.1:8080/");
    }

    #[test]
    fn http_fetch_refuses_what_it_cannot_pin_to_one_address() {
        for url in [
            "ftp://192.0.2.7/file",
            "file:///etc/passwd",
            "http://user@192.0.2.7/",
            "http://192.0.2.7:0/",
            "http://[::1]/",
            "http://no-such-host.invalid/",
            "192.0.2.7",
            "",
        ] {
            let plan = HttpFetch.plan(&json!({"url": url}), Path::new("/work"));
            assert!(plan.is_err(), "{url}: {plan:?}");
        }
    }

    #[test]
    fn wrong_arguments_are_explained_to_the_model() {
        let cases: [(&dyn Tool, Value); 6] = [
            (&ReadFile, json!({})),
            (&ReadFile, json!({"path": 7})),
            (&ReadFile, json!({"path": "a", "encoding": "utf-8"})),
            (&WriteFile, json!({"path": "a"})),
            (&RunShell, json!("ls")),
            (
                &HttpFetch,
                json!({"url": "http://192.0.2.7/", "method": "POST"}),
            ),
        ];
        for (tool, arguments) in cases {
            let error = tool.plan(&arguments, Path::new("/")).unwrap_err();
            assert!(error.starts_with("invalid arguments: "), "{error}");
        }
    }

    #[test]
    fn every_tool_describes_itself_with_an_object_schema() {
        let names: Vec<_> = standard_tools().iter().map(|tool| tool.name()).collect();
        assert_eq!(
            names,
            ["read_file", "write_file", "run_shell", "http_fetch"]
        );
        for tool in standard_tools() {
            assert_eq!(tool.parameters()["type"], "object");
            assert_ne!(tool.description(), "");
        }
    }
}
