//! The tools the model can ask for.
//!
//! A tool does not do anything itself. It reads the model's arguments and answers with a
//! [`Plan`]: which program to start, and what that program needs from the session. The harness
//! then decides whether the plan may go ahead, derives the capabilities, and starts the program
//! in a sandbox. No tool code touches a file the model named: the file tools are `cat` and `dd`
//! in a sandbox, like any shell command.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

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
    /// Everything the session holds, because nothing can tell in advance what a shell command
    /// will touch.
    Session {
        /// The command line.
        command: String,
    },
}

/// The three tools of the prototype.
pub fn standard_tools() -> Vec<Box<dyn Tool>> {
    vec![Box::new(ReadFile), Box::new(WriteFile), Box::new(RunShell)]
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
    fn wrong_arguments_are_explained_to_the_model() {
        let cases: [(&dyn Tool, Value); 5] = [
            (&ReadFile, json!({})),
            (&ReadFile, json!({"path": 7})),
            (&ReadFile, json!({"path": "a", "encoding": "utf-8"})),
            (&WriteFile, json!({"path": "a"})),
            (&RunShell, json!("ls")),
        ];
        for (tool, arguments) in cases {
            let error = tool.plan(&arguments, Path::new("/")).unwrap_err();
            assert!(error.starts_with("invalid arguments: "), "{error}");
        }
    }

    #[test]
    fn every_tool_describes_itself_with_an_object_schema() {
        let names: Vec<_> = standard_tools().iter().map(|tool| tool.name()).collect();
        assert_eq!(names, ["read_file", "write_file", "run_shell"]);
        for tool in standard_tools() {
            assert_eq!(tool.parameters()["type"], "object");
            assert_ne!(tool.description(), "");
        }
    }
}
