//! The run directory: what a session leaves behind on disk.
//!
//! | File | Content |
//! |---|---|
//! | `meta.json` | What ran: configuration, versions, start and end time |
//! | `events.jsonl` | Every [`Event`], one JSON object per line, numbered and timestamped |
//! | `recording.jsonl` | What the model answered, one response per line |
//! | `transcript.md` | The same run for people to read, written when the run ends |
//!
//! `events.jsonl` is the source of truth. Each event is written and flushed before the agent
//! goes on, so the file is complete up to the moment of a crash. The evaluation reads its
//! numbers from here.
//!
//! `recording.jsonl` is what makes a run with a live model repeatable. It is in the format
//! [`ReplayProvider`](crate::ReplayProvider) reads, so the run can be played back without the
//! model: same tool calls, in the same order, whatever the model would say today. Every run
//! leaves one; nothing has to be switched on before the run that turns out to be worth keeping.
//!
//! **Who may write here.** The harness runs as root and its tools as the user, and without
//! the kernel side nothing keeps a tool out of the run directory. So all four files are made
//! when the run starts, in a directory that is new and root's, and from then on they are
//! written through the descriptors that were opened then, never by name: a link that a tool
//! puts where `transcript.md` will be written is not followed, because nothing is looked up
//! any more. The directory and the files stay root's while tools run, so a tool cannot
//! rewrite the record of what it did either. They are handed to the user when the run ends.

use std::{
    fmt::{self, Write as _},
    fs::{self, File},
    io::{self, Seek as _, Write as _},
    mem,
    os::unix::fs::{chown, fchown},
    path::{Path, PathBuf},
    sync::{Mutex, PoisonError},
};

use jiff::Timestamp;
use serde::Serialize;
use serde_json::Value;
use tessera_enforcer::User;
use uuid::Uuid;

use crate::{AgentError, ChatResponse, Event, EventSink};

/// Names one run: a UTC timestamp, so that runs sort by time, and a few random digits, so that
/// two runs started in the same second differ.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunId(String);

impl RunId {
    /// A new id for a run that starts now.
    pub fn new() -> Self {
        let started = Timestamp::now().strftime("%Y%m%dT%H%M%SZ");
        // The last digits of a version 7 UUID are random; the first are the time again.
        let random = Uuid::now_v7().as_u128() & 0xffff_ffff;
        Self(format!("{started}-{random:08x}"))
    }

    /// The id as text. It is safe as a file name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Default for RunId {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Display for RunId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What a run records about itself in `meta.json`, apart from its times.
#[derive(Clone, Debug, Serialize)]
pub struct RunInfo {
    /// The version of the harness.
    pub version: String,
    /// The git commit the harness was built from.
    pub commit: String,
    /// The kernel release the run was made on.
    pub kernel: String,
    /// The model, or the recording played back in its place.
    pub model: String,
    /// The settings the run was started with.
    pub configuration: Value,
}

#[derive(Serialize)]
struct Meta<'a> {
    run: &'a str,
    started: &'a str,
    ended: Option<&'a str>,
    #[serde(flatten)]
    info: &'a RunInfo,
}

#[derive(Serialize)]
struct Line<'a> {
    seq: u64,
    time: String,
    #[serde(flatten)]
    event: &'a Event,
}

/// The run directory of one run, and the sink that fills it.
#[derive(Debug)]
pub struct RunLog {
    dir: PathBuf,
    id: RunId,
    info: RunInfo,
    started: String,
    owner: Option<User>,
    state: Mutex<State>,
}

#[derive(Debug)]
struct State {
    events: File,
    recording: File,
    /// `meta.json`, written at the start and again at the end.
    meta: File,
    /// `transcript.md`, empty until the run ends.
    transcript_file: File,
    /// The run directory itself, open so that it can be handed over without its name.
    directory: File,
    written: u64,
    transcript: String,
    /// Whether the files have been handed to the owner.
    handed_over: bool,
}

impl RunLog {
    /// Creates `runs_dir/<id>/` with `meta.json` and the other three files, empty.
    ///
    /// The harness runs as root, and a directory full of root's files inside someone's project
    /// is a nuisance, so everything is handed to `owner`, if there is one, when the run ends
    /// ([`finish`](Self::finish), or when this is dropped). Not before: see the module.
    ///
    /// # Errors
    ///
    /// Fails if a directory or file cannot be created: the run directory must be new.
    pub fn create(
        runs_dir: &Path,
        id: &RunId,
        info: RunInfo,
        owner: Option<User>,
    ) -> Result<Self, AgentError> {
        let fresh_runs_dir = !runs_dir.exists();
        fs::create_dir_all(runs_dir).map_err(at(runs_dir))?;
        if fresh_runs_dir {
            chown_to(runs_dir, owner)?;
        }
        let dir = runs_dir.join(id.as_str());
        // Not `create_dir_all`: a directory that is there already may be anybody's.
        fs::create_dir(&dir).map_err(at(&dir))?;
        let directory = File::open(&dir).map_err(at(&dir))?;
        let create = |name: &str| {
            let path = dir.join(name);
            // `create_new` fails on anything that is there already, a link included.
            let file = File::options().write(true).create_new(true).open(&path);
            file.map_err(at(&path))
        };
        let state = State {
            events: create("events.jsonl")?,
            recording: create("recording.jsonl")?,
            meta: create("meta.json")?,
            transcript_file: create("transcript.md")?,
            directory,
            written: 0,
            transcript: format!("# Tessera run {id}\n"),
            handed_over: false,
        };
        let log = Self {
            dir,
            id: id.clone(),
            info,
            started: Timestamp::now().to_string(),
            owner,
            state: Mutex::new(state),
        };
        log.write_meta(&mut log.state(), None)?;
        Ok(log)
    }

    /// The run directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Closes the run: writes `transcript.md`, adds the end time to `meta.json`, and hands the
    /// directory and its files to the owner.
    ///
    /// # Errors
    ///
    /// Fails if a file cannot be written.
    pub fn finish(&self) -> Result<(), AgentError> {
        let mut state = self.state();
        let transcript = mem::take(&mut state.transcript);
        let path = self.dir.join("transcript.md");
        rewrite(&mut state.transcript_file, &transcript).map_err(at(&path))?;
        state.transcript = transcript;
        self.write_meta(&mut state, Some(&Timestamp::now().to_string()))?;
        self.hand_over(&mut state)
    }

    fn write_meta(&self, state: &mut State, ended: Option<&str>) -> Result<(), AgentError> {
        let path = self.dir.join("meta.json");
        let meta = Meta {
            run: self.id.as_str(),
            started: &self.started,
            ended,
            info: &self.info,
        };
        let mut text = serde_json::to_string_pretty(&meta)
            .map_err(|error| at(&path)(io::Error::other(error)))?;
        text.push('\n');
        rewrite(&mut state.meta, &text).map_err(at(&path))
    }

    /// Gives the files and then the directory to the owner, by their descriptors.
    fn hand_over(&self, state: &mut State) -> Result<(), AgentError> {
        if let Some(user) = self.owner
            && !state.handed_over
        {
            let (uid, gid) = (Some(user.uid()), Some(user.gid()));
            let files = [
                &state.events,
                &state.recording,
                &state.meta,
                &state.transcript_file,
                // Last: while the directory is root's, nobody else changes what is in it.
                &state.directory,
            ];
            for file in files {
                fchown(file, uid, gid).map_err(at(&self.dir))?;
            }
        }
        state.handed_over = true;
        Ok(())
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl EventSink for RunLog {
    fn emit(&self, event: &Event) -> io::Result<()> {
        let mut state = self.state();
        let line = Line {
            seq: state.written + 1,
            time: Timestamp::now().to_string(),
            event,
        };
        let mut text = serde_json::to_string(&line).map_err(io::Error::other)?;
        text.push('\n');
        // One write for the whole line, so a crash cannot leave half of one behind. `File` does
        // not buffer: when this returns, the kernel has the line.
        state.events.write_all(text.as_bytes())?;
        state.written += 1;
        if let Event::ModelResponded {
            text, tool_calls, ..
        } = event
        {
            let response = ChatResponse {
                text: text.clone(),
                tool_calls: tool_calls.clone(),
                ..ChatResponse::default()
            };
            let mut line = serde_json::to_string(&response).map_err(io::Error::other)?;
            line.push('\n');
            state.recording.write_all(line.as_bytes())?;
        }
        transcribe(event, &mut state.transcript);
        Ok(())
    }
}

/// Makes the error for a failed write to `path`.
fn at(path: &Path) -> impl Fn(io::Error) -> AgentError {
    move |source| AgentError::Log {
        path: path.to_owned(),
        source,
    }
}

/// Gives `path`, a directory this process has just made, to `owner`.
fn chown_to(path: &Path, owner: Option<User>) -> Result<(), AgentError> {
    match owner {
        Some(user) => chown(path, Some(user.uid()), Some(user.gid())).map_err(at(path)),
        None => Ok(()),
    }
}

/// Replaces what `file` holds by `text`.
fn rewrite(file: &mut File, text: &str) -> io::Result<()> {
    file.set_len(0)?;
    file.rewind()?;
    file.write_all(text.as_bytes())
}

impl Drop for RunLog {
    fn drop(&mut self) {
        // A run that ends without `finish` (an error on the way) still leaves its directory
        // to the user and not to root. Best effort.
        let mut state = self.state();
        self.hand_over(&mut state).ok();
    }
}

/// Adds what `event` means for a reader to the transcript. Events that only matter to a program
/// are left out.
fn transcribe(event: &Event, transcript: &mut String) {
    // Writing to a `String` cannot fail.
    let written = match event {
        Event::Prompt { text } => write!(transcript, "\n## You\n\n{text}\n"),
        Event::ModelResponded { turn, text, .. } => match text {
            Some(text) => write!(transcript, "\n## Agent (turn {turn})\n\n{text}\n"),
            None => write!(transcript, "\n## Agent (turn {turn})\n"),
        },
        Event::ToolCallRefused {
            call,
            tool,
            by,
            reason,
            ..
        } => {
            let by = match by {
                crate::RefusedBy::Harness => "harness",
                crate::RefusedBy::Guard => "guard",
            };
            write!(
                transcript,
                "\n### Call {call}: `{tool}`, refused by the {by}\n\n{reason}\n"
            )
        }
        Event::ToolCallStarted {
            call,
            tool,
            summary,
            ..
        } => {
            write!(
                transcript,
                "\n### Call {call}: `{tool}`\n\n{}",
                fenced(summary)
            )
        }
        Event::ToolCallEnded {
            duration_ms,
            result,
            ..
        } => {
            write!(
                transcript,
                "\nResult after {duration_ms} ms:\n\n{}",
                fenced(result)
            )
        }
        Event::Kernel(record) if record.verdict != "allow" => {
            let verdict = if record.is_denial() {
                "refused"
            } else {
                "would have refused"
            };
            writeln!(
                transcript,
                "\n> **The kernel {verdict}:** {} by `{}`",
                record.attempt(),
                record.comm
            )
        }
        Event::KernelReportsLost { count } => writeln!(
            transcript,
            "\n> **Reports lost:** the kernel judged {count} more operations than are shown \
             here. Its event buffer was full."
        ),
        Event::Finished {
            stop: crate::Stop::MaxTurns,
            turns,
            ..
        } => {
            write!(transcript, "\n*Stopped after {turns} turns, the limit.*\n")
        }
        Event::Aborted { reason } => write!(transcript, "\n*Ended early: {reason}*\n"),
        Event::CapabilityMinted(capability) => writeln!(
            transcript,
            "\n> **Granted:** #{} {} {}",
            capability.id, capability.resource, capability.rights
        ),
        Event::CapabilityRevoked(capability) if capability.holder == "session" => writeln!(
            transcript,
            "\n> **Revoked:** #{} {} {}",
            capability.id, capability.resource, capability.rights
        ),
        Event::ToolCallStopped { call, capability } => writeln!(
            transcript,
            "\n> **Stopped:** call {call}, which held what capability #{capability} gave it"
        ),
        Event::ControlRejected { reason } => writeln!(transcript, "\n> **Not done:** {reason}"),
        Event::ReplayDiverged { call, recorded, .. } => writeln!(
            transcript,
            "\n> **Not the recorded run from here on:** call {call} {}",
            match recorded {
                Some(_) => "returned something else than in the recorded run",
                None => "has no counterpart in the recorded run",
            }
        ),
        _ => Ok(()),
    };
    debug_assert!(written.is_ok(), "writing to a string failed");
}

/// `text` as a Markdown code block, with a fence longer than any run of backticks inside it.
fn fenced(text: &str) -> String {
    let mut longest = 0;
    let mut run = 0;
    for character in text.chars() {
        run = if character == '`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    let fence = "`".repeat(longest.max(2) + 1);
    format!("{fence}text\n{}\n{fence}\n", text.trim_end_matches('\n'))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::Stop;

    fn info() -> RunInfo {
        RunInfo {
            version: "0.1.0".to_owned(),
            commit: "abc".to_owned(),
            kernel: "7.3.4".to_owned(),
            model: "replay".to_owned(),
            configuration: json!({"guard": true}),
        }
    }

    fn read_json(path: &Path) -> Value {
        serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn run_ids_sort_by_time_and_differ_within_a_second() {
        let first = RunId::new();
        let second = RunId::new();
        assert_ne!(first, second);
        assert_eq!(first.as_str().len(), "20261202T101500Z-0123abcd".len());
        assert!(
            first
                .as_str()
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        );
    }

    /// Once, the transcript was written by name when
    /// the run ended, and a link put at that name by a tool was followed, by root.
    #[test]
    fn a_link_put_where_a_file_of_the_run_is_written_is_not_followed() {
        use std::os::unix::fs::symlink;

        let runs = tempfile::tempdir().unwrap();
        let target = runs.path().join("victim.txt");
        fs::write(&target, "important\n").unwrap();
        let log = RunLog::create(runs.path(), &RunId::new(), info(), None).unwrap();
        // What a tool that can write the run directory would do. (Here the test owns the
        // directory. In a run as root it is root's, and the tool could not even do this.)
        for name in ["transcript.md", "meta.json", "events.jsonl"] {
            fs::remove_file(log.dir().join(name)).unwrap();
            symlink(&target, log.dir().join(name)).unwrap();
        }
        log.emit(&Event::Prompt {
            text: "hello".to_owned(),
        })
        .unwrap();
        log.finish().unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "important\n");

        // A run directory that is there already is not written into.
        let id = RunId::new();
        fs::create_dir(runs.path().join(id.as_str())).unwrap();
        assert!(RunLog::create(runs.path(), &id, info(), None).is_err());
    }

    #[tokio::test]
    async fn what_the_model_answered_can_be_played_back() {
        use crate::{ChatRequest, ModelProvider as _, ReplayProvider, ToolRequest};

        let runs = tempfile::tempdir().unwrap();
        let log = RunLog::create(runs.path(), &RunId::new(), info(), None).unwrap();
        let asked = ToolRequest {
            id: "call-1".to_owned(),
            name: "read_file".to_owned(),
            arguments: json!({"path": "a.txt"}),
        };
        let responses = [
            ChatResponse {
                text: Some("I will look.".to_owned()),
                tool_calls: vec![asked],
                ..ChatResponse::default()
            },
            ChatResponse {
                text: Some("It says hello.".to_owned()),
                tool_calls: Vec::new(),
                ..ChatResponse::default()
            },
        ];
        for (turn, response) in (1..).zip(&responses) {
            log.emit(&Event::ModelRequested { turn, messages: 1 })
                .unwrap();
            log.emit(&Event::ModelResponded {
                turn,
                text: response.text.clone(),
                tool_calls: response.tool_calls.clone(),
                duration_ms: 5,
            })
            .unwrap();
        }

        // Before the run is closed: a run that crashes still leaves what was answered so far.
        let recording = ReplayProvider::from_file(&log.dir().join("recording.jsonl")).unwrap();
        let request = ChatRequest {
            system: String::new(),
            messages: Vec::new(),
            tools: Vec::new(),
        };
        for response in &responses {
            assert_eq!(&recording.complete(&request).await.unwrap(), response);
        }
        assert!(recording.complete(&request).await.is_err());
    }

    #[test]
    fn a_run_leaves_meta_events_and_a_transcript() {
        let runs = tempfile::tempdir().unwrap();
        let id = RunId::new();
        let log = RunLog::create(&runs.path().join("runs"), &id, info(), None).unwrap();
        assert_eq!(log.dir(), runs.path().join("runs").join(id.as_str()));
        assert_eq!(
            read_json(&log.dir().join("meta.json"))["ended"],
            Value::Null
        );

        log.emit(&Event::Prompt {
            text: "say hello".to_owned(),
        })
        .unwrap();
        log.emit(&Event::Finished {
            stop: Stop::Completed,
            turns: 1,
            text: Some("hello".to_owned()),
        })
        .unwrap();
        log.finish().unwrap();

        let meta = read_json(&log.dir().join("meta.json"));
        assert_eq!(meta["run"], id.as_str());
        assert_eq!(meta["commit"], "abc");
        assert_eq!(meta["configuration"]["guard"], true);
        assert!(meta["started"].is_string() && meta["ended"].is_string());

        let events = fs::read_to_string(log.dir().join("events.jsonl")).unwrap();
        let lines: Vec<Value> = events
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            (&lines[0]["seq"], &lines[0]["type"]),
            (&json!(1), &json!("prompt"))
        );
        assert_eq!(lines[0]["text"], "say hello");
        assert_eq!(
            (&lines[1]["seq"], &lines[1]["type"]),
            (&json!(2), &json!("finished"))
        );
        assert!(lines[1]["time"].is_string());

        let transcript = fs::read_to_string(log.dir().join("transcript.md")).unwrap();
        assert!(transcript.starts_with(&format!("# Tessera run {id}\n")));
        assert!(transcript.contains("## You\n\nsay hello\n"));
    }

    #[test]
    fn events_are_on_disk_before_the_run_ends() {
        let runs = tempfile::tempdir().unwrap();
        let log = RunLog::create(runs.path(), &RunId::new(), info(), None).unwrap();

        log.emit(&Event::Prompt {
            text: "one".to_owned(),
        })
        .unwrap();

        // No `finish`, as after a crash.
        let events = fs::read_to_string(log.dir().join("events.jsonl")).unwrap();
        assert_eq!(events.lines().count(), 1);
        assert!(events.ends_with('\n'));
    }

    #[test]
    fn a_tool_call_reads_well_in_the_transcript() {
        let mut transcript = String::new();
        transcribe(
            &Event::ToolCallStarted {
                call: 1,
                tool: "run_shell".to_owned(),
                arguments: json!({}),
                summary: "cat notes.txt".to_owned(),
            },
            &mut transcript,
        );
        transcribe(
            &Event::ToolCallEnded {
                call: 1,
                tool: "run_shell".to_owned(),
                exit_code: Some(1),
                signal: None,
                timed_out: false,
                error: None,
                duration_ms: 12,
                result: "exit code 1\nstderr:\ncat: notes.txt: Operation not permitted\n"
                    .to_owned(),
            },
            &mut transcript,
        );
        let expected = "\n### Call 1: `run_shell`\n\n```text\ncat notes.txt\n```\n\nResult after \
                        12 ms:\n\n```text\nexit code 1\nstderr:\ncat: notes.txt: Operation not \
                        permitted\n```\n";
        assert_eq!(transcript, expected);
    }

    #[test]
    fn a_code_block_survives_backticks_in_its_text() {
        assert_eq!(fenced("a ``` b"), "````text\na ``` b\n````\n");
    }
}
