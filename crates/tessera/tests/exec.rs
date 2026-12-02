//! `tessera exec` as a program, without privileges and so without the kernel side.

#![expect(
    clippy::unwrap_used,
    reason = "helpers shared by tests may panic the way tests do"
)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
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
    fn exec(&self, arguments: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_tessera"))
            .current_dir(&self.dir)
            .args(["exec", "--prompt", "Do the task.", "--enforcer", "none"])
            .args(arguments)
            .output()
            .unwrap()
    }

    /// The one run directory under `runs/`.
    fn run_dir(&self) -> PathBuf {
        let mut runs: Vec<_> = fs::read_dir(self.dir.join("runs"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(runs.len(), 1, "{runs:?}");
        runs.remove(0)
    }

    fn events(&self) -> Vec<Value> {
        let text = fs::read_to_string(self.run_dir().join("events.jsonl")).unwrap();
        text.lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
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
