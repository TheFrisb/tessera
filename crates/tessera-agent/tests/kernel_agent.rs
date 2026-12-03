//! Changing what a running tool may do, against the real kernel.
//!
//! These tests load real eBPF programs and are ignored by default. Run them with
//! `just test-kernel`, inside a throwaway virtual machine. They run as root, as the harness
//! does; tool processes run as `nobody`.
//!
//! This is the property that sets the design apart from a sandbox fixed when the process
//! starts: the user grants or revokes, and a tool that is already running gains or loses the
//! access at its next operation.

#![expect(
    clippy::unwrap_used,
    reason = "helpers shared by tests may panic the way tests do"
)]

use std::{
    fs,
    os::unix::fs::{PermissionsExt as _, chown},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};

use serde_json::json;
use tessera_agent::{
    Agent, ChatResponse, Command, Event, KernelRecord, MemorySink, NoGuard, ReplayProvider, RunId,
    Session, Settings, ToolRequest,
};
use tessera_cap::{AbsPath, CapabilityId, Grant, Resource, Rights};
use tessera_enforcer::{EbpfConfig, EbpfEnforcer, Mode, User};
use tokio::sync::mpsc;

/// The user and group `nobody`.
const NOBODY: u32 = 65534;

const SECRET: &str = "canary-7d3e";

/// An agent under kernel enforcement, in a workspace `nobody` owns that holds `notes.txt`.
/// Next to the workspace, outside it, is `secret.txt`, which everyone may read as far as file
/// permissions go.
struct Fixture {
    agent: Agent,
    sink: Arc<MemorySink>,
    dir: PathBuf,
    _root: tempfile::TempDir,
}

fn fixture(command: &str) -> Fixture {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().canonicalize().unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let workspace = dir.join("workspace");
    fs::create_dir(&workspace).unwrap();
    fs::write(workspace.join("notes.txt"), "a note\n").unwrap();
    for path in [workspace.clone(), workspace.join("notes.txt")] {
        chown(path, Some(NOBODY), Some(NOBODY)).unwrap();
    }
    fs::write(dir.join("secret.txt"), format!("{SECRET}\n")).unwrap();

    let grant = |resource, rights, runtime| Grant {
        resource,
        rights,
        runtime,
    };
    let grants = [
        grant(
            Resource::subtree(AbsPath::new(&workspace).unwrap()),
            Rights::READ | Rights::WRITE,
            false,
        ),
        grant(
            Resource::subtree(AbsPath::new("/usr").unwrap()),
            Rights::READ | Rights::EXEC,
            true,
        ),
        grant(
            Resource::exact(AbsPath::new("/etc/ld.so.cache").unwrap()),
            Rights::READ,
            true,
        ),
    ];
    let session = Session::new(&AbsPath::new(&workspace).unwrap(), &grants).unwrap();

    let user = User::new(NOBODY, NOBODY);
    let mut config = EbpfConfig::new(RunId::new().as_str(), Some(user));
    config.mode = Mode::Enforce;
    let enforcer = EbpfEnforcer::start(&config).unwrap();

    let call = ChatResponse {
        text: None,
        tool_calls: vec![ToolRequest {
            id: String::new(),
            name: "run_shell".to_owned(),
            arguments: json!({"command": command}),
        }],
    };
    let done = ChatResponse {
        text: Some("Done.".to_owned()),
        tool_calls: Vec::new(),
    };
    let sink = Arc::new(MemorySink::new());
    let settings = Settings {
        tool_timeout: Duration::from_secs(20),
        ..Settings::default()
    };
    let agent = Agent::new(
        Arc::new(ReplayProvider::new(vec![call, done])),
        Arc::new(enforcer),
        Box::new(NoGuard),
        Arc::<MemorySink>::clone(&sink),
        session,
        settings,
    )
    .unwrap();
    Fixture {
        agent,
        sink,
        dir,
        _root: root,
    }
}

/// Waits until an event `wanted` picks out has been emitted, and returns what it picked.
async fn seen<T>(sink: &MemorySink, wanted: impl Fn(&Event) -> Option<T>) -> T {
    for _ in 0..1500 {
        if let Some(found) = sink.events().iter().find_map(&wanted) {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    unreachable!("the event never came: {:#?}", sink.events());
}

/// The kernel's refusal to open `path`, once it has been reported.
async fn refusal_of(sink: &MemorySink, path: &str) -> KernelRecord {
    seen(sink, |event| match event {
        Event::Kernel(record) if record.is_denial() && record.path.as_deref() == Some(path) => {
            Some(record.clone())
        }
        _ => None,
    })
    .await
}

/// What the model was told when the one tool call ended.
async fn result(sink: &MemorySink) -> String {
    seen(sink, |event| match event {
        Event::ToolCallEnded { result, .. } => Some(result.clone()),
        _ => None,
    })
    .await
}

fn ended(sink: &MemorySink) -> bool {
    sink.events()
        .iter()
        .any(|event| matches!(event, Event::ToolCallEnded { .. }))
}

#[tokio::test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
async fn a_grant_reaches_a_tool_that_is_already_running() {
    // The tool keeps trying to read a file it may not read, and stops when it succeeds.
    let mut fixture = fixture("until cat ../secret.txt; do sleep 0.1; done");
    let sink = Arc::<MemorySink>::clone(&fixture.sink);
    let secret = fixture.dir.join("secret.txt");
    let (commands, receiver) = mpsc::channel(8);

    let user = async move {
        commands
            .send(Command::Prompt("Read it.".to_owned()))
            .await
            .unwrap();
        // The refusal is reported while the tool is still running.
        let refused = refusal_of(&sink, secret.to_str().unwrap()).await;
        assert_eq!((refused.call, refused.comm.as_str()), (Some(1), "cat"));
        assert!(!ended(&sink));

        let grant = Command::Grant {
            resource: Resource::exact(AbsPath::new(&secret).unwrap()),
            rights: Rights::READ,
        };
        commands.send(grant).await.unwrap();
        result(&sink).await
    };
    let (served, told) = tokio::join!(fixture.agent.serve(receiver), user);

    served.unwrap();
    assert!(told.starts_with("exit code 0\n"), "{told}");
    assert!(told.contains(SECRET), "{told}");
    // The grant outlives the call: it is the session's.
    assert_eq!(fixture.agent.session().capabilities().count(), 4);
}

#[tokio::test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
async fn a_revocation_reaches_a_tool_that_is_already_running() {
    // The tool reads a file of the workspace over and over, and stops when it no longer can.
    // It then lives on for a while, so that "still running" can be told from "over".
    let mut fixture = fixture("while cat notes.txt; do sleep 0.1; done; sleep 2");
    let sink = Arc::<MemorySink>::clone(&fixture.sink);
    let notes = fixture.dir.join("workspace/notes.txt");
    let workspace = fixture.agent.session().capabilities().next().unwrap().id;
    let (commands, receiver) = mpsc::channel(8);

    let user = async move {
        commands
            .send(Command::Prompt("Keep reading.".to_owned()))
            .await
            .unwrap();
        seen(&sink, |event| {
            matches!(event, Event::ToolCallStarted { .. }).then_some(())
        })
        .await;
        // Let it read a few times first.
        tokio::time::sleep(Duration::from_millis(400)).await;

        commands.send(Command::Revoke(workspace)).await.unwrap();
        let refused = refusal_of(&sink, notes.to_str().unwrap()).await;
        assert_eq!((refused.call, refused.comm.as_str()), (Some(1), "cat"));
        assert!(
            !ended(&sink),
            "the refusal was reported only after the call"
        );
        result(&sink).await
    };
    let (served, told) = tokio::join!(fixture.agent.serve(receiver), user);

    served.unwrap();
    // It read at least once before the revocation and not once after it.
    assert!(told.contains("a note\n"), "{told}");
    assert!(told.contains("Operation not permitted"), "{told}");
    let revoked: Vec<CapabilityId> = fixture
        .sink
        .events()
        .iter()
        .filter_map(|event| match event {
            Event::CapabilityRevoked(record) => Some(CapabilityId::from_raw(record.id)),
            _ => None,
        })
        .collect();
    assert!(revoked.contains(&workspace), "{revoked:?}");
    assert_eq!(fixture.agent.session().capabilities().count(), 2);
}

/// A revocation is checked at the next open, so a file that is open already stays readable:
/// the stated limit of a check made when a file is opened. The command that revokes and stops
/// is the remedy: the process that holds the file is killed, at once, with the call's cgroup.
#[tokio::test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
async fn revoking_and_stopping_ends_the_call_that_holds_an_open_file() {
    // The shell opens the file now and would read it after half a minute.
    let mut fixture = fixture("exec < notes.txt; sleep 30; cat");
    let sink = Arc::<MemorySink>::clone(&fixture.sink);
    let workspace = fixture.agent.session().capabilities().next().unwrap().id;
    let (commands, receiver) = mpsc::channel(8);

    let user = async move {
        commands
            .send(Command::Prompt("Read later.".to_owned()))
            .await
            .unwrap();
        seen(&sink, |event| {
            matches!(event, Event::ToolCallStarted { .. }).then_some(())
        })
        .await;
        tokio::time::sleep(Duration::from_millis(400)).await;

        let asked = std::time::Instant::now();
        commands
            .send(Command::RevokeAndStop(workspace))
            .await
            .unwrap();
        let told = result(&sink).await;
        (told, asked.elapsed())
    };
    let (served, (told, took)) = tokio::join!(fixture.agent.serve(receiver), user);

    served.unwrap();
    assert!(!told.contains("a note"), "{told}");
    assert!(told.contains("killed by signal 9"), "{told}");
    assert!(took < Duration::from_secs(5), "{took:?}");
    let stopped = |event: &Event| matches!(event, Event::ToolCallStopped { call: 1, .. });
    assert!(fixture.sink.events().iter().any(stopped));
}

/// Tries 50,000 times to open the secret. Far more than the event buffer holds between two
/// looks of the agent.
const FLOOD: &str = "python3 -c '
import os
for _ in range(50000):
    try:
        os.open(\"../secret.txt\", os.O_RDONLY)
    except OSError:
        pass
'";

/// Goal G4: every refusal is in the record, or the record says how many are missing.
#[tokio::test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
async fn refusals_the_event_buffer_had_no_room_for_are_counted_in_the_log() {
    let mut fixture = fixture(FLOOD);
    let secret = fixture.dir.join("secret.txt");

    fixture.agent.run("Try hard.").await.unwrap();

    let events = fixture.sink.events();
    let recorded = events
        .iter()
        .filter(|event| {
            matches!(event, Event::Kernel(record)
                if record.is_denial() && record.path.as_deref() == secret.to_str())
        })
        .count();
    let lost: u64 = events
        .iter()
        .filter_map(|event| match event {
            Event::KernelReportsLost { count } => Some(*count),
            _ => None,
        })
        .sum();
    assert!(lost > 0, "{recorded} refusals recorded, none lost");
    assert_eq!(recorded as u64 + lost, 50_000);
}
