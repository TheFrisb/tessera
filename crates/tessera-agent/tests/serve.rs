//! An agent serving a user interface, without privileges: commands arrive over a channel, also
//! while the agent is busy.

#![expect(
    clippy::unwrap_used,
    reason = "helpers shared by tests may panic the way tests do"
)]

use std::{
    fs,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use serde_json::json;
use tessera_agent::{
    Agent, AgentError, ChatRequest, ChatResponse, Command, Event, MemorySink, Message,
    ModelProvider, NoGuard, ReplayProvider, Session, Settings, ToolRequest,
};
use tessera_cap::{AbsPath, Capability, CapabilityId, Grant, Holder, Resource, Rights, ToolCallId};
use tessera_enforcer::{Enforcer, EnforcerError, NoEnforcer, Reports, Sandbox};
use tokio::sync::mpsc;

/// The baseline enforcer, which also remembers every set of capabilities a running call was
/// brought up to date with.
#[derive(Default)]
struct Watched {
    updates: Mutex<Vec<Vec<String>>>,
}

impl Enforcer for Watched {
    fn begin_call(
        &self,
        call: ToolCallId,
        capabilities: &[Capability],
    ) -> Result<Sandbox, EnforcerError> {
        NoEnforcer::new(None).begin_call(call, capabilities)
    }

    fn update_call(
        &self,
        call: ToolCallId,
        capabilities: &[Capability],
    ) -> Result<(), EnforcerError> {
        let shown = capabilities
            .iter()
            .map(|capability| format!("call {call}: {} {}", capability.resource, capability.rights))
            .collect();
        self.updates.lock().unwrap().push(shown);
        Ok(())
    }

    fn end_call(&self, sandbox: Sandbox) -> Result<(), EnforcerError> {
        NoEnforcer::new(None).end_call(sandbox)
    }

    fn take_events(&self) -> Result<Reports, EnforcerError> {
        Ok(Reports::default())
    }
}

/// A model that follows a script and remembers the last message of each request.
struct Listening {
    heard: Mutex<Vec<Message>>,
    replay: ReplayProvider,
}

#[async_trait]
impl ModelProvider for Listening {
    async fn complete(&self, request: &ChatRequest) -> Result<ChatResponse, AgentError> {
        let last = request.messages.last().unwrap().clone();
        self.heard.lock().unwrap().push(last);
        self.replay.complete(request).await
    }
}

/// A model that gives no answer the first time it is asked, and follows a script after that.
struct FailsOnce {
    failed: Mutex<bool>,
    replay: ReplayProvider,
}

#[async_trait]
impl ModelProvider for FailsOnce {
    async fn complete(&self, request: &ChatRequest) -> Result<ChatResponse, AgentError> {
        let first = !std::mem::replace(&mut *self.failed.lock().unwrap(), true);
        if first {
            return Err(AgentError::Model("the server is down".to_owned()));
        }
        self.replay.complete(request).await
    }
}

struct Fixture {
    agent: Agent,
    sink: Arc<MemorySink>,
    enforcer: Arc<Watched>,
    workspace: PathBuf,
    _root: tempfile::TempDir,
}

fn shell(command: &str) -> ChatResponse {
    ChatResponse {
        text: None,
        tool_calls: vec![ToolRequest {
            id: String::new(),
            name: "run_shell".to_owned(),
            arguments: json!({"command": command}),
        }],
        ..ChatResponse::default()
    }
}

fn say(text: &str) -> ChatResponse {
    ChatResponse {
        text: Some(text.to_owned()),
        tool_calls: Vec::new(),
        ..ChatResponse::default()
    }
}

fn fixture_with(provider: Arc<dyn ModelProvider>) -> Fixture {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().canonicalize().unwrap().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let grants = [
        Grant {
            resource: Resource::subtree(AbsPath::new(&workspace).unwrap()),
            rights: Rights::READ | Rights::WRITE,
            runtime: false,
        },
        Grant {
            resource: Resource::subtree(AbsPath::new("/usr").unwrap()),
            rights: Rights::READ | Rights::EXEC,
            runtime: true,
        },
    ];
    let session = Session::new(&AbsPath::new(&workspace).unwrap(), &grants).unwrap();
    let sink = Arc::new(MemorySink::new());
    let enforcer = Arc::new(Watched::default());
    let agent = Agent::new(
        provider,
        Arc::<Watched>::clone(&enforcer),
        Box::new(NoGuard),
        Arc::<MemorySink>::clone(&sink),
        session,
        Settings::default(),
    )
    .unwrap();
    Fixture {
        agent,
        sink,
        enforcer,
        workspace,
        _root: root,
    }
}

fn fixture(script: Vec<ChatResponse>) -> Fixture {
    fixture_with(Arc::new(ReplayProvider::new(script)))
}

/// The names of the events so far, as they appear in the log.
fn types(sink: &MemorySink) -> Vec<String> {
    sink.events()
        .iter()
        .map(|event| {
            serde_json::to_value(event).unwrap()["type"]
                .as_str()
                .unwrap()
                .to_owned()
        })
        .collect()
}

/// Waits until an event `wanted` picks out has been emitted, and returns what it picked.
async fn seen<T>(sink: &MemorySink, wanted: impl Fn(&Event) -> Option<T>) -> T {
    for _ in 0..1000 {
        if let Some(found) = sink.events().iter().find_map(&wanted) {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    unreachable!("the event never came: {:#?}", sink.events());
}

/// Waits until `count` events of type `name` have been emitted.
async fn counted(sink: &MemorySink, name: &str, count: usize) {
    for _ in 0..1000 {
        if types(sink).iter().filter(|kind| *kind == name).count() >= count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    unreachable!("{count} `{name}` never came: {:?}", types(sink));
}

#[tokio::test]
async fn a_grant_and_a_revocation_reach_a_call_that_is_running() {
    let mut fixture = fixture(vec![shell("sleep 1"), say("Done.")]);
    let sink = Arc::<MemorySink>::clone(&fixture.sink);
    let secret = Resource::exact(AbsPath::new("/etc/hostname").unwrap());
    let (commands, receiver) = mpsc::channel(8);

    let user = async move {
        commands
            .send(Command::Prompt("Wait.".to_owned()))
            .await
            .unwrap();
        counted(&sink, "tool_call_started", 1).await;

        let grant = Command::Grant {
            resource: secret,
            rights: Rights::READ,
        };
        commands.send(grant).await.unwrap();
        // The session's new capability, and the one derived from it for the running call.
        let minted = seen(&sink, |event| match event {
            Event::CapabilityMinted(record) if record.resource == "/etc/hostname" => {
                Some(record.id)
            }
            _ => None,
        })
        .await;
        let derived = seen(&sink, |event| match event {
            Event::CapabilityAttenuated(record) if record.resource == "/etc/hostname" => {
                Some(record.clone())
            }
            _ => None,
        })
        .await;
        assert_eq!(derived.parent, Some(minted));
        assert_eq!(derived.holder, "call 1");

        commands
            .send(Command::Revoke(CapabilityId::from_raw(minted)))
            .await
            .unwrap();
        counted(&sink, "finished", 1).await;
    };
    let (served, ()) = tokio::join!(fixture.agent.serve(receiver), user);

    served.unwrap();
    // Both changes were pushed to the call's sandbox while the tool was running.
    let workspace = format!("call 1: {}/** rw", fixture.workspace.display());
    let usr = "call 1: /usr/** rx".to_owned();
    let updates = fixture.enforcer.updates.lock().unwrap().clone();
    assert_eq!(
        updates,
        [
            vec![
                workspace.clone(),
                usr.clone(),
                "call 1: /etc/hostname r".to_owned()
            ],
            vec![workspace, usr],
        ]
    );
    let kinds = types(&fixture.sink);
    let during: Vec<&str> = kinds
        .iter()
        .skip_while(|kind| *kind != "tool_call_started")
        .take_while(|kind| *kind != "tool_call_ended")
        .map(String::as_str)
        .collect();
    assert_eq!(
        during,
        [
            "tool_call_started",
            "capability_minted",
            "capability_attenuated",
            // The revocation: the session's capability and the one derived for the call.
            "capability_revoked",
            "capability_revoked",
            // The end of the call: the two capabilities it still held.
            "capability_revoked",
            "capability_revoked",
        ]
    );
    assert_eq!(fixture.agent.session().capabilities().count(), 2);
}

#[tokio::test]
async fn a_change_that_cannot_be_made_is_reported_and_nothing_stops() {
    let mut fixture = fixture(Vec::new());
    let sink = Arc::<MemorySink>::clone(&fixture.sink);
    let file = || Resource::exact(AbsPath::new("/etc/hostname").unwrap());
    let (commands, receiver) = mpsc::channel(8);

    let user = async move {
        let wrong = [
            Command::Revoke(CapabilityId::from_raw(999)),
            Command::Grant {
                resource: file(),
                rights: Rights::CONNECT,
            },
        ];
        for command in wrong {
            commands.send(command).await.unwrap();
        }
        counted(&sink, "control_rejected", 2).await;
        let right = Command::Grant {
            resource: file(),
            rights: Rights::READ,
        };
        commands.send(right).await.unwrap();
        counted(&sink, "capability_minted", 3).await;
    };
    let (served, ()) = tokio::join!(fixture.agent.serve(receiver), user);

    served.unwrap();
    let reasons: Vec<String> = fixture
        .sink
        .events()
        .iter()
        .filter_map(|event| match event {
            Event::ControlRejected { reason } => Some(reason.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(reasons[0], "capability #999 does not exist");
    assert_eq!(reasons.len(), 2, "{reasons:?}");
    assert_eq!(fixture.agent.session().capabilities().count(), 3);
    // No call was running, so there was no sandbox to bring up to date.
    assert_eq!(
        *fixture.enforcer.updates.lock().unwrap(),
        Vec::<Vec<String>>::new()
    );
}

#[tokio::test]
async fn a_model_that_gives_no_answer_ends_the_prompt_and_not_the_session() {
    let provider = FailsOnce {
        failed: Mutex::new(false),
        replay: ReplayProvider::new(vec![say("Here I am.")]),
    };
    let mut fixture = fixture_with(Arc::new(provider));
    let sink = Arc::<MemorySink>::clone(&fixture.sink);
    let (commands, receiver) = mpsc::channel(8);

    let user = async move {
        commands
            .send(Command::Prompt("Hello?".to_owned()))
            .await
            .unwrap();
        counted(&sink, "aborted", 1).await;
        commands
            .send(Command::Prompt("Hello again?".to_owned()))
            .await
            .unwrap();
        counted(&sink, "finished", 1).await;
    };
    let (served, ()) = tokio::join!(fixture.agent.serve(receiver), user);

    served.unwrap();
    let kinds = types(&fixture.sink);
    let after_start: Vec<&str> = kinds
        .iter()
        .skip_while(|kind| *kind != "prompt")
        .map(String::as_str)
        .collect();
    assert_eq!(
        after_start,
        [
            "prompt",
            "model_requested",
            "aborted",
            "prompt",
            "model_requested",
            "model_responded",
            "finished",
        ]
    );
    // The question nobody answered is not asked again with the next one: two user turns in a
    // row, or a tool call left without its result, is a conversation some servers refuse.
    let sent: Vec<usize> = fixture
        .sink
        .events()
        .iter()
        .filter_map(|event| match event {
            Event::ModelRequested { messages, .. } => Some(*messages),
            _ => None,
        })
        .collect();
    assert_eq!(sent, [1, 1]);
}

#[tokio::test]
async fn a_grant_for_a_time_is_taken_back_when_the_time_is_up() {
    let mut fixture = fixture(vec![shell("sleep 1"), say("Done.")]);
    let sink = Arc::<MemorySink>::clone(&fixture.sink);
    let (commands, receiver) = mpsc::channel(8);
    let hostname = Resource::exact(AbsPath::new("/etc/hostname").unwrap());
    let os_release = Resource::exact(AbsPath::new("/etc/os-release").unwrap());
    let revoked = |sink: &MemorySink, resource: &'static str| {
        let events = sink.events();
        let gone = |event: &&Event| {
            matches!(event, Event::CapabilityRevoked(record)
                if record.resource == resource && record.holder == "session")
        };
        events.iter().filter(gone).count()
    };

    let user = async move {
        // With nothing in work: the harness waits for the time itself.
        let short = Command::GrantFor {
            resource: os_release,
            rights: Rights::READ,
            lifetime: Duration::from_millis(100),
        };
        commands.send(short).await.unwrap();
        for _ in 0..500 {
            if revoked(&sink, "/etc/os-release") == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(revoked(&sink, "/etc/os-release"), 1);

        // And while a tool runs: its sandbox is brought up to date twice, for the grant and
        // for its end.
        commands
            .send(Command::Prompt("Wait.".to_owned()))
            .await
            .unwrap();
        counted(&sink, "tool_call_started", 1).await;
        let during = Command::GrantFor {
            resource: hostname,
            rights: Rights::READ,
            lifetime: Duration::from_millis(300),
        };
        commands.send(during).await.unwrap();
        counted(&sink, "finished", 1).await;
        assert_eq!(revoked(&sink, "/etc/hostname"), 1);
    };
    let (served, ()) = tokio::join!(fixture.agent.serve(receiver), user);

    served.unwrap();
    let updates = fixture.enforcer.updates.lock().unwrap().clone();
    let holds = |update: &Vec<String>| update.iter().any(|held| held.contains("/etc/hostname"));
    let held: Vec<bool> = updates.iter().map(holds).collect();
    assert_eq!(held, [true, false], "{updates:?}");
    // Nothing is left of either, and the model is told at the next prompt what changed.
    let left = |capability: &Capability| capability.resource.to_string().starts_with("/etc/");
    assert!(!fixture.agent.session().capabilities().any(left));
}

/// A model that never answers the first time it is asked, and follows a script after that.
struct StuckOnce {
    stuck: Mutex<bool>,
    replay: ReplayProvider,
}

#[async_trait]
impl ModelProvider for StuckOnce {
    async fn complete(&self, request: &ChatRequest) -> Result<ChatResponse, AgentError> {
        let first = !std::mem::replace(&mut *self.stuck.lock().unwrap(), true);
        if first {
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
        self.replay.complete(request).await
    }
}

#[tokio::test]
async fn a_cancelled_tool_is_killed_and_its_call_is_ended_like_any_other() {
    // The marker is written only if the tool is left to run to its end.
    let mut fixture = fixture(vec![
        shell("sleep 30; echo too-late > marker.txt"),
        say("Never said."),
        say("Here I am."),
    ]);
    let sink = Arc::<MemorySink>::clone(&fixture.sink);
    let (commands, receiver) = mpsc::channel(8);
    let began = std::time::Instant::now();

    let user = async move {
        commands
            .send(Command::Prompt("Wait.".to_owned()))
            .await
            .unwrap();
        counted(&sink, "tool_call_started", 1).await;
        commands.send(Command::Cancel).await.unwrap();
        counted(&sink, "aborted", 1).await;
        // Nothing is in work now: the command changes nothing and says so.
        commands.send(Command::Cancel).await.unwrap();
        counted(&sink, "control_rejected", 1).await;
        commands
            .send(Command::Prompt("Hello?".to_owned()))
            .await
            .unwrap();
        counted(&sink, "finished", 1).await;
    };
    let (served, ()) = tokio::join!(fixture.agent.serve(receiver), user);

    served.unwrap();
    assert!(
        began.elapsed() < Duration::from_secs(20),
        "the tool was waited for"
    );
    assert!(!fixture.workspace.join("marker.txt").exists());
    let events = fixture.sink.events();
    let ended = events.iter().find_map(|event| match event {
        Event::ToolCallEnded { error, result, .. } => Some((error.clone(), result.clone())),
        _ => None,
    });
    let (error, result) = ended.unwrap();
    assert_eq!(error.as_deref(), Some("stopped: the user cancelled"));
    assert!(result.contains("the user cancelled"), "{result}");
    // The call was ended: what it held is gone, and the session holds what it held before.
    let kinds = types(&fixture.sink);
    let position = |name: &str| kinds.iter().position(|kind| kind == name).unwrap();
    assert!(position("capability_revoked") < position("tool_call_ended"));
    assert!(position("tool_call_ended") < position("aborted"));
    let of_a_call = |capability: &Capability| capability.holder != Holder::Session;
    assert!(!fixture.agent.session().capabilities().any(of_a_call));
    // The cancelled prompt is not part of the conversation the next one continues, and the
    // script goes on where it was: the answer never asked for is not skipped.
    let sent: Vec<usize> = events
        .iter()
        .filter_map(|event| match event {
            Event::ModelRequested { messages, .. } => Some(*messages),
            _ => None,
        })
        .collect();
    assert_eq!(sent, [1, 1]);
    let reason = events.iter().find_map(|event| match event {
        Event::Aborted { reason } => Some(reason.clone()),
        _ => None,
    });
    assert_eq!(reason.as_deref(), Some("cancelled by the user"));
}

#[tokio::test]
async fn a_model_that_is_being_waited_for_can_be_cancelled() {
    let provider = StuckOnce {
        stuck: Mutex::new(false),
        replay: ReplayProvider::new(vec![say("Here I am.")]),
    };
    let mut fixture = fixture_with(Arc::new(provider));
    let sink = Arc::<MemorySink>::clone(&fixture.sink);
    let (commands, receiver) = mpsc::channel(8);

    let user = async move {
        commands
            .send(Command::Prompt("Hello?".to_owned()))
            .await
            .unwrap();
        counted(&sink, "model_requested", 1).await;
        commands.send(Command::Cancel).await.unwrap();
        counted(&sink, "aborted", 1).await;
        commands
            .send(Command::Prompt("Hello again?".to_owned()))
            .await
            .unwrap();
        counted(&sink, "finished", 1).await;
    };
    let (served, ()) = tokio::join!(fixture.agent.serve(receiver), user);

    served.unwrap();
    let kinds = types(&fixture.sink);
    let after_start: Vec<&str> = kinds
        .iter()
        .skip_while(|kind| *kind != "prompt")
        .map(String::as_str)
        .collect();
    assert_eq!(
        after_start,
        [
            "prompt",
            "model_requested",
            "aborted",
            "prompt",
            "model_requested",
            "model_responded",
            "finished",
        ]
    );
}

#[tokio::test]
async fn a_prompt_that_arrives_during_work_waits_its_turn() {
    let mut fixture = fixture(vec![shell("sleep 0.3"), say("First."), say("Second.")]);
    let sink = Arc::<MemorySink>::clone(&fixture.sink);
    let (commands, receiver) = mpsc::channel(8);

    let user = async move {
        commands
            .send(Command::Prompt("One.".to_owned()))
            .await
            .unwrap();
        counted(&sink, "tool_call_started", 1).await;
        commands
            .send(Command::Prompt("Two.".to_owned()))
            .await
            .unwrap();
        counted(&sink, "finished", 2).await;
    };
    let (served, ()) = tokio::join!(fixture.agent.serve(receiver), user);

    served.unwrap();
    let said: Vec<String> = fixture
        .sink
        .events()
        .iter()
        .filter_map(|event| match event {
            Event::Prompt { text } => Some(format!("you: {text}")),
            Event::Finished { text, .. } => Some(format!("agent: {}", text.as_deref().unwrap())),
            _ => None,
        })
        .collect();
    assert_eq!(
        said,
        ["you: One.", "agent: First.", "you: Two.", "agent: Second."]
    );
}

/// Without the kernel side nothing has a hold on the processes of a call. The command that
/// revokes and stops still revokes, and says that it stopped nothing.
#[tokio::test]
async fn revoking_and_stopping_says_so_when_there_is_nothing_to_stop_the_call_with() {
    let mut fixture = fixture(vec![shell("sleep 0.5"), say("Done.")]);
    let sink = Arc::<MemorySink>::clone(&fixture.sink);
    let (commands, receiver) = mpsc::channel(8);

    let user = async move {
        commands
            .send(Command::Prompt("Wait.".to_owned()))
            .await
            .unwrap();
        counted(&sink, "tool_call_started", 1).await;
        commands
            .send(Command::RevokeAndStop(CapabilityId::from_raw(1)))
            .await
            .unwrap();
        counted(&sink, "finished", 1).await;
    };
    let (served, ()) = tokio::join!(fixture.agent.serve(receiver), user);

    served.unwrap();
    let events = fixture.sink.events();
    let rejected: Vec<&str> = events
        .iter()
        .filter_map(|event| match event {
            Event::ControlRejected { reason } => Some(reason.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(rejected.len(), 1, "{rejected:?}");
    assert!(rejected[0].contains("was not stopped"), "{rejected:?}");
    assert!(
        events
            .iter()
            .any(|event| matches!(event, Event::CapabilityRevoked(_)))
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::ToolCallStopped { .. }))
    );
}

#[tokio::test]
async fn the_model_is_told_once_what_the_user_changed() {
    let provider = Arc::new(Listening {
        heard: Mutex::new(Vec::new()),
        replay: ReplayProvider::new(vec![say("First."), say("Second.")]),
    });
    let mut fixture = fixture_with(Arc::<Listening>::clone(&provider));
    let sink = Arc::<MemorySink>::clone(&fixture.sink);
    let (commands, receiver) = mpsc::channel(8);

    let user = async move {
        let grant = Command::Grant {
            resource: Resource::exact(AbsPath::new("/etc/hostname").unwrap()),
            rights: Rights::READ,
        };
        commands.send(grant).await.unwrap();
        commands
            .send(Command::Revoke(CapabilityId::from_raw(1)))
            .await
            .unwrap();
        commands
            .send(Command::Prompt("Try again.".to_owned()))
            .await
            .unwrap();
        counted(&sink, "finished", 1).await;
        commands
            .send(Command::Prompt("And again.".to_owned()))
            .await
            .unwrap();
        counted(&sink, "finished", 2).await;
    };
    let (served, ()) = tokio::join!(fixture.agent.serve(receiver), user);

    served.unwrap();
    let heard = provider.heard.lock().unwrap().clone();
    let [
        Message::User { text: first },
        Message::User { text: second },
    ] = heard.as_slice()
    else {
        unreachable!("the model was asked twice, by the user: {heard:?}");
    };
    let workspace = fixture.workspace.display();
    assert!(
        first.starts_with(&format!(
            "[Since your last answer the user changed what your tools may do: granted `r` on \
             /etc/hostname; revoked `rw` on {workspace}/**. "
        )),
        "{first}"
    );
    assert!(first.ends_with("]\n\nTry again."), "{first}");
    assert_eq!(second, "And again.");
    // The log has the prompt as the user typed it; the changes are events of their own.
    let prompts: Vec<String> = fixture
        .sink
        .events()
        .iter()
        .filter_map(|event| match event {
            Event::Prompt { text } => Some(text.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(prompts, ["Try again.", "And again."]);
}
