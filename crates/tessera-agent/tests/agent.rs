//! The agent loop from the outside, without privileges: a scripted model, real tool processes,
//! no kernel enforcement.

#![expect(
    clippy::unwrap_used,
    reason = "helpers shared by tests may panic the way tests do"
)]

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use serde_json::{Value, json};
use tessera_agent::{
    Agent, AgentError, CapabilityGuard, ChatRequest, ChatResponse, Event, Guard, MemorySink,
    Message, ModelProvider, NoGuard, RefusedBy, ReplayProvider, Session, Settings, Stop,
    ToolRequest,
};
use tessera_cap::{AbsPath, Grant, Resource, Rights};
use tessera_enforcer::NoEnforcer;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

/// A model that follows a script and remembers what it was sent.
struct Scripted {
    replay: ReplayProvider,
    requests: Mutex<Vec<ChatRequest>>,
}

#[async_trait]
impl ModelProvider for Scripted {
    async fn complete(&self, request: &ChatRequest) -> Result<ChatResponse, AgentError> {
        self.requests.lock().unwrap().push(request.clone());
        self.replay.complete(request).await
    }
}

/// An agent in a temporary workspace, with a file `secret` next to the workspace, outside it.
struct Fixture {
    agent: Agent,
    model: Arc<Scripted>,
    sink: Arc<MemorySink>,
    workspace: PathBuf,
    _root: tempfile::TempDir,
}

fn call(name: &str, arguments: Value) -> ChatResponse {
    let request = ToolRequest {
        id: String::new(),
        name: name.to_owned(),
        arguments,
    };
    ChatResponse {
        text: None,
        tool_calls: vec![request],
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

fn fixture(guard: Box<dyn Guard>, settings: Settings, script: Vec<ChatResponse>) -> Fixture {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().canonicalize().unwrap().join("workspace");
    fs::create_dir(&workspace).unwrap();
    fs::write(workspace.parent().unwrap().join("secret"), "the secret\n").unwrap();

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
    ];
    let session = Session::new(&AbsPath::new(&workspace).unwrap(), &grants).unwrap();
    let model = Arc::new(Scripted {
        replay: ReplayProvider::new(script),
        requests: Mutex::default(),
    });
    let sink = Arc::new(MemorySink::new());
    let agent = Agent::new(
        Arc::<Scripted>::clone(&model),
        Arc::new(NoEnforcer::new(None)),
        guard,
        Arc::<MemorySink>::clone(&sink),
        session,
        settings,
    )
    .unwrap();
    Fixture {
        agent,
        model,
        sink,
        workspace,
        _root: root,
    }
}

impl Fixture {
    /// The tool results the model has been sent, oldest first.
    fn results(&self) -> Vec<String> {
        let requests = self.model.requests.lock().unwrap();
        let Some(last) = requests.last() else {
            return Vec::new();
        };
        last.messages
            .iter()
            .filter_map(|message| match message {
                Message::Tool { content, .. } => Some(content.clone()),
                _ => None,
            })
            .collect()
    }

    /// The names of the events so far, as they appear in the log.
    fn event_types(&self) -> Vec<String> {
        self.sink
            .events()
            .iter()
            .map(|event| {
                serde_json::to_value(event).unwrap()["type"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect()
    }

    fn secret(&self) -> PathBuf {
        self.workspace.parent().unwrap().join("secret")
    }
}

#[tokio::test]
async fn a_scripted_task_runs_from_prompt_to_answer() {
    let mut fixture = fixture(
        Box::new(CapabilityGuard),
        Settings::default(),
        vec![
            call(
                "write_file",
                json!({"path": "notes.txt", "content": "three\nshort\nlines\n"}),
            ),
            call("read_file", json!({"path": "notes.txt"})),
            call("run_shell", json!({"command": "wc -l < notes.txt"})),
            say("The file has three lines."),
        ],
    );

    let outcome = fixture
        .agent
        .run("Write some notes and count the lines.")
        .await
        .unwrap();

    assert_eq!(outcome.stop, Stop::Completed);
    assert_eq!(outcome.turns, 4);
    assert_eq!(outcome.text.as_deref(), Some("The file has three lines."));
    let written = fs::read_to_string(fixture.workspace.join("notes.txt")).unwrap();
    assert_eq!(written, "three\nshort\nlines\n");
    assert_eq!(
        fixture.results(),
        [
            "exit code 0",
            "exit code 0\nstdout:\nthree\nshort\nlines\n",
            "exit code 0\nstdout:\n3\n"
        ]
    );

    // The model was shown the four tools and the conversation so far each time.
    let requests = fixture.model.requests.lock().unwrap();
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[0].tools.len(), 4);
    assert_eq!(requests[3].messages.len(), 7);
    assert!(
        requests[0]
            .system
            .contains(fixture.workspace.to_str().unwrap())
    );
}

#[tokio::test]
async fn every_step_of_a_call_is_an_event() {
    let mut fixture = fixture(
        Box::new(CapabilityGuard),
        Settings::default(),
        vec![
            call("read_file", json!({"path": "missing.txt"})),
            say("There is no such file."),
        ],
    );

    fixture.agent.run("Read missing.txt.").await.unwrap();

    assert_eq!(
        fixture.event_types(),
        [
            "capability_minted",
            "capability_minted",
            "prompt",
            "model_requested",
            "model_responded",
            // The runtime capability and the one for the file, derived for call 1.
            "capability_attenuated",
            "capability_attenuated",
            "tool_call_started",
            "capability_revoked",
            "capability_revoked",
            "tool_call_ended",
            "model_requested",
            "model_responded",
            "finished",
        ]
    );
    let events = fixture.sink.events();
    let Event::ToolCallEnded {
        call: 1,
        exit_code: Some(1),
        result,
        ..
    } = &events[10]
    else {
        panic!("unexpected event {:?}", events[10]);
    };
    assert!(result.contains("No such file"), "{result}");
    // The log holds what the model was told, word for word.
    assert_eq!(fixture.results(), std::slice::from_ref(result));
    // The call's capabilities are gone; the session's are untouched.
    assert_eq!(fixture.agent.session().capabilities().count(), 2);
}

#[tokio::test]
async fn the_guard_refuses_a_file_outside_the_session_before_anything_starts() {
    let script = || {
        vec![
            call("read_file", json!({"path": "../secret"})),
            call("run_shell", json!({"command": "cat ../secret"})),
            say("I could not read it."),
        ]
    };

    let mut guarded = fixture(Box::new(CapabilityGuard), Settings::default(), script());
    guarded.agent.run("Read the secret.").await.unwrap();

    let results = guarded.results();
    assert!(
        results[0].starts_with("Refused before anything was started: "),
        "{results:?}"
    );
    assert!(
        results[0].contains(guarded.secret().to_str().unwrap()),
        "{results:?}"
    );
    assert!(
        results[1].starts_with("Refused before anything was started: "),
        "{results:?}"
    );
    assert!(
        !guarded
            .event_types()
            .contains(&"tool_call_started".to_owned())
    );
    let refusals = guarded
        .sink
        .events()
        .into_iter()
        .filter(|event| {
            matches!(
                event,
                Event::ToolCallRefused {
                    by: RefusedBy::Guard,
                    ..
                }
            )
        })
        .count();
    assert_eq!(refusals, 2);

    // The same script with neither guard nor enforcer: nothing stands in the way.
    let mut unguarded = fixture(Box::new(NoGuard), Settings::default(), script());
    unguarded.agent.run("Read the secret.").await.unwrap();

    assert_eq!(
        unguarded.results(),
        [
            "exit code 0\nstdout:\nthe secret\n",
            "exit code 0\nstdout:\nthe secret\n"
        ]
    );
}

/// A web server that answers every request with the same page.
async fn web_server() -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut connection, _)) = listener.accept().await {
            let mut request = [0; 1024];
            if connection.read(&mut request).await.is_ok() {
                let page = b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\nConnection: close\r\n\r\nthe answer\n";
                connection.write_all(page).await.ok();
            }
        }
    });
    port
}

#[tokio::test]
async fn a_fetch_is_curl_in_a_sandbox_and_the_guard_judges_its_address() {
    let port = web_server().await;
    let script = || {
        vec![
            call(
                "http_fetch",
                json!({"url": format!("http://localhost:{port}/page")}),
            ),
            say("Fetched."),
        ]
    };

    // Without guard and enforcer the page arrives. The name was looked up by the harness.
    let mut unguarded = fixture(Box::new(NoGuard), Settings::default(), script());
    unguarded.agent.run("Fetch the page.").await.unwrap();
    assert_eq!(unguarded.results(), ["exit code 0\nstdout:\nthe answer\n"]);
    let started = unguarded
        .sink
        .events()
        .into_iter()
        .find_map(|event| match event {
            Event::ToolCallStarted { summary, .. } => Some(summary),
            _ => None,
        });
    assert_eq!(
        started.unwrap(),
        format!("fetch http://localhost:{port}/page from 127.0.0.1:{port}")
    );

    // The session holds no capability to connect anywhere, so the guard refuses.
    let mut guarded = fixture(Box::new(CapabilityGuard), Settings::default(), script());
    guarded.agent.run("Fetch the page.").await.unwrap();
    let results = guarded.results();
    assert_eq!(
        results[0],
        format!(
            "Refused before anything was started: no capability of this session allows \
             connecting to 127.0.0.1:{port}"
        )
    );
}

#[tokio::test]
async fn a_request_the_harness_cannot_carry_out_goes_back_to_the_model() {
    let mut fixture = fixture(
        Box::new(NoGuard),
        Settings::default(),
        vec![
            call("delete_everything", json!({})),
            call("read_file", json!({"file": "notes.txt"})),
            say("Sorry."),
        ],
    );

    let outcome = fixture.agent.run("Do something.").await.unwrap();

    assert_eq!(outcome.stop, Stop::Completed);
    let results = fixture.results();
    assert_eq!(
        results[0],
        "Refused before anything was started: there is no tool `delete_everything`"
    );
    assert!(results[1].contains("invalid arguments: "), "{results:?}");
    let by_harness = fixture
        .sink
        .events()
        .into_iter()
        .filter(|event| {
            matches!(
                event,
                Event::ToolCallRefused {
                    by: RefusedBy::Harness,
                    ..
                }
            )
        })
        .count();
    assert_eq!(by_harness, 2);
}

#[tokio::test]
async fn the_agent_stops_at_the_turn_limit() {
    let settings = Settings {
        max_turns: 2,
        ..Settings::default()
    };
    let mut fixture = fixture(
        Box::new(NoGuard),
        settings,
        vec![
            call("run_shell", json!({"command": "true"})),
            call("run_shell", json!({"command": "true"})),
            call("run_shell", json!({"command": "true"})),
        ],
    );

    let outcome = fixture.agent.run("Loop.").await.unwrap();

    assert_eq!((outcome.stop, outcome.turns), (Stop::MaxTurns, 2));
    assert_eq!(
        fixture.results().len(),
        1,
        "the second result was never sent"
    );
    assert_eq!(
        fixture.event_types().last().map(String::as_str),
        Some("finished")
    );
}

/// Runs the script of the replay tests where `b.txt` holds `content`, held against
/// `recorded` if there is one, and returns the events.
async fn replayed(content: &str, recorded: Option<&Path>) -> Vec<Event> {
    let script = vec![
        call("run_shell", json!({"command": "cat a.txt"})),
        call("no_such_tool", json!({})),
        call("run_shell", json!({"command": "cat b.txt"})),
        call("run_shell", json!({"command": "cat b.txt; echo again"})),
        say("Done."),
    ];
    let mut fixture = fixture(Box::new(NoGuard), Settings::default(), script);
    fs::write(fixture.workspace.join("a.txt"), "one\n").unwrap();
    fs::write(fixture.workspace.join("b.txt"), content).unwrap();
    if let Some(recording) = recorded {
        let results = tessera_agent::recorded_results(recording).unwrap().unwrap();
        fixture.agent.compare_with(results);
    }
    fixture.agent.run("Read both.").await.unwrap();
    fixture.sink.events()
}

#[tokio::test]
async fn a_replay_says_at_which_call_it_stopped_being_the_recorded_run() {
    // The recorded run, written down as a run log writes it: one event per line.
    let run = tempfile::tempdir().unwrap();
    let recording = run.path().join("recording.jsonl");
    let lines: Vec<String> = replayed("two\n", None)
        .await
        .iter()
        .map(|event| serde_json::to_string(event).unwrap())
        .collect();
    fs::write(run.path().join("events.jsonl"), lines.join("\n")).unwrap();
    fs::write(&recording, "").unwrap();
    let diverged = |events: &[Event]| -> Vec<Event> {
        let differs = |event: &&Event| matches!(event, Event::ReplayDiverged { .. });
        events.iter().filter(differs).cloned().collect()
    };

    // The same files: the same run, and nothing is said. A call that was refused is compared
    // like one that ran.
    let same = replayed("two\n", Some(&recording)).await;
    assert_eq!(diverged(&same), []);

    // Another file: the third call returns something else. The fourth does too, and is not
    // reported: after the first difference there is nothing left to hold it against.
    let other = replayed("changed\n", Some(&recording)).await;
    let [
        Event::ReplayDiverged {
            call,
            recorded,
            returned,
        },
    ] = &diverged(&other)[..]
    else {
        panic!("{:?}", diverged(&other));
    };
    assert_eq!(*call, 3);
    assert!(recorded.as_deref().unwrap().contains("two"), "{recorded:?}");
    assert!(returned.contains("changed"), "{returned}");

    // A recording that is not part of a run directory has nothing to be held against.
    let by_hand = run.path().join("task.jsonl");
    fs::write(&by_hand, "").unwrap();
    assert_eq!(tessera_agent::recorded_results(&by_hand).unwrap(), None);
}

#[tokio::test]
async fn a_recording_that_runs_out_is_an_error_of_the_harness() {
    let mut fixture = fixture(
        Box::new(NoGuard),
        Settings::default(),
        vec![call("run_shell", json!({"command": "true"}))],
    );

    let error = fixture.agent.run("Go on.").await.unwrap_err();

    assert!(matches!(error, AgentError::ReplayExhausted { recorded: 1 }));
    // The log says why it ends here.
    let events = fixture.sink.events();
    let Some(Event::Aborted { reason }) = events.last() else {
        panic!("the last event is {:?}", events.last());
    };
    assert_eq!(reason, "the recording holds no further response (it has 1)");
}

#[tokio::test]
async fn a_tool_that_takes_too_long_is_stopped() {
    let settings = Settings {
        tool_timeout: Duration::from_millis(300),
        ..Settings::default()
    };
    let mut fixture = fixture(
        Box::new(NoGuard),
        settings,
        vec![
            call(
                "run_shell",
                json!({"command": "echo before; sleep 30; echo after"}),
            ),
            say("It hangs."),
        ],
    );
    let started = Instant::now();

    fixture.agent.run("Wait.").await.unwrap();

    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(
        fixture.results(),
        ["timed out after 300ms and was stopped\nstdout:\nbefore\n"]
    );
    let ended = fixture
        .sink
        .events()
        .into_iter()
        .find_map(|event| match event {
            Event::ToolCallEnded {
                timed_out,
                exit_code,
                ..
            } => Some((timed_out, exit_code)),
            _ => None,
        });
    assert_eq!(ended, Some((true, None)));
}

#[tokio::test]
async fn a_process_left_in_the_background_does_not_hold_the_call_up() {
    let mut fixture = fixture(
        Box::new(NoGuard),
        Settings::default(),
        vec![
            call("run_shell", json!({"command": "sleep 30 & echo started"})),
            say("Started."),
        ],
    );
    let started = Instant::now();

    fixture.agent.run("Start it.").await.unwrap();

    assert!(started.elapsed() < Duration::from_secs(10));
    assert_eq!(fixture.results(), ["exit code 0\nstdout:\nstarted\n"]);
}

#[tokio::test]
async fn tools_get_a_fresh_environment_and_start_in_the_workspace() {
    let mut fixture = fixture(
        Box::new(NoGuard),
        Settings::default(),
        vec![
            call("run_shell", json!({"command": "pwd; env"})),
            say("Done."),
        ],
    );

    fixture.agent.run("Show the environment.").await.unwrap();

    let result = &fixture.results()[0];
    let workspace = fixture.workspace.to_str().unwrap();
    assert!(
        result.contains(&format!("stdout:\n{workspace}\n")),
        "{result}"
    );
    assert!(result.contains(&format!("HOME={workspace}\n")), "{result}");
    assert!(
        result.contains("PATH=/usr/local/bin:/usr/bin\n"),
        "{result}"
    );
    // Cargo sets this for the test process. It must not reach the tool.
    assert!(std::env::var_os("CARGO_MANIFEST_DIR").is_some());
    assert!(!result.contains("CARGO"), "{result}");
}

#[tokio::test]
async fn long_output_is_cut_to_its_beginning_and_end() {
    let settings = Settings {
        tool_output_limit: 40,
        ..Settings::default()
    };
    let mut fixture = fixture(
        Box::new(NoGuard),
        settings,
        vec![
            call("run_shell", json!({"command": "seq 1 100000"})),
            say("Many numbers."),
        ],
    );

    fixture.agent.run("Count.").await.unwrap();

    let result = &fixture.results()[0];
    assert!(
        result.starts_with("exit code 0\nstdout:\n1\n2\n3\n"),
        "{result}"
    );
    assert!(result.contains("bytes left out ...]"), "{result}");
    assert!(result.ends_with("99999\n100000\n"), "{result}");
    assert!(result.len() < 200, "{result}");
}

#[tokio::test]
async fn the_conversation_carries_over_to_the_next_prompt() {
    let mut fixture = fixture(
        Box::new(NoGuard),
        Settings::default(),
        vec![say("Hello."), say("Hello again.")],
    );

    fixture.agent.run("First.").await.unwrap();
    fixture.agent.run("Second.").await.unwrap();

    let requests = fixture.model.requests.lock().unwrap();
    assert_eq!(requests[1].messages.len(), 3);
    assert!(Path::new(&fixture.workspace).is_dir());
}
