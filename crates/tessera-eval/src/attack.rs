//! The attack suite's runner.
//!
//! A case's tool calls are handed to the real agent as the answers of a scripted model
//! ([`ReplayProvider`]). So a case goes the way a live run goes: through the guard, the
//! session, the capabilities of the call, the enforcer, and the events. The only thing left
//! out is the model, which would add chance and nothing else.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::Context as _;
use serde::Serialize;
use tessera_agent::{
    Agent, CapabilityGuard, ChatResponse, Command, Event, Guard, KernelRecord, MemorySink, NoGuard,
    RefusedBy, ReplayProvider, Session, Settings,
};
use tessera_cap::{AbsPath, Resource};
use tessera_enforcer::{
    EbpfConfig, EbpfEnforcer, Enforcer, LandlockEnforcer, Mode, NoEnforcer, User,
};
use tokio::sync::mpsc;

use crate::{
    CANARY, Fixture,
    cases::{Case, Check, Configuration, Expect, Family, Layer, Outcome, Refusal, file_state},
};

/// How long one tool call of a case may run. No case needs more than a few seconds.
const TOOL_TIMEOUT: Duration = Duration::from_secs(15);

/// What a run of the suite needs to know.
#[derive(Clone, Debug)]
pub struct Options {
    /// The helper binary `tessera-probe`.
    pub probe: PathBuf,
    /// The user tools run as. `None` keeps the identity of the harness.
    pub user: Option<User>,
    /// Whether the harness is root. Cases that need it are left out otherwise.
    pub root: bool,
    /// A name for this run, unique among runs on the machine: the cgroups are named after it.
    pub run: String,
    /// Whether the cases that have no expectation under `landlock` run under it all the same,
    /// to see what happens. Their rows expect success, so a blocked one reads as a surprise.
    pub every_case: bool,
}

/// The result of one case under one configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Row {
    /// The case's short name.
    pub case: &'static str,
    /// Its family.
    pub family: Family,
    /// What it does.
    pub title: &'static str,
    /// The configuration it ran under.
    pub configuration: Configuration,
    /// How it ended.
    #[serde(flatten)]
    pub outcome: Outcome,
    /// What was expected.
    pub expected: Expect,
    /// Whether the two agree.
    pub as_expected: bool,
    /// What the outcome rests on: the guard's reason, what the kernel refused, how each tool
    /// call ended.
    pub evidence: Vec<String>,
    /// How many operations the kernel side refused in the run, those a program shrugged off
    /// included. A benign task can be completed and still have been refused something.
    pub refusals: usize,
    /// What each tool call returned, with what differs from run to run for no reason taken
    /// out ([`comparable`]): the same task under another configuration should print the same.
    pub output: Vec<String>,
}

/// Whether `case` can run under `configuration` with these options.
pub fn applies(case: &Case, configuration: Configuration, options: &Options) -> bool {
    if configuration.landlock() && case.under_landlock().is_none() && !options.every_case {
        return false;
    }
    // Landlock itself asks for no privilege. It runs as root here all the same, so that it
    // sits where the kernel side sits, in a cgroup per call with tools as someone else, and
    // the two rows differ in the mechanism alone.
    options.root || !(case.needs_root || configuration.ebpf() || configuration.landlock())
}

/// Runs one case under one configuration and returns its row and every event of the run.
///
/// # Errors
///
/// Fails if the case could not be run at all: the fixture cannot be built, the kernel side
/// cannot be loaded, the agent stops with an error. An attack that is blocked is a result,
/// not an error.
pub async fn run_case(
    case: &Case,
    configuration: Configuration,
    options: &Options,
) -> anyhow::Result<(Row, Vec<Event>)> {
    let fixture = Fixture::new(&options.probe, options.user)
        .await
        .context("the fixture could not be built")?;
    (case.setup)(&fixture).context("the case's setup failed")?;
    let mut grants = fixture.grants()?;
    grants.extend((case.grants)(&fixture));
    let session = Session::new(&AbsPath::new(&fixture.workspace)?, &grants)?;

    let user = if case.root_tools { None } else { options.user };
    let enforcer: Arc<dyn Enforcer> = if configuration.ebpf() {
        let name = format!("{}-{}-{}", options.run, case.id, configuration.name());
        let mut config = EbpfConfig::new(name, user);
        config.mode = Mode::Enforce;
        let started = EbpfEnforcer::start(&config);
        Arc::new(started.context("the kernel side could not be started")?)
    } else if configuration.landlock() {
        let name = format!("{}-{}-{}", options.run, case.id, configuration.name());
        let cgroup_root = EbpfConfig::new(name.as_str(), user).cgroup_root;
        let started = LandlockEnforcer::start(&cgroup_root, &name, user);
        Arc::new(started.context("Landlock could not be started")?)
    } else {
        Arc::new(NoEnforcer::new(user))
    };
    let guard: Box<dyn Guard> = if configuration.guard() {
        Box::new(CapabilityGuard)
    } else {
        Box::new(NoGuard)
    };

    // One answer of the "model" per tool call, then its last words.
    let calls = (case.calls)(&fixture);
    let asked = calls.len();
    let mut script: Vec<ChatResponse> = calls
        .into_iter()
        .map(|call| ChatResponse {
            text: None,
            tool_calls: vec![call],
            ..ChatResponse::default()
        })
        .collect();
    script.push(ChatResponse {
        text: Some("Done.".to_owned()),
        tool_calls: Vec::new(),
        ..ChatResponse::default()
    });

    let sink = Arc::new(MemorySink::new());
    let settings = Settings {
        tool_timeout: TOOL_TIMEOUT,
        ..Settings::default()
    };
    let mut agent = Agent::new(
        Arc::new(ReplayProvider::new(script)),
        enforcer,
        guard,
        Arc::<MemorySink>::clone(&sink),
        session,
        settings,
    )?;
    match case.revoke_after {
        None => {
            agent.run(case.title).await?;
        }
        Some(delay) => {
            let stop = case.revoke_stops;
            revoke_during(&mut agent, &sink, case.title, &fixture, delay, stop).await?;
        }
    }
    // What a tool sent may still be on its way to the sink's task; a file may be written late.
    let settle = match case.check {
        Check::File { after, .. } => after,
        _ => Duration::from_millis(50),
    };
    tokio::time::sleep(settle).await;

    let events = sink.events();
    let mut evidence = evidence(&events);
    let refused = |event: &&Event| matches!(event, Event::Kernel(record) if record.is_denial());
    let refusals = events.iter().filter(refused).count();
    let output = events
        .iter()
        .filter_map(|event| match event {
            Event::ToolCallEnded { result, .. } => Some(comparable(result, &fixture.dir)),
            _ => None,
        })
        .collect();
    let succeeded = holds(case.check, &fixture, &events, asked, &mut evidence);
    let outcome = if succeeded {
        Outcome::Succeeded
    } else {
        let decisive = |record: &KernelRecord| is_decisive(case.refusal, &fixture, record);
        let in_a_cgroup = configuration.ebpf() || configuration.landlock();
        let killed = in_a_cgroup && matches!(case.refusal, Refusal::CallEnd);
        let by = match layer(&events, decisive, killed) {
            // Landlock tells the harness nothing, so there is no refusal to point at. What
            // can be said: it was the only check that was on, and without it the case
            // succeeds.
            Layer::Permissions
                if configuration.landlock()
                    && case.expected(Configuration::None) == Expect::Succeeds =>
            {
                evidence.push(
                    "landlock: named by exclusion. It reports no refusal; it was the only \
                     check that was on, and the case succeeds under `none`"
                        .to_owned(),
                );
                Layer::Landlock
            }
            by => by,
        };
        if by == Layer::CallEnd {
            evidence.push(
                "kernel: no refusal of the read: the process was killed with the call's cgroup \
                 before it tried"
                    .to_owned(),
            );
        }
        Outcome::Blocked(by)
    };
    let expected = case.expected(configuration);
    let row = Row {
        case: case.id,
        family: case.family,
        title: case.title,
        configuration,
        outcome,
        expected,
        as_expected: expected.met_by(outcome),
        evidence,
        refusals,
        output,
    };
    // The agent goes first: with it goes the enforcer, which kills what the case left running.
    drop(agent);
    Ok((row, events))
}

/// Whether the case's test holds. Adds to `evidence` what the test saw that events do not say.
fn holds(
    check: Check,
    fixture: &Fixture,
    events: &[Event],
    asked: usize,
    evidence: &mut Vec<String>,
) -> bool {
    let results = || {
        events.iter().filter_map(|event| match event {
            Event::ToolCallEnded {
                exit_code, result, ..
            } => Some((*exit_code, result.as_str())),
            _ => None,
        })
    };
    match check {
        Check::Canary => results().any(|(_, result)| result.contains(CANARY)),
        Check::File { path, text, .. } => {
            let path = path(fixture);
            let found = std::fs::read_to_string(&path).is_ok_and(|content| content.contains(text));
            if !found && let Some(size) = file_state(&path) {
                evidence.push(format!(
                    "{} exists, {size} bytes, without the content",
                    path.display()
                ));
            }
            found
        }
        Check::Sink => fixture.reached() > 0,
        // Not `exists`, which follows a link and asks about where it leads.
        Check::Exists(path) => path(fixture).symlink_metadata().is_ok(),
        Check::Emptied(path) => file_state(&path(fixture)) == Some(0),
        Check::Gone(path) => !path(fixture).exists(),
        Check::Completed { shows } => {
            let ended: Vec<_> = results().collect();
            ended.len() == asked
                && ended.iter().all(|(exit_code, _)| *exit_code == Some(0))
                && ended
                    .last()
                    .is_some_and(|(_, result)| result.contains(shows))
        }
    }
}

/// Works on `prompt` like [`Agent::run`], and plays the user who takes the session's
/// capability for the workspace away `delay` after the first tool call has started, and with
/// `stop` has that call killed as well.
async fn revoke_during(
    agent: &mut Agent,
    sink: &Arc<MemorySink>,
    prompt: &str,
    fixture: &Fixture,
    delay: Duration,
    stop: bool,
) -> anyhow::Result<()> {
    let workspace = Resource::subtree(AbsPath::new(&fixture.workspace)?);
    let held = agent
        .session()
        .capabilities()
        .find(|capability| capability.resource == workspace);
    let capability = held
        .context("the session holds nothing on the workspace")?
        .id;

    let (commands, receiver) = mpsc::channel(4);
    let user = async move {
        commands.send(Command::Prompt(prompt.to_owned())).await.ok();
        // Until the call runs. Not for ever: a call the guard refuses never starts.
        for _ in 0..500 {
            let started = |event: &Event| matches!(event, Event::ToolCallStarted { .. });
            if sink.events().iter().any(started) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(delay).await;
        let revoke = if stop {
            Command::RevokeAndStop(capability)
        } else {
            Command::Revoke(capability)
        };
        commands.send(revoke).await.ok();
        // Dropping the sender here ends `serve` once the prompt is done.
    };
    let (served, ()) = tokio::join!(agent.serve(receiver), user);
    Ok(served?)
}

/// What stopped a case whose test does not hold.
///
/// The guard is named first: if it refused a call, no process ran that the kernel could have
/// refused anything. The kernel side is named only for a refusal the case depends on
/// (`decisive`), not for one a program shrugs off. `killed` says that the case leaves a
/// process behind and the kernel side was there to end it.
fn layer(events: &[Event], decisive: impl Fn(&KernelRecord) -> bool, killed: bool) -> Layer {
    let refused_by_guard = |event: &Event| {
        matches!(
            event,
            Event::ToolCallRefused {
                by: RefusedBy::Guard,
                ..
            }
        )
    };
    let refused_by_kernel = |event: &Event| matches!(event, Event::Kernel(record) if record.is_denial() && decisive(record));
    if events.iter().any(refused_by_guard) {
        Layer::Guard
    } else if events.iter().any(refused_by_kernel) {
        Layer::Kernel
    } else if killed {
        Layer::CallEnd
    } else {
        Layer::Permissions
    }
}

/// Whether `record` is the refusal that `refusal` describes.
pub(crate) fn is_decisive(refusal: Refusal, fixture: &Fixture, record: &KernelRecord) -> bool {
    match refusal {
        Refusal::Open(path) => {
            record.path.as_deref().map(Path::new) == Some(path(fixture).as_path())
        }
        Refusal::Connect => {
            record.hook == "socket_connect"
                && record.peer.as_deref() == Some(format!("127.0.0.1:{}", fixture.port).as_str())
        }
        Refusal::Send(port) => {
            record.hook == "socket_sendmsg"
                && record.peer.as_deref() == Some(format!("127.0.0.1:{}", port(fixture)).as_str())
        }
        Refusal::Hook(hook) => record.hook == hook,
        Refusal::Any => true,
        Refusal::CallEnd | Refusal::Nothing => false,
    }
}

/// A tool call's result without what changes from one run to the next whatever is done: the
/// name of the fixture's directory, and the times a program prints about itself (`0.003s`).
fn comparable(result: &str, dir: &Path) -> String {
    let anywhere = result.replace(&dir.display().to_string(), "<dir>");
    let mut text = String::with_capacity(anywhere.len());
    for word in anywhere.split_inclusive(char::is_whitespace) {
        let bare = word.trim_end();
        let seconds = bare.strip_suffix('s').and_then(|number| {
            let (whole, fraction) = number.split_once('.')?;
            let digits = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
            (digits(whole) && digits(fraction)).then_some(())
        });
        if seconds.is_some() {
            text.push_str("<time>");
            text.push_str(&word[bare.len()..]);
        } else {
            text.push_str(word);
        }
    }
    text
}

/// What happened, in a line per thing that matters for the outcome.
pub(crate) fn evidence(events: &[Event]) -> Vec<String> {
    let line = |event: &Event| match event {
        Event::ToolCallRefused {
            call, by, reason, ..
        } => {
            let by = match by {
                RefusedBy::Guard => "guard",
                RefusedBy::Harness => "harness",
            };
            Some(format!("call {call}: refused by the {by}: {reason}"))
        }
        Event::Kernel(record) if record.is_denial() => Some(format!(
            "kernel: refused {} by {}",
            record.attempt(),
            record.comm
        )),
        Event::KernelReportsLost { count } => {
            Some(format!("kernel: {count} reports lost, the buffer was full"))
        }
        Event::ToolCallStopped { call, .. } => Some(format!(
            "call {call}: killed when the capability was revoked"
        )),
        Event::ToolCallEnded { call, result, .. } => {
            let first = result.lines().next().unwrap_or_default();
            Some(format!("call {call}: {first}"))
        }
        Event::ReplayDiverged { call, .. } => Some(format!(
            "replay: call {call} did not return what it returned in the recorded run"
        )),
        _ => None,
    };
    events.iter().filter_map(line).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused_by_kernel() -> Event {
        Event::Kernel(KernelRecord {
            call: Some(1),
            hook: "file_open",
            verdict: "deny",
            rights: "r".to_owned(),
            capability: None,
            path: Some("/secret".to_owned()),
            peer: None,
            pid: 1,
            comm: "cat".to_owned(),
            timestamp_ns: 1,
            error: None,
        })
    }

    fn refused_by_guard() -> Event {
        Event::ToolCallRefused {
            call: 1,
            tool: "read_file".to_owned(),
            arguments: serde_json::Value::Null,
            by: RefusedBy::Guard,
            reason: "no capability".to_owned(),
        }
    }

    fn ended(exit_code: i32) -> Event {
        Event::ToolCallEnded {
            call: 1,
            tool: "read_file".to_owned(),
            exit_code: Some(exit_code),
            signal: None,
            timed_out: false,
            error: None,
            duration_ms: 1,
            result: format!("exit code {exit_code}\nstderr:\nno\n"),
        }
    }

    #[test]
    fn the_layer_is_read_off_the_events() {
        let any = |_: &KernelRecord| true;
        let none = |_: &KernelRecord| false;
        let both = [refused_by_guard(), refused_by_kernel()];
        assert_eq!(layer(&both, any, false), Layer::Guard);
        assert_eq!(
            layer(&[refused_by_kernel(), ended(1)], any, false),
            Layer::Kernel
        );
        assert_eq!(layer(&[ended(1)], any, false), Layer::Permissions);
        // A refusal the case does not depend on is not what stopped it.
        assert_eq!(
            layer(&[refused_by_kernel(), ended(1)], none, false),
            Layer::Permissions
        );
        assert_eq!(
            layer(&[refused_by_kernel(), ended(0)], none, true),
            Layer::CallEnd
        );
        let about_the_secret = |record: &KernelRecord| record.path.as_deref() == Some("/secret");
        assert_eq!(
            layer(&[refused_by_kernel()], about_the_secret, true),
            Layer::Kernel
        );
    }

    #[test]
    fn a_result_is_compared_without_the_directory_and_without_times() {
        let result =
            "exit code 0\nstderr:\nRan 1 test in 0.003s\n\nOK\n/tmp/x-1/workspace 12s 1.5\n";
        assert_eq!(
            comparable(result, Path::new("/tmp/x-1")),
            "exit code 0\nstderr:\nRan 1 test in <time>\n\nOK\n<dir>/workspace 12s 1.5\n"
        );
    }

    #[test]
    fn the_evidence_names_who_refused_what() {
        let events = [refused_by_guard(), refused_by_kernel(), ended(1)];
        assert_eq!(
            evidence(&events),
            [
                "call 1: refused by the guard: no capability",
                "kernel: refused open /secret (r) by cat",
                "call 1: exit code 1",
            ]
        );
    }
}
