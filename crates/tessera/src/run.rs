//! `tessera run`: the terminal UI.

use std::{
    io::{IsTerminal as _, stdout},
    path::PathBuf,
    sync::Arc,
};

use anyhow::{Context as _, bail};
use crossterm::{
    event::{DisableBracketedPaste, EnableBracketedPaste},
    execute,
};
use tessera_agent::{Event, EventSink};
use tokio::sync::mpsc;

use crate::{
    cli::RunArguments,
    config::{EnforcerKind, ModeKind},
    setup::{Run, Setup},
    tui::{self, Busy, State, Status, UiSink},
};

/// How many commands may wait for the agent. The agent takes them as they come, so more than
/// one waits only if the user types faster than a capability is written to a map.
const COMMANDS: usize = 16;

/// Runs the UI until the user quits, and returns the run's directory.
pub(crate) fn run(arguments: &RunArguments) -> anyhow::Result<PathBuf> {
    if !std::io::stdin().is_terminal() || !stdout().is_terminal() {
        bail!("`tessera run` needs a terminal: use `tessera exec` in a script");
    }
    // Everything that can fail for a reason the user should read comes before the screen is
    // taken over.
    let setup = Setup::new(&arguments.common)?;
    let enforcement = setup.config.enforcement;
    let mode = match (enforcement.enforcer, enforcement.mode) {
        (EnforcerKind::None | EnforcerKind::Landlock, _) => None,
        (EnforcerKind::Ebpf, ModeKind::Enforce) => Some("enforce"),
        (EnforcerKind::Ebpf, ModeKind::Audit) => Some("audit"),
    };
    let sink = Arc::new(UiSink::new(State::new(Status {
        label: setup.label(),
        mode,
        model: setup.model.name(),
        max_turns: setup.config.agent.max_turns,
    })));
    let Run {
        mut agent,
        log,
        events,
    } = setup.start(vec![Arc::<UiSink>::clone(&sink)])?;
    {
        let mut state = sink.state();
        state.opened();
        state.note("Type a task and press Enter. /help lists the commands.");
    }

    // One thread for everything. The kernel kills a tool process when the thread that started
    // it ends, and this thread ends only with the harness.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("the async runtime could not be started")?;
    let (commands, received) = mpsc::channel(COMMANDS);
    let workspace = setup.workspace.as_path().to_owned();

    let mut terminal = ratatui::try_init().context("the terminal could not be set up")?;
    // Pasted text then arrives as one event, and not as keys, Enter among them, that would
    // send each of its lines.
    execute!(stdout(), EnableBracketedPaste).ok();
    let ended = runtime.block_on(async {
        // The agent and the UI take turns on this thread. Whichever ends first ends both: the
        // UI when the user quits, the agent only when the harness cannot go on.
        tokio::select! {
            served = agent.serve(received) => served.map_err(anyhow::Error::from),
            closed = tui::run(&mut terminal, &sink, commands, workspace) => closed,
        }
    });
    execute!(stdout(), DisableBracketedPaste).ok();
    ratatui::restore();

    if ended.is_ok() && sink.state().busy != Busy::Idle {
        let reason = "interrupted".to_owned();
        events.emit(&Event::Aborted { reason })?;
    }
    log.finish()?;
    ended?;
    Ok(log.dir().to_owned())
}
