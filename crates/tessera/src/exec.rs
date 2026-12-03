//! `tessera exec`: one task, no terminal UI.
//!
//! The evaluation and the tests drive the harness through this command.

use std::{io::Write, sync::Arc};

use anyhow::{Context as _, bail};
use tessera_agent::{Event, EventSink};

use crate::{
    cli::ExecArguments,
    lines::LineSink,
    setup::{Run, Setup},
    stop::Stop,
};

/// Runs the task of `arguments` and writes one line per event to `out`.
pub(crate) fn exec(
    arguments: &ExecArguments,
    out: impl Write + Send + 'static,
) -> anyhow::Result<()> {
    let setup = Setup::new(&arguments.common)?;
    let lines = Arc::new(LineSink::new(out));
    let Run {
        mut agent,
        log,
        events,
    } = setup.start(vec![Arc::<LineSink<_>>::clone(&lines)])?;

    // One thread for everything. The kernel kills a tool process when the thread that started
    // it ends, and this thread ends only with the harness.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("the async runtime could not be started")?;
    let finished: anyhow::Result<bool> = runtime.block_on(async {
        let mut stop = Stop::new()?;
        tokio::select! {
            outcome = agent.run(&arguments.prompt) => {
                outcome.map(|_| true).map_err(anyhow::Error::from)
            }
            // Returning from here, instead of dying on the signal, lets the enforcer kill the
            // tools and remove its cgroups on the way out.
            () = stop.asked() => Ok(false),
        }
    });

    if matches!(finished, Ok(false)) {
        let reason = "interrupted".to_owned();
        events.emit(&Event::Aborted { reason })?;
    }
    log.finish()?;
    lines.note("log", &log.dir().display().to_string())?;
    if finished? {
        Ok(())
    } else {
        bail!("interrupted")
    }
}
