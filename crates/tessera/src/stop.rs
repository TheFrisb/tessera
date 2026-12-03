//! The signals that ask the harness to end.
//!
//! Ending the ordinary way matters: the enforcer kills what the tools left running and
//! removes its cgroups when it is dropped, and a process that dies on a signal drops nothing.
//! Ctrl-C is one of three ways to be asked. `kill` and `timeout` send a termination, and a
//! terminal window that is closed sends a hangup. All three are waited for here, by every
//! command.
//!
//! One signal cannot be waited for: a kill (`SIGKILL`). What a killed harness leaves behind is
//! cleared away by the next run (`Cgroup::create_run` in `tessera-enforcer`).

use anyhow::Context as _;
use tokio::signal::unix::{Signal, SignalKind, signal};

/// The three signals, listened for from the moment this is made.
pub(crate) struct Stop {
    interrupt: Signal,
    terminate: Signal,
    hangup: Signal,
}

impl Stop {
    /// Starts to listen. Must be called on the async runtime.
    pub(crate) fn new() -> anyhow::Result<Self> {
        Ok(Self {
            interrupt: signal(SignalKind::interrupt()).context("waiting for an interrupt")?,
            terminate: signal(SignalKind::terminate()).context("waiting for termination")?,
            hangup: signal(SignalKind::hangup()).context("waiting for a hangup")?,
        })
    }

    /// Returns when the first of the signals arrives. May be dropped and called again: a
    /// signal that arrived in between is not lost.
    pub(crate) async fn asked(&mut self) {
        tokio::select! {
            _ = self.interrupt.recv() => {}
            _ = self.terminate.recv() => {}
            _ = self.hangup.recv() => {}
        }
    }
}
