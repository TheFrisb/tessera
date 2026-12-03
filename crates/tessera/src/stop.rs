//! The signals that ask the harness to end. Ending the ordinary way matters: the enforcer
//! removes its cgroups when dropped, and a process that dies on a signal drops nothing.

use anyhow::Context as _;
use tokio::signal::unix::{Signal, SignalKind, signal};

pub(crate) struct Stop {
    interrupt: Signal,
    terminate: Signal,
    hangup: Signal,
}

impl Stop {
    /// Must be called on the async runtime.
    pub(crate) fn new() -> anyhow::Result<Self> {
        Ok(Self {
            interrupt: signal(SignalKind::interrupt()).context("waiting for an interrupt")?,
            terminate: signal(SignalKind::terminate()).context("waiting for termination")?,
            hangup: signal(SignalKind::hangup()).context("waiting for a hangup")?,
        })
    }

    /// May be dropped and called again: a signal that arrived in between is not lost.
    pub(crate) async fn asked(&mut self) {
        tokio::select! {
            _ = self.interrupt.recv() => {}
            _ = self.terminate.recv() => {}
            _ = self.hangup.recv() => {}
        }
    }
}
