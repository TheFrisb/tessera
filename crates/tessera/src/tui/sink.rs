//! How the run's events reach the screen.

use std::{
    io,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use tessera_agent::{Event, EventSink};
use tokio::sync::Notify;

use super::state::State;

/// The UI's end of the event stream.
///
/// An event changes the state at once, under a lock, and asks for a redraw. There is no queue
/// between the agent and the screen, so there is nothing that could fill up or fall behind:
/// the agent emits from the same thread that draws.
#[derive(Debug)]
pub(crate) struct UiSink {
    state: Mutex<State>,
    redraw: Arc<Notify>,
}

impl UiSink {
    pub(crate) fn new(state: State) -> Self {
        Self {
            state: Mutex::new(state),
            redraw: Arc::new(Notify::new()),
        }
    }

    /// The state, to read or to change. Never keep it across an `await`.
    pub(crate) fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Completes when something has changed since the screen was last drawn.
    pub(crate) async fn changed(&self) {
        self.redraw.notified().await;
    }
}

impl EventSink for UiSink {
    fn emit(&self, event: &Event) -> io::Result<()> {
        self.state().apply(event);
        // Remembered if nobody is waiting yet, so no change is missed.
        self.redraw.notify_one();
        Ok(())
    }
}
