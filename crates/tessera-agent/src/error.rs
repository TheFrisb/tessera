//! What can go wrong in the harness itself.
//!
//! A tool that fails, a path the guard refuses, an operation the kernel denies: none of these is
//! an error here. They are results, and they go back to the model. An [`AgentError`] means the
//! harness could not do its own work, and the run stops.

use std::{io, path::PathBuf};

use tessera_cap::CapError;
use tessera_enforcer::EnforcerError;
use thiserror::Error;

/// A failure of the harness.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AgentError {
    /// The capability model rejected an operation of the harness.
    #[error("the capability model rejected an operation")]
    Capability(#[from] CapError),

    /// Confinement could not be set up, changed or removed.
    #[error("the enforcer failed")]
    Enforcer(#[from] EnforcerError),

    /// The model provider did not deliver a response.
    #[error("the model provider failed: {0}")]
    Model(String),

    /// The user stopped the work on a prompt.
    #[error("cancelled by the user")]
    Cancelled,

    /// A recording was asked for more responses than it holds.
    #[error("the recording holds no further response (it has {recorded})")]
    ReplayExhausted {
        /// How many responses the recording had.
        recorded: usize,
    },

    /// A file the harness needs could not be read.
    #[error("could not read {}", path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: io::Error,
    },

    /// A line of a recording is not a model response.
    #[error("{}, line {line}: not a recorded model response", path.display())]
    ReplayFormat {
        /// The recording.
        path: PathBuf,
        /// The line, counting from one.
        line: usize,
        /// What the parser said.
        #[source]
        source: serde_json::Error,
    },

    /// The run log could not be written. The log is the record of what happened, so a run does
    /// not go on without it.
    #[error("could not write {}", path.display())]
    Log {
        /// The file or directory.
        path: PathBuf,
        /// Why.
        #[source]
        source: io::Error,
    },

    /// An event could not be delivered to a sink.
    #[error("an event could not be recorded")]
    Sink(#[source] io::Error),

    /// A call into the enforcer, which runs on a thread that may block, did not come back.
    #[error("a blocking task failed")]
    Task(#[from] tokio::task::JoinError),
}
