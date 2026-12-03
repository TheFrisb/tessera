//! What can go wrong in the harness itself.
//! A refused or failed tool call is a result for the model, not an error here.

use std::{io, path::PathBuf};

use tessera_cap::CapError;
use tessera_enforcer::EnforcerError;
use thiserror::Error;

#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AgentError {
    #[error("the capability model rejected an operation")]
    Capability(#[from] CapError),

    #[error("the enforcer failed")]
    Enforcer(#[from] EnforcerError),

    #[error("the model provider failed: {0}")]
    Model(String),

    #[error("cancelled by the user")]
    Cancelled,

    #[error("the recording holds no further response (it has {recorded})")]
    ReplayExhausted { recorded: usize },

    #[error("could not read {}", path.display())]
    Read {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("{}, line {line}: not a recorded model response", path.display())]
    ReplayFormat {
        path: PathBuf,
        /// Counting from one.
        line: usize,
        #[source]
        source: serde_json::Error,
    },

    /// The log is the record of the run: a run does not go on without it.
    #[error("could not write {}", path.display())]
    Log {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("an event could not be recorded")]
    Sink(#[source] io::Error),

    /// A call into the enforcer, on a thread that may block, did not come back.
    #[error("a blocking task failed")]
    Task(#[from] tokio::task::JoinError),
}
