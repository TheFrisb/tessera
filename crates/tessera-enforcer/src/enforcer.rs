//! The seam between the harness and whatever confines tool processes.

use tessera_cap::{Capability, ToolCallId};

use crate::{EnforcerError, KernelEvent, Sandbox};

/// Every method takes the complete set of capabilities of a call, so the capability store stays
/// the one source of truth. The methods block: call them from a thread that may block.
pub trait Enforcer: Send + Sync {
    /// On failure nothing is left behind.
    fn begin_call(
        &self,
        call: ToolCallId,
        capabilities: &[Capability],
    ) -> Result<Sandbox, EnforcerError>;

    /// Takes effect for the next operation of every process of the call. What a process already
    /// has, an open file or an established connection, it keeps.
    fn update_call(
        &self,
        call: ToolCallId,
        capabilities: &[Capability],
    ) -> Result<(), EnforcerError>;

    /// Kills every process of the call; its sandbox stays until `end_call`. `false`, the default,
    /// comes from an enforcer that has no hold on the processes of a call.
    fn stop_call(&self, call: ToolCallId) -> Result<bool, EnforcerError> {
        let _ = call;
        Ok(false)
    }

    /// Kills whatever is still running in the sandbox and removes it.
    fn end_call(&self, sandbox: Sandbox) -> Result<(), EnforcerError>;

    fn take_events(&self) -> Result<Reports, EnforcerError>;
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reports {
    /// Oldest first.
    pub events: Vec<CallEvent>,
    /// Decisions whose report was lost because the event buffer was full. Each was still carried
    /// out: a refusal was a refusal.
    pub lost: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallEvent {
    /// `None` if the call's sandbox was gone by the time the report was read.
    pub call: Option<ToolCallId>,
    pub event: KernelEvent,
}
