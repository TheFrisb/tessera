//! The seam between the harness and whatever confines tool processes.

use tessera_cap::{Capability, ToolCallId};

use crate::{EnforcerError, KernelEvent, Sandbox};

/// Confines the processes of tool calls to what their capabilities allow.
///
/// There are two implementations, and choosing between them is how the evaluation compares
/// kernel enforcement with none: [`EbpfEnforcer`](crate::EbpfEnforcer) and
/// [`NoEnforcer`](crate::NoEnforcer).
///
/// Every method takes the complete set of capabilities of a call, never a single change. The
/// enforcer works out what differs from what it has applied. That keeps the capability store the
/// one source of truth: nothing can be granted in the kernel that the store does not hold.
///
/// The methods block for as long as the kernel needs, which for [`end_call`](Self::end_call)
/// includes waiting for processes to die. Call them from a thread that may block.
pub trait Enforcer: Send + Sync {
    /// Prepares confinement for a tool call that is about to start, with the capabilities it
    /// holds at that moment.
    ///
    /// # Errors
    ///
    /// Fails if the call already has a sandbox or the confinement cannot be set up. Nothing is
    /// left behind in that case.
    fn begin_call(
        &self,
        call: ToolCallId,
        capabilities: &[Capability],
    ) -> Result<Sandbox, EnforcerError>;

    /// Replaces what a running call may do with `capabilities`.
    ///
    /// Takes effect for the next operation of every process of the call. What a process already
    /// has, an open file or an established connection, it keeps.
    ///
    /// # Errors
    ///
    /// Fails if the call has no sandbox or the kernel side cannot be updated.
    fn update_call(
        &self,
        call: ToolCallId,
        capabilities: &[Capability],
    ) -> Result<(), EnforcerError>;

    /// Kills every process of a running call, now, and says whether it could. The call is not
    /// ended by this: its sandbox stays until [`end_call`](Self::end_call).
    ///
    /// This is the other half of a revocation. A capability that is taken away is gone for
    /// the next operation, but a file that is open stays open. Only the end of the process
    /// that holds it closes it.
    ///
    /// The answer is `false` from an enforcer that has no hold on the processes of a call.
    /// That is the default.
    ///
    /// # Errors
    ///
    /// Fails if the call has no sandbox or its processes cannot be killed.
    fn stop_call(&self, call: ToolCallId) -> Result<bool, EnforcerError> {
        let _ = call;
        Ok(false)
    }

    /// Ends a tool call: kills whatever is still running in its sandbox and removes the sandbox.
    ///
    /// # Errors
    ///
    /// Fails if the call has no sandbox or it cannot be removed.
    fn end_call(&self, sandbox: Sandbox) -> Result<(), EnforcerError>;

    /// Takes the decisions reported since the last time, and the number of those that were
    /// made but could not be reported.
    ///
    /// # Errors
    ///
    /// Fails if a report cannot be read.
    fn take_events(&self) -> Result<Reports, EnforcerError>;
}

/// What an [`Enforcer`] has to tell since it was last asked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reports {
    /// The decisions reported, oldest first.
    pub events: Vec<CallEvent>,
    /// How many more decisions there were whose report was lost, because the buffer between
    /// the kernel side and the harness was full. Every one of them was carried out: a refusal
    /// was a refusal. What is missing is the line in the record.
    pub lost: u64,
}

/// A decision the kernel side reported, together with the tool call it concerns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallEvent {
    /// The call whose sandbox the process was in. `None` if that sandbox was gone by the time
    /// the report was read.
    pub call: Option<ToolCallId>,
    /// What happened.
    pub event: KernelEvent,
}
