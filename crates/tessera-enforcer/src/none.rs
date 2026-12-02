//! The baseline: no confinement.

use tessera_cap::{Capability, ToolCallId};

use crate::{CallEvent, Enforcer, EnforcerError, Sandbox, User};

/// An [`Enforcer`] that confines nothing.
///
/// Tool processes still run as the given user, so that a comparison with
/// [`EbpfEnforcer`](crate::EbpfEnforcer) differs in the confinement and in nothing else.
/// Capabilities are accepted and ignored, and no decision is ever reported. Processes a tool
/// leaves behind are not tracked and survive the end of the call.
#[derive(Clone, Copy, Debug)]
pub struct NoEnforcer {
    user: Option<User>,
}

impl NoEnforcer {
    /// Creates the baseline enforcer. With `user`, tool processes drop to that user, which needs
    /// root; with `None` they keep the identity of the harness.
    pub const fn new(user: Option<User>) -> Self {
        Self { user }
    }
}

impl Enforcer for NoEnforcer {
    fn begin_call(
        &self,
        call: ToolCallId,
        _capabilities: &[Capability],
    ) -> Result<Sandbox, EnforcerError> {
        Ok(Sandbox::new(call, None, self.user))
    }

    fn update_call(
        &self,
        _call: ToolCallId,
        _capabilities: &[Capability],
    ) -> Result<(), EnforcerError> {
        Ok(())
    }

    fn end_call(&self, _sandbox: Sandbox) -> Result<(), EnforcerError> {
        Ok(())
    }

    fn take_events(&self) -> Result<Vec<CallEvent>, EnforcerError> {
        Ok(Vec::new())
    }
}
