//! The baseline: no confinement.

use tessera_cap::{Capability, ToolCallId};

use crate::{Enforcer, EnforcerError, Reports, Sandbox, User};

/// Tool processes still run as the given user, so that a comparison with the eBPF enforcer
/// differs in the confinement only. Processes a tool leaves behind are not tracked.
#[derive(Clone, Copy, Debug)]
pub struct NoEnforcer {
    user: Option<User>,
}

impl NoEnforcer {
    /// With `user`, tool processes drop to that user, which needs root.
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

    fn take_events(&self) -> Result<Reports, EnforcerError> {
        Ok(Reports::default())
    }
}
