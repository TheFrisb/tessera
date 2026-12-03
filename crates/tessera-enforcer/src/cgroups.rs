//! A baseline for measurements: a cgroup per call and nothing else.

use std::{
    collections::BTreeMap,
    fs::File,
    path::Path,
    sync::{Mutex, MutexGuard, PoisonError},
};

use tessera_cap::{Capability, ToolCallId};

use crate::{Cgroup, Enforcer, EnforcerError, Reports, Sandbox, User};

/// The baseline of the benchmarks: confines nothing, but puts every call into a cgroup of its
/// own, as the eBPF enforcer does. It kills what a call leaves running when the call ends.
#[derive(Debug)]
pub struct CgroupEnforcer {
    user: Option<User>,
    state: Mutex<State>,
}

#[derive(Debug)]
struct State {
    run: Option<Cgroup>,
    calls: BTreeMap<ToolCallId, Cgroup>,
}

impl CgroupEnforcer {
    pub fn start(
        cgroup_root: &Path,
        run_id: &str,
        user: Option<User>,
    ) -> Result<Self, EnforcerError> {
        let run = Cgroup::create_run(cgroup_root, run_id)?;
        Ok(Self {
            user,
            state: Mutex::new(State {
                run: Some(run),
                calls: BTreeMap::new(),
            }),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Enforcer for CgroupEnforcer {
    fn begin_call(
        &self,
        call: ToolCallId,
        _capabilities: &[Capability],
    ) -> Result<Sandbox, EnforcerError> {
        let mut state = self.state();
        if state.calls.contains_key(&call) {
            return Err(EnforcerError::CallExists(call));
        }
        let run = state.run.as_ref().ok_or(EnforcerError::UnknownCall(call))?;
        let cgroup = Cgroup::create(run.path().join(format!("call-{call}")))?;
        let opened = File::options().write(true).open(cgroup.procs_path());
        match opened {
            Ok(cgroup_procs) => {
                state.calls.insert(call, cgroup);
                Ok(Sandbox::new(call, Some(cgroup_procs), self.user))
            }
            Err(error) => {
                cgroup.remove().ok();
                Err(EnforcerError::Command(error))
            }
        }
    }

    fn update_call(
        &self,
        call: ToolCallId,
        _capabilities: &[Capability],
    ) -> Result<(), EnforcerError> {
        if self.state().calls.contains_key(&call) {
            Ok(())
        } else {
            Err(EnforcerError::UnknownCall(call))
        }
    }

    fn stop_call(&self, call: ToolCallId) -> Result<bool, EnforcerError> {
        let state = self.state();
        let cgroup = state
            .calls
            .get(&call)
            .ok_or(EnforcerError::UnknownCall(call))?;
        cgroup.kill()?;
        Ok(true)
    }

    fn end_call(&self, sandbox: Sandbox) -> Result<(), EnforcerError> {
        let call = sandbox.call();
        drop(sandbox);
        let mut state = self.state();
        let cgroup = state
            .calls
            .remove(&call)
            .ok_or(EnforcerError::UnknownCall(call))?;
        cgroup.kill()?;
        cgroup.wait_until_empty()?;
        cgroup.remove()
    }

    fn take_events(&self) -> Result<Reports, EnforcerError> {
        Ok(Reports::default())
    }
}

impl Drop for CgroupEnforcer {
    fn drop(&mut self) {
        // Best effort, as for the kernel side: this also runs while unwinding from a panic.
        let mut state = self.state();
        for cgroup in std::mem::take(&mut state.calls).into_values() {
            cgroup.kill().ok();
            cgroup.wait_until_empty().ok();
            cgroup.remove().ok();
        }
        if let Some(run) = state.run.take() {
            run.remove().ok();
        }
    }
}
