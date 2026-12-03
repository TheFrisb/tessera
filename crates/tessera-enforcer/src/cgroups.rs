//! A baseline for measurements: a cgroup per call and nothing else.

use std::{
    collections::BTreeMap,
    fs::File,
    path::Path,
    sync::{Mutex, MutexGuard, PoisonError},
};

use tessera_cap::{Capability, ToolCallId};

use crate::{Cgroup, Enforcer, EnforcerError, Reports, Sandbox, User};

/// An [`Enforcer`] that confines nothing, but puts the processes of every call into a cgroup of
/// the call's own, where [`EbpfEnforcer`](crate::EbpfEnforcer) puts them.
///
/// It exists for the benchmarks. A process in a tool call's cgroup differs from one in the
/// harness's cgroup in more than the kernel side's lookup: the cgroup lies deeper and the kernel
/// accounts for it separately, which costs something whenever a process starts. Measured against
/// this baseline, what is left is the kernel side alone. No program is told about these cgroups,
/// so a hook of the kernel side that is loaded lets their processes go at its first test.
///
/// Like the kernel side, and unlike [`NoEnforcer`](crate::NoEnforcer), it kills what a call
/// leaves running when the call ends. Dropping it removes the cgroups.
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
    /// Creates the cgroup of this run, `run_id` under `cgroup_root`, which is created if
    /// missing. Tool processes run as `user`, if there is one.
    ///
    /// # Errors
    ///
    /// Fails if the cgroup cannot be created: no privileges, or a run of that name exists.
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
