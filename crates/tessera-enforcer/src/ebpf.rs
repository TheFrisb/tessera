//! Confinement by the eBPF programs: one cgroup per tool call, with the call's capabilities
//! written into the kernel maps under that cgroup's id.

use std::{
    collections::BTreeMap,
    fs::{self, File},
    mem,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{Mutex, MutexGuard, PoisonError},
    thread,
    time::{Duration, Instant},
};

use tessera_cap::{Capability, CapabilityId, PathEntry, ToolCallId, net_entries, path_entries};

use crate::{
    CallEvent, Cgroup, Enforcer, EnforcerError, KernelOffsets, LoadedPrograms, Mode, Reports,
    Sandbox, User, prerequisites::lsm_modules,
};

/// Where the kernel lists the active security modules.
pub(crate) const LSM_LIST: &str = "/sys/kernel/security/lsm";

/// How long [`Enforcer::end_call`] waits for killed processes to disappear.
const KILL_TIMEOUT: Duration = Duration::from_secs(5);

/// How an [`EbpfEnforcer`] is set up.
#[derive(Clone, Debug)]
pub struct EbpfConfig {
    /// Directory under which this run's cgroups are created. It is created if missing.
    pub cgroup_root: PathBuf,
    /// A name for this run, unique among the runs that share `cgroup_root`.
    pub run_id: String,
    /// Whether operations no capability covers are refused or only reported.
    pub mode: Mode,
    /// Whether allowed operations are reported too.
    pub report_allows: bool,
    /// Whether tool processes may connect to Unix domain sockets.
    pub allow_unix_sockets: bool,
    /// The user tool processes run as. `None` keeps the identity of the harness, which is root.
    pub user: Option<User>,
}

impl EbpfConfig {
    /// A configuration with the usual cgroup location and the safe defaults: audit mode, allowed
    /// operations not reported, no Unix sockets.
    pub fn new(run_id: impl Into<String>, user: Option<User>) -> Self {
        Self {
            cgroup_root: PathBuf::from("/sys/fs/cgroup/tessera"),
            run_id: run_id.into(),
            mode: Mode::Audit,
            report_allows: false,
            allow_unix_sockets: false,
            user,
        }
    }
}

/// An [`Enforcer`] backed by the eBPF programs.
///
/// Dropping it kills every tool process still running and removes the cgroups. The programs and
/// maps go with it: nothing is pinned.
#[derive(Debug)]
pub struct EbpfEnforcer {
    user: Option<User>,
    allow_unix_sockets: bool,
    state: Mutex<State>,
}

#[derive(Debug)]
struct State {
    programs: LoadedPrograms,
    /// The cgroup that holds this run's call cgroups. No process is ever in it directly.
    run: Option<Cgroup>,
    calls: BTreeMap<ToolCallId, Call>,
    /// Events read from the kernel and not yet taken by the harness.
    pending: Vec<CallEvent>,
    /// How many lost reports the harness has been told of. The kernel side counts from the
    /// moment the programs were loaded.
    lost_told: u64,
}

/// One tool call: its cgroup, and exactly what the kernel maps hold for that cgroup.
#[derive(Debug)]
struct Call {
    cgroup: Cgroup,
    paths: BTreeMap<Vec<u8>, PathEntry>,
    endpoints: BTreeMap<(Ipv4Addr, Option<u16>), CapabilityId>,
}

impl EbpfEnforcer {
    /// Loads and attaches the programs and creates the cgroup for this run.
    ///
    /// # Errors
    ///
    /// Fails if the kernel's BPF security module is not active, if the process may not load eBPF
    /// programs, if the verifier rejects one, or if the run's cgroup cannot be created, for
    /// example because a run of the same name exists.
    pub fn start(config: &EbpfConfig) -> Result<Self, EnforcerError> {
        require_bpf_lsm(Path::new(LSM_LIST))?;
        let offsets = KernelOffsets::from_running_kernel()?;
        let mut programs = LoadedPrograms::load(&offsets)?;
        programs.configure(config.mode, config.report_allows)?;

        fs::create_dir_all(&config.cgroup_root).map_err(|source| EnforcerError::Cgroup {
            path: config.cgroup_root.clone(),
            source,
        })?;
        let run = Cgroup::create(config.cgroup_root.join(&config.run_id))?;

        Ok(Self {
            user: config.user,
            allow_unix_sockets: config.allow_unix_sockets,
            state: Mutex::new(State {
                programs,
                run: Some(run),
                calls: BTreeMap::new(),
                pending: Vec::new(),
                lost_told: 0,
            }),
        })
    }

    /// The state, also if another thread panicked while holding it. Every operation leaves the
    /// state describing what is actually in the kernel, so it stays usable.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Enforcer for EbpfEnforcer {
    fn begin_call(
        &self,
        call: ToolCallId,
        capabilities: &[Capability],
    ) -> Result<Sandbox, EnforcerError> {
        let mut state = self.state();
        if state.calls.contains_key(&call) {
            return Err(EnforcerError::CallExists(call));
        }
        let run = state.run.as_ref().ok_or(EnforcerError::UnknownCall(call))?;
        let cgroup = Cgroup::create(run.path().join(format!("call-{call}")))?;
        let mut entry = Call {
            cgroup,
            paths: BTreeMap::new(),
            endpoints: BTreeMap::new(),
        };

        // Capabilities first, then "managed": by the time a process can be judged, everything
        // it may do is in place.
        let prepared = (|| {
            state.programs.sync(&mut entry, capabilities)?;
            state
                .programs
                .manage(entry.cgroup.id(), self.allow_unix_sockets)?;
            File::options()
                .write(true)
                .open(entry.cgroup.procs_path())
                .map_err(EnforcerError::Command)
        })();
        match prepared {
            Ok(cgroup_procs) => {
                state.calls.insert(call, entry);
                Ok(Sandbox::new(call, Some(cgroup_procs), self.user))
            }
            Err(error) => {
                state.programs.forget(entry);
                Err(error)
            }
        }
    }

    fn update_call(
        &self,
        call: ToolCallId,
        capabilities: &[Capability],
    ) -> Result<(), EnforcerError> {
        let state = &mut *self.state();
        let entry = state
            .calls
            .get_mut(&call)
            .ok_or(EnforcerError::UnknownCall(call))?;
        state.programs.sync(entry, capabilities)
    }

    fn end_call(&self, sandbox: Sandbox) -> Result<(), EnforcerError> {
        let call = sandbox.call();
        // The sandbox is spent: no further command can be made from it.
        drop(sandbox);
        let mut state = self.state();
        let entry = state
            .calls
            .get(&call)
            .ok_or(EnforcerError::UnknownCall(call))?;
        entry.cgroup.kill()?;
        wait_until_empty(&entry.cgroup)?;
        // Read what the call's processes did while the call is still known by its cgroup.
        state.read_events()?;
        if let Some(entry) = state.calls.remove(&call) {
            state.programs.forget(entry);
        }
        Ok(())
    }

    fn take_events(&self) -> Result<Reports, EnforcerError> {
        let mut state = self.state();
        state.read_events()?;
        let lost_in_all = state.programs.lost_reports()?;
        let lost = lost_in_all.wrapping_sub(state.lost_told);
        state.lost_told = lost_in_all;
        Ok(Reports {
            events: mem::take(&mut state.pending),
            lost,
        })
    }
}

impl Drop for EbpfEnforcer {
    fn drop(&mut self) {
        // Best effort: this also runs while unwinding from a panic, and whatever fails here is
        // cleaned up by the kernel when the process exits, except for empty cgroup directories.
        let mut state = self.state();
        for entry in mem::take(&mut state.calls).into_values() {
            entry.cgroup.kill().ok();
            wait_until_empty(&entry.cgroup).ok();
            state.programs.forget(entry);
        }
        if let Some(run) = state.run.take() {
            run.remove().ok();
        }
    }
}

impl State {
    /// Moves everything in the kernel's event buffer to `pending`, naming the call each event
    /// belongs to.
    fn read_events(&mut self) -> Result<(), EnforcerError> {
        while let Some(event) = self.programs.next_event()? {
            let call = self
                .calls
                .iter()
                .find(|(_, entry)| entry.cgroup.id() == event.cgroup)
                .map(|(call, _)| *call);
            self.pending.push(CallEvent { call, event });
        }
        Ok(())
    }
}

impl LoadedPrograms {
    /// Makes the kernel maps hold exactly what `capabilities` compile to for the cgroup of
    /// `call`, by writing only the difference to what they hold now.
    ///
    /// New and changed entries are written before stale ones are removed. In between, a process
    /// may still be judged by an entry that is about to go, but never by less than both the old
    /// and the new set allow.
    fn sync(&mut self, call: &mut Call, capabilities: &[Capability]) -> Result<(), EnforcerError> {
        let cgroup = call.cgroup.id();

        let paths = path_entries(capabilities);
        for (pattern, entry) in &paths {
            if call.paths.get(pattern) != Some(entry) {
                let id = entry.capability.as_u64();
                self.grant_path(cgroup, pattern, entry.rights.bits(), id)?;
                call.paths.insert(pattern.clone(), *entry);
            }
        }
        let stale: Vec<Vec<u8>> = call
            .paths
            .keys()
            .filter(|pattern| !paths.contains_key(*pattern))
            .cloned()
            .collect();
        for pattern in stale {
            self.revoke_path(cgroup, &pattern)?;
            call.paths.remove(&pattern);
        }

        let endpoints = net_entries(capabilities);
        for (endpoint, capability) in &endpoints {
            if call.endpoints.get(endpoint) != Some(capability) {
                self.grant_net(cgroup, endpoint.0, endpoint.1, capability.as_u64())?;
                call.endpoints.insert(*endpoint, *capability);
            }
        }
        let stale: Vec<(Ipv4Addr, Option<u16>)> = call
            .endpoints
            .keys()
            .filter(|endpoint| !endpoints.contains_key(*endpoint))
            .copied()
            .collect();
        for endpoint in stale {
            self.revoke_net(cgroup, endpoint.0, endpoint.1)?;
            call.endpoints.remove(&endpoint);
        }
        Ok(())
    }

    /// Removes every trace of a call from the kernel: its map entries, its "managed" mark and
    /// its cgroup. Best effort, because it is also the clean-up after a failure.
    fn forget(&mut self, call: Call) {
        let cgroup = call.cgroup.id();
        self.unmanage(cgroup).ok();
        for pattern in call.paths.keys() {
            self.revoke_path(cgroup, pattern).ok();
        }
        for endpoint in call.endpoints.keys() {
            self.revoke_net(cgroup, endpoint.0, endpoint.1).ok();
        }
        call.cgroup.remove().ok();
    }
}

/// Checks that the kernel calls BPF programs on its security hooks.
fn require_bpf_lsm(list: &Path) -> Result<(), EnforcerError> {
    // A list that cannot be read is treated as one without `bpf`: either way the programs
    // must not be loaded.
    if lsm_modules(list).is_ok_and(|modules| modules.iter().any(|module| module == "bpf")) {
        Ok(())
    } else {
        Err(EnforcerError::LsmNotActive {
            path: list.to_owned(),
        })
    }
}

/// Waits until no live process is left in `cgroup`.
#[expect(
    clippy::disallowed_methods,
    reason = "the methods of `Enforcer` are documented to block; they are not called on the async runtime"
)]
pub(crate) fn wait_until_empty(cgroup: &Cgroup) -> Result<(), EnforcerError> {
    let deadline = Instant::now() + KILL_TIMEOUT;
    while cgroup.is_populated()? {
        if Instant::now() > deadline {
            return Err(EnforcerError::Cgroup {
                path: cgroup.path().to_owned(),
                source: std::io::ErrorKind::TimedOut.into(),
            });
        }
        thread::sleep(Duration::from_millis(1));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    fn lsm_list(contents: &str) -> tempfile::NamedTempFile {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(contents.as_bytes()).unwrap();
        file
    }

    #[test]
    fn bpf_must_be_among_the_active_security_modules() {
        let with = lsm_list("capability,landlock,lockdown,yama,bpf\n");
        assert!(require_bpf_lsm(with.path()).is_ok());
        let without = lsm_list("capability,landlock,yama\n");
        let result = require_bpf_lsm(without.path());
        assert!(matches!(result, Err(EnforcerError::LsmNotActive { .. })));
    }

    #[test]
    fn a_module_that_merely_contains_the_letters_does_not_count() {
        let lookalike = lsm_list("capability,bpfilter\n");
        assert!(require_bpf_lsm(lookalike.path()).is_err());
    }

    #[test]
    fn an_unreadable_list_counts_as_not_active() {
        let result = require_bpf_lsm(Path::new("/nonexistent/lsm"));
        assert!(matches!(result, Err(EnforcerError::LsmNotActive { .. })));
    }
}
