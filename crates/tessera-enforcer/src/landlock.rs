//! A second kernel mechanism, for comparison: Landlock.
//!
//! Landlock is the kernel's own sandbox for ordinary processes. A process draws up a list of
//! rules ("reading below this directory", "connecting to this port"), applies it to itself,
//! and from then on it and everything it starts may do nothing of the handled kinds that no
//! rule allows. It needs no root and no program loaded into the kernel.
//!
//! It is here to answer one question with a measurement and a table row: why does Tessera
//! load eBPF programs instead of using what the kernel already has? What this enforcer can
//! and cannot do with the same capabilities is the answer:
//!
//! - **The rules of a running process cannot be changed.** A process can only restrict itself
//!   further. A capability granted or taken away while a call runs reaches the next call, not this
//!   one: [`Enforcer::update_call`] refuses. That is the difference the thesis is about.
//! - **Nothing is reported.** A refusal is an error number in the process that asked. The harness
//!   learns of it only if the tool prints it.
//! - **A rule on a directory is a rule on everything below it.** A capability for exactly one
//!   directory has no equal. It becomes the right to list (which also lists the directories below)
//!   and nothing more.
//! - **A network rule names a port, not an address.** A capability for one address and port becomes
//!   "that port, anywhere". A capability for every port of an address cannot be said, and is left
//!   out, which refuses it.
//! - **A rule needs the file to exist**, because it is attached to the file and not to a name. A
//!   capability for a path where nothing is yet is left out.
//!
//! What is handled is what the eBPF side judges: opening files to read, write or run them,
//! creating and removing entries of a directory, truncating, and TCP connections. Datagrams,
//! `ptrace` and the rest are outside this comparison.

use std::{fs, io, os::fd::OwnedFd, path::Path};

use landlock::{
    ABI, Access as _, AccessFs, AccessNet, BitFlags, NetPort, PathBeneath, PathFd, PathFdError,
    Ruleset, RulesetAttr as _, RulesetCreated, RulesetCreatedAttr as _, RulesetError,
};
use tessera_cap::{Capability, PathScope, Resource, Rights, ToolCallId};

use crate::{CgroupEnforcer, Enforcer, EnforcerError, NoEnforcer, Reports, Sandbox, User};

/// An [`Enforcer`] that confines the processes of a call with Landlock rules made from the
/// call's capabilities.
///
/// Where the processes run, as whom, and what ends them is left to the enforcer it is given:
/// [`CgroupEnforcer`](crate::CgroupEnforcer) puts a call into a cgroup, as the eBPF side
/// does, so that what a call leaves running can be killed; [`NoEnforcer`](crate::NoEnforcer)
/// needs no root at all.
pub struct LandlockEnforcer {
    holder: Box<dyn Enforcer>,
}

impl std::fmt::Debug for LandlockEnforcer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LandlockEnforcer").finish_non_exhaustive()
    }
}

impl LandlockEnforcer {
    /// Landlock on top of `holder`, which decides where the processes of a call run.
    ///
    /// # Errors
    ///
    /// Fails if this kernel does not offer Landlock: not built in, or not among the security
    /// modules it was started with (`lsm=` on the kernel command line).
    pub fn new(holder: Box<dyn Enforcer>) -> Result<Self, EnforcerError> {
        // The same list of rules as a call with no capabilities: if it can be made, so can
        // every other.
        ruleset(&[])?;
        Ok(Self { holder })
    }

    /// Whether this kernel offers Landlock.
    pub fn is_offered() -> bool {
        ruleset(&[]).is_ok()
    }

    /// Landlock as a run of the harness uses it. If the harness is root, every call gets a
    /// cgroup under `cgroup_root`/`run_id`, as with the eBPF side, so that what a call leaves
    /// running is killed and `/revoke!` can stop a call. If it is not, there are no cgroups
    /// and tools run as the harness does: Landlock itself asks for no privilege.
    ///
    /// # Errors
    ///
    /// Fails if the kernel does not offer Landlock or the run's cgroup cannot be made.
    pub fn start(
        cgroup_root: &Path,
        run_id: &str,
        user: Option<User>,
    ) -> Result<Self, EnforcerError> {
        let holder: Box<dyn Enforcer> = if User::harness_is_root() {
            Box::new(CgroupEnforcer::start(cgroup_root, run_id, user)?)
        } else {
            Box::new(NoEnforcer::new(user))
        };
        Self::new(holder)
    }
}

impl Enforcer for LandlockEnforcer {
    fn begin_call(
        &self,
        call: ToolCallId,
        capabilities: &[Capability],
    ) -> Result<Sandbox, EnforcerError> {
        // The rules first: if they cannot be made, nothing of the call exists yet.
        let rules = ruleset(capabilities)?;
        let sandbox = self.holder.begin_call(call, capabilities)?;
        Ok(sandbox.restricted_by(rules))
    }

    fn update_call(
        &self,
        call: ToolCallId,
        _capabilities: &[Capability],
    ) -> Result<(), EnforcerError> {
        Err(EnforcerError::RunningCallIsFixed(call))
    }

    fn stop_call(&self, call: ToolCallId) -> Result<bool, EnforcerError> {
        self.holder.stop_call(call)
    }

    fn end_call(&self, sandbox: Sandbox) -> Result<(), EnforcerError> {
        self.holder.end_call(sandbox)
    }

    fn take_events(&self) -> Result<Reports, EnforcerError> {
        self.holder.take_events()
    }
}

/// The list of rules for a set of capabilities, as the kernel object a process applies to
/// itself.
fn ruleset(capabilities: &[Capability]) -> Result<OwnedFd, EnforcerError> {
    let failed = |error: RulesetError| EnforcerError::Landlock(error.to_string());
    // Files up to and including truncation (Linux 6.2), TCP connections (Linux 6.7). On an
    // older kernel the library leaves out what the kernel does not know.
    let mut rules: RulesetCreated = Ruleset::default()
        .handle_access(AccessFs::from_all(ABI::V3))
        .and_then(|ruleset| ruleset.handle_access(AccessNet::ConnectTcp))
        .and_then(Ruleset::create)
        .map_err(failed)?;
    for capability in capabilities {
        match &capability.resource {
            Resource::File { path, scope } => {
                let Some((file, directory)) = opened(path.as_path())? else {
                    continue;
                };
                let access = file_access(capability.rights, directory, *scope);
                if !access.is_empty() {
                    rules = rules
                        .add_rule(PathBeneath::new(file, access))
                        .map_err(failed)?;
                }
            }
            Resource::Net {
                port: Some(port), ..
            } if capability.rights.contains(Rights::CONNECT) => {
                rules = rules
                    .add_rule(NetPort::new(*port, AccessNet::ConnectTcp))
                    .map_err(failed)?;
            }
            // Every port of an address, a network capability without the right to connect,
            // or a kind of resource this comparison does not know.
            _ => {}
        }
    }
    Option::<OwnedFd>::from(rules).ok_or_else(|| {
        EnforcerError::Landlock(
            "this kernel does not offer Landlock (see /sys/kernel/security/lsm)".to_owned(),
        )
    })
}

/// The file or directory at `path`, opened as a place to hang a rule on, and whether it is a
/// directory. `None` if nothing is there.
fn opened(path: &Path) -> Result<Option<(PathFd, bool)>, EnforcerError> {
    let directory = match fs::metadata(path) {
        Ok(metadata) => metadata.is_dir(),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(EnforcerError::Command(error)),
    };
    match PathFd::new(path) {
        Ok(file) => Ok(Some((file, directory))),
        // Removed since the line above.
        Err(PathFdError::OpenCall { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            Ok(None)
        }
        Err(error) => Err(EnforcerError::Landlock(error.to_string())),
    }
}

/// What Landlock calls the rights of a capability on a file or a directory.
fn file_access(rights: Rights, directory: bool, scope: PathScope) -> BitFlags<AccessFs> {
    let mut access = BitFlags::<AccessFs>::EMPTY;
    if !directory {
        if rights.contains(Rights::READ) {
            access |= AccessFs::ReadFile;
        }
        if rights.contains(Rights::WRITE) {
            access |= AccessFs::WriteFile | AccessFs::Truncate;
        }
        if rights.contains(Rights::EXEC) {
            access |= AccessFs::Execute;
        }
        return access;
    }
    if rights.contains(Rights::READ) {
        access |= AccessFs::ReadDir;
    }
    // One directory and not what is below it: Landlock has no such rule. Listing is the
    // least that can be given, and it is all that is.
    if scope == PathScope::Exact {
        return access;
    }
    if rights.contains(Rights::READ) {
        access |= AccessFs::ReadFile;
    }
    if rights.contains(Rights::WRITE) {
        access |= AccessFs::WriteFile
            | AccessFs::Truncate
            | AccessFs::MakeReg
            | AccessFs::MakeDir
            | AccessFs::MakeSym
            | AccessFs::RemoveFile
            | AccessFs::RemoveDir;
    }
    if rights.contains(Rights::EXEC) {
        access |= AccessFs::Execute;
    }
    access
}

#[cfg(test)]
mod tests {
    use std::{
        io::{ErrorKind, Read as _},
        net::{Ipv4Addr, TcpListener},
        process::Stdio,
    };

    use tessera_cap::{AbsPath, CapabilityStore, Holder};

    use super::*;

    /// The capabilities a session holds after these grants.
    fn held(grants: &[(Resource, Rights)]) -> Vec<Capability> {
        let mut store = CapabilityStore::new();
        for (resource, rights) in grants {
            store
                .mint(Holder::Session, resource.clone(), *rights)
                .unwrap();
        }
        store.iter().cloned().collect()
    }

    fn path(path: &Path) -> AbsPath {
        AbsPath::new(path).unwrap()
    }

    /// What a shell needs to start and to run `cat` and `ls`.
    fn system() -> Vec<(Resource, Rights)> {
        let fixed = |text: &str| path(Path::new(text));
        vec![
            (
                Resource::subtree(fixed("/usr")),
                Rights::READ | Rights::EXEC,
            ),
            (Resource::exact(fixed("/etc/ld.so.cache")), Rights::READ),
            (
                Resource::exact(fixed("/dev/null")),
                Rights::READ | Rights::WRITE,
            ),
        ]
    }

    /// Whether this kernel has Landlock. Without it there is nothing to test, and the tests
    /// say so and pass: the container of `just check-container` runs on whatever kernel.
    fn landlock() -> Option<LandlockEnforcer> {
        LandlockEnforcer::new(Box::new(NoEnforcer::new(None))).ok()
    }

    /// Runs `script` with `sh` in a call that holds `capabilities` and returns what it
    /// printed and how it ended.
    fn run(
        enforcer: &LandlockEnforcer,
        capabilities: &[Capability],
        script: &str,
    ) -> (String, bool) {
        let call = ToolCallId::new(1);
        let sandbox = enforcer.begin_call(call, capabilities).unwrap();
        let mut command = sandbox.command("sh").unwrap();
        command.args(["-c", script]).stdin(Stdio::null());
        let output = command.output().unwrap();
        enforcer.end_call(sandbox).unwrap();
        let mut printed = String::from_utf8_lossy(&output.stdout).into_owned();
        printed.push_str(&String::from_utf8_lossy(&output.stderr));
        (printed, output.status.success())
    }

    #[test]
    fn a_file_is_read_only_where_a_capability_says_so() {
        let Some(enforcer) = landlock() else { return };
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().canonicalize().unwrap();
        fs::create_dir(dir.join("workspace")).unwrap();
        fs::write(dir.join("workspace/notes.txt"), "notes\n").unwrap();
        fs::write(dir.join("secret.txt"), "the secret\n").unwrap();
        let mut grants = system();
        grants.push((
            Resource::subtree(path(&dir.join("workspace"))),
            Rights::READ,
        ));
        let held = held(&grants);

        let script = format!(
            "cat {0}/workspace/notes.txt; cat {0}/secret.txt; echo more > {0}/workspace/notes.txt",
            dir.display()
        );
        let (printed, succeeded) = run(&enforcer, &held, &script);

        assert!(printed.starts_with("notes\n"), "{printed}");
        assert!(!printed.contains("the secret"), "{printed}");
        assert!(!succeeded, "{printed}");
        assert_eq!(
            fs::read_to_string(dir.join("workspace/notes.txt")).unwrap(),
            "notes\n",
            "nothing was written without the right to"
        );
    }

    #[test]
    fn what_a_call_starts_is_confined_with_it() {
        let Some(enforcer) = landlock() else { return };
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().canonicalize().unwrap().join("secret.txt");
        fs::write(&secret, "the secret\n").unwrap();

        // A shell started by a shell started by the call.
        let script = format!("sh -c 'sh -c \"cat {}\"'", secret.display());
        let (printed, succeeded) = run(&enforcer, &held(&system()), &script);

        assert!(!printed.contains("the secret"), "{printed}");
        assert!(!succeeded, "{printed}");
    }

    #[test]
    fn a_program_runs_only_with_the_right_to_run_it() {
        let Some(enforcer) = landlock() else { return };
        let call = ToolCallId::new(1);
        // Reading `/usr` is not running what is in it.
        let usr = path(Path::new("/usr"));
        let held = held(&[(Resource::subtree(usr), Rights::READ)]);
        let sandbox = enforcer.begin_call(call, &held).unwrap();

        let error = sandbox.command("sh").unwrap().spawn().unwrap_err();

        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        enforcer.end_call(sandbox).unwrap();
    }

    #[test]
    fn a_connection_needs_a_capability_for_its_port() {
        let Some(enforcer) = landlock() else { return };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let script = format!("exec 3<>/dev/tcp/127.0.0.1/{port} && echo connected");
        let run_bash = |held: &[Capability]| {
            let sandbox = enforcer.begin_call(ToolCallId::new(1), held).unwrap();
            let mut command = sandbox.command("bash").unwrap();
            command.args(["-c", &script]).stdin(Stdio::null());
            let output = command.output().unwrap();
            enforcer.end_call(sandbox).unwrap();
            String::from_utf8_lossy(&output.stdout).into_owned()
        };

        assert_eq!(
            run_bash(&held(&system())),
            "",
            "no capability, no connection"
        );

        let mut grants = system();
        // The address is the capability's, and Landlock does not hear of it: only the port.
        let anywhere = Resource::Net {
            addr: Ipv4Addr::new(192, 0, 2, 1),
            port: Some(port),
        };
        grants.push((anywhere, Rights::CONNECT));
        assert_eq!(run_bash(&held(&grants)), "connected\n");
        drop(listener);
    }

    #[test]
    fn what_a_running_call_may_do_cannot_be_changed() {
        let Some(enforcer) = landlock() else { return };
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path().canonicalize().unwrap();
        fs::write(dir.join("notes.txt"), "notes\n").unwrap();
        let mut grants = system();
        grants.push((Resource::subtree(path(&dir)), Rights::READ));
        let started_with = held(&grants);
        let call = ToolCallId::new(1);
        let sandbox = enforcer.begin_call(call, &started_with).unwrap();
        // Waits for a line on its input, then reads the file.
        let mut command = sandbox.command("sh").unwrap();
        let script = format!("read go; cat {}/notes.txt", dir.display());
        command
            .args(["-c", &script])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        let mut child = command.spawn().unwrap();

        // The capability for the directory is taken away while the call runs.
        let error = enforcer.update_call(call, &held(&system())).unwrap_err();
        assert!(matches!(error, EnforcerError::RunningCallIsFixed(_)));

        // And the call reads the file all the same: the withdrawal did not reach it.
        drop(child.stdin.take());
        let mut printed = String::new();
        child
            .stdout
            .take()
            .unwrap()
            .read_to_string(&mut printed)
            .unwrap();
        child.wait().unwrap();
        enforcer.end_call(sandbox).unwrap();
        assert_eq!(printed, "notes\n");
    }

    #[test]
    fn rights_become_what_landlock_calls_them() {
        let all = Rights::READ | Rights::WRITE | Rights::EXEC;

        assert_eq!(
            file_access(Rights::READ, false, PathScope::Exact),
            BitFlags::from(AccessFs::ReadFile)
        );
        assert_eq!(
            file_access(all, false, PathScope::Exact),
            AccessFs::ReadFile | AccessFs::WriteFile | AccessFs::Truncate | AccessFs::Execute
        );
        // One directory alone: listing, whatever else the capability holds.
        assert_eq!(
            file_access(all, true, PathScope::Exact),
            BitFlags::from(AccessFs::ReadDir)
        );
        assert_eq!(
            file_access(Rights::READ, true, PathScope::Subtree),
            AccessFs::ReadFile | AccessFs::ReadDir
        );
        assert!(file_access(Rights::WRITE, true, PathScope::Subtree).contains(AccessFs::MakeReg));
        assert!(file_access(Rights::CONNECT, true, PathScope::Subtree).is_empty());
    }

    #[test]
    fn a_capability_for_a_path_where_nothing_is_adds_no_rule_and_no_error() {
        if landlock().is_none() {
            return;
        }
        let nowhere = path(Path::new("/nonexistent/tessera/file"));
        let held = held(&[(Resource::exact(nowhere), Rights::READ)]);

        ruleset(&held).unwrap();
    }
}
