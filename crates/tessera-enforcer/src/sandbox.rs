//! The handle for one tool call's confinement.

use std::{env, ffi::OsStr, fs::File, os::fd::OwnedFd, process::Command};

use nix::unistd::Uid;
use tessera_cap::ToolCallId;

use crate::{EnforcerError, sys};

/// The ordinary user a tool process runs as.
///
/// The harness runs as root, because loading eBPF programs needs it. Tools do not: they get the
/// file permissions of the person who started the harness, which is the situation real agents
/// are in, and confinement beyond that is left to the capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct User {
    uid: u32,
    gid: u32,
}

impl User {
    /// A user by numeric user and group id.
    pub const fn new(uid: u32, gid: u32) -> Self {
        Self { uid, gid }
    }

    /// The user who ran `sudo`, read from the `SUDO_UID` and `SUDO_GID` environment variables.
    /// `None` if the process was not started through `sudo`.
    pub fn from_sudo_env() -> Option<Self> {
        Self::parse(
            env::var("SUDO_UID").ok().as_deref(),
            env::var("SUDO_GID").ok().as_deref(),
        )
    }

    fn parse(uid: Option<&str>, gid: Option<&str>) -> Option<Self> {
        Some(Self::new(uid?.parse().ok()?, gid?.parse().ok()?))
    }

    /// Whether the harness itself runs as root. Only then can a tool process be made to run as
    /// someone else.
    pub fn harness_is_root() -> bool {
        Uid::effective().is_root()
    }

    /// The numeric user id.
    pub const fn uid(self) -> u32 {
        self.uid
    }

    /// The numeric group id.
    pub const fn gid(self) -> u32 {
        self.gid
    }
}

/// Where the processes of one tool call run. Made by [`Enforcer::begin_call`] and given back to
/// [`Enforcer::end_call`].
///
/// [`Enforcer::begin_call`]: crate::Enforcer::begin_call
/// [`Enforcer::end_call`]: crate::Enforcer::end_call
#[derive(Debug)]
pub struct Sandbox {
    call: ToolCallId,
    /// The open `cgroup.procs` file of the call's cgroup. `None` if the enforcer confines nothing.
    cgroup_procs: Option<File>,
    user: Option<User>,
    /// A list of Landlock rules every process of the call applies to itself. `None` unless
    /// the enforcer is the Landlock one.
    landlock: Option<OwnedFd>,
}

impl Sandbox {
    pub(crate) const fn new(
        call: ToolCallId,
        cgroup_procs: Option<File>,
        user: Option<User>,
    ) -> Self {
        Self {
            call,
            cgroup_procs,
            user,
            landlock: None,
        }
    }

    /// The same sandbox, whose processes also apply the Landlock rules `ruleset` to
    /// themselves before they run their program.
    pub(crate) fn restricted_by(mut self, ruleset: OwnedFd) -> Self {
        self.landlock = Some(ruleset);
        self
    }

    /// The call this sandbox belongs to.
    pub const fn call(&self) -> ToolCallId {
        self.call
    }

    /// Prepares a command that runs `program` inside this sandbox.
    ///
    /// The caller adds arguments, the working directory and the standard streams, and starts it.
    /// Before the program runs, the new process joins the call's cgroup (if there is one), drops
    /// to the configured user (if there is one), gives up the ability to gain privileges,
    /// applies the call's Landlock rules to itself (if there are any), and arranges to be
    /// killed when the harness dies. Everything the program starts inherits all
    /// of that.
    ///
    /// The process dies with the thread that started it, not only with the whole harness, so
    /// start it from a thread that lives as long as the call.
    ///
    /// # Errors
    ///
    /// Fails if the handle to the cgroup or to the rules cannot be duplicated for the new
    /// command.
    pub fn command(&self, program: impl AsRef<OsStr>) -> Result<Command, EnforcerError> {
        let cgroup_procs = self
            .cgroup_procs
            .as_ref()
            .map(File::try_clone)
            .transpose()
            .map_err(EnforcerError::Command)?;
        let landlock = self
            .landlock
            .as_ref()
            .map(OwnedFd::try_clone)
            .transpose()
            .map_err(EnforcerError::Command)?;
        let mut command = Command::new(program);
        sys::confine(&mut command, cgroup_procs, self.user, landlock);
        Ok(command)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_invoking_user_needs_both_ids_as_numbers() {
        assert_eq!(
            User::parse(Some("1000"), Some("985")),
            Some(User::new(1000, 985))
        );
        assert_eq!(User::parse(Some("1000"), None), None);
        assert_eq!(User::parse(None, Some("985")), None);
        assert_eq!(User::parse(Some("alice"), Some("985")), None);
    }
}
