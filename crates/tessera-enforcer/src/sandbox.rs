//! The handle for one tool call's confinement.

use std::{env, ffi::OsStr, fs::File, os::fd::OwnedFd, process::Command};

use nix::unistd::Uid;
use tessera_cap::ToolCallId;

use crate::{EnforcerError, sys};

/// Tools get the file permissions of the person who started the harness, not root's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct User {
    uid: u32,
    gid: u32,
}

impl User {
    pub const fn new(uid: u32, gid: u32) -> Self {
        Self { uid, gid }
    }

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

    /// Only then can a tool process be made to run as someone else.
    pub fn harness_is_root() -> bool {
        Uid::effective().is_root()
    }

    pub const fn uid(self) -> u32 {
        self.uid
    }

    pub const fn gid(self) -> u32 {
        self.gid
    }
}

/// Made by `Enforcer::begin_call` and given back to `Enforcer::end_call`.
#[derive(Debug)]
pub struct Sandbox {
    call: ToolCallId,
    /// `None` if the enforcer confines nothing.
    cgroup_procs: Option<File>,
    user: Option<User>,
    /// `None` unless the enforcer is the Landlock one.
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

    pub(crate) fn restricted_by(mut self, ruleset: OwnedFd) -> Self {
        self.landlock = Some(ruleset);
        self
    }

    pub const fn call(&self) -> ToolCallId {
        self.call
    }

    /// The process dies with the thread that started it, not only with the whole harness, so
    /// start it from a thread that lives as long as the call.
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
