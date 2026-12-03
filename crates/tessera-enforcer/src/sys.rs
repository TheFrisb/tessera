//! What a tool process does to itself between `fork` and `exec`. The only module with `unsafe`
//! code: the closure of `pre_exec` runs in the child of a multi-threaded process.

#![expect(
    unsafe_code,
    reason = "`pre_exec` is unsafe; this module exists to contain it"
)]

use std::{
    fs::File,
    io::{self, Write as _},
    os::{
        fd::{AsRawFd as _, OwnedFd},
        unix::process::CommandExt as _,
    },
    process::Command,
};

use nix::{
    errno::Errno,
    libc,
    sys::{prctl, signal::Signal},
    unistd::{self, Gid, Pid, Uid},
};

use crate::User;

pub(crate) fn confine(
    command: &mut Command,
    cgroup_procs: Option<File>,
    user: Option<User>,
    landlock: Option<OwnedFd>,
) {
    let harness = unistd::getpid();
    // SAFETY: the closure runs in the forked child, so it must not allocate or take locks: `enter`
    // only makes system calls on values prepared here and builds errors from bare error numbers.
    unsafe {
        command.pre_exec(move || enter(cgroup_procs.as_ref(), user, harness, landlock.as_ref()));
    }
}

/// Runs in the child. The order of the steps matters.
fn enter(
    cgroup_procs: Option<&File>,
    user: Option<User>,
    harness: Pid,
    landlock: Option<&OwnedFd>,
) -> io::Result<()> {
    // 1. Join the cgroup while still root: an ordinary user may not write to this file. From here
    //    on the kernel side judges this process, so the `exec` already needs the execute right.
    if let Some(mut cgroup_procs) = cgroup_procs {
        cgroup_procs.write_all(b"0")?;
    }

    // 2. Supplementary groups first, because dropping them needs root; the user id last, because
    //    nothing changes after it. Groups such as `docker` are privileges a tool must not get.
    if let Some(user) = user {
        let gid = Gid::from_raw(user.gid());
        unistd::setgroups(&[gid])?;
        unistd::setgid(gid)?;
        unistd::setuid(Uid::from_raw(user.uid()))?;
    }

    // 3. No set-user-id bit or file capability gives privileges from here: `sudo` stops working.
    prctl::set_no_new_privs()?;

    // Landlock comes after the line above, which the kernel asks of a process that is not root,
    // and after steps 1 and 2, which the rules would not allow.
    if let Some(ruleset) = landlock {
        // SAFETY: the call takes two numbers and touches no memory.
        let restricted =
            unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0) };
        Errno::result(restricted)?;
    }

    // 4. Die with the harness. After the change of user, which clears the setting.
    prctl::set_pdeathsig(Signal::SIGKILL)?;
    // The harness may have died before step 4 took effect; then the signal never comes.
    if unistd::getppid() != harness {
        return Err(Errno::ESRCH.into());
    }

    // 5. Descriptors the harness was started with are marked to close at `exec` (the flag, Linux
    //    5.11), not closed: that keeps the pipe through which std reports a failed start.
    let flags = libc::CLOSE_RANGE_CLOEXEC.cast_signed();
    // SAFETY: the call takes three numbers and touches no memory.
    let marked = unsafe { libc::close_range(3, libc::c_uint::MAX, flags) };
    Errno::result(marked)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::process::Stdio;

    use super::*;

    #[test]
    fn a_descriptor_the_harness_was_started_with_does_not_reach_a_tool() {
        // What `dup` returns stays open across `exec`, like a descriptor that was inherited.
        // SAFETY: the call takes a number and touches no memory.
        let inherited = unsafe { libc::dup(0) };
        assert!(inherited > 2);

        let mut command = Command::new("sh");
        // Listed by a program the shell starts: whoever lists its own descriptors sees the one
        // it reads the list through. The `exit` keeps the shell from becoming `ls`.
        let list = "ls /proc/$$/fd; exit 0";
        command.args(["-c", list]).stdin(Stdio::null());
        confine(&mut command, None, None, None);
        let output = command.output().unwrap();

        // SAFETY: as above. Nothing else in the process knows the number.
        unsafe { libc::close(inherited) };
        assert!(output.status.success());
        assert_eq!(String::from_utf8_lossy(&output.stdout), "0\n1\n2\n");
    }

    #[test]
    fn a_program_that_cannot_be_started_is_still_reported() {
        let mut command = Command::new("/nonexistent/program");
        confine(&mut command, None, None, None);

        let error = command.spawn().unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }
}
