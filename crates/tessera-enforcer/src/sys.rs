//! What a tool process does to itself between `fork` and `exec`.
//!
//! This is the only module of the harness with `unsafe` code, and the only reason is that
//! [`CommandExt::pre_exec`] is an unsafe function: the closure it takes runs in the child of a
//! multi-threaded process, where only a narrow set of operations is allowed.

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

/// Arranges for the process `command` starts to confine itself before it runs the program.
///
/// With `cgroup_procs`, the open `cgroup.procs` file of a cgroup, the process joins that cgroup.
/// With `user`, it gives up root and becomes that user. With `landlock`, a list of Landlock
/// rules, it applies them to itself.
pub(crate) fn confine(
    command: &mut Command,
    cgroup_procs: Option<File>,
    user: Option<User>,
    landlock: Option<OwnedFd>,
) {
    let harness = unistd::getpid();
    // SAFETY: the closure runs in the forked child, which has a single thread and a copy of the
    // parent's memory in whatever state the other threads left it. It must therefore not
    // allocate or take locks. `enter` only makes system calls (`write`, `setgroups`, `setgid`,
    // `setuid`, `prctl`, `getppid`) on values that were prepared here, in the parent, and builds
    // errors from bare error numbers, which does not allocate. So does `close_range`, one more
    // system call, on three constants, and `landlock_restrict_self`, on two numbers.
    unsafe {
        command.pre_exec(move || enter(cgroup_procs.as_ref(), user, harness, landlock.as_ref()));
    }
}

/// Runs in the child. The order of the steps matters; each says why.
fn enter(
    cgroup_procs: Option<&File>,
    user: Option<User>,
    harness: Pid,
    landlock: Option<&OwnedFd>,
) -> io::Result<()> {
    // 1. Join the cgroup while still root: an ordinary user may not write to this file. Writing "0"
    //    moves the writing process. From here on the kernel side judges this process, so the `exec`
    //    that follows already needs the execute right on the program.
    if let Some(mut cgroup_procs) = cgroup_procs {
        cgroup_procs.write_all(b"0")?;
    }

    // 2. Become the invoking user. Supplementary groups first, because dropping them needs root;
    //    then the group; the user id last, because nothing can be changed after it. The only group
    //    kept is the primary one: memberships such as `docker` or `wheel` are privileges a tool
    //    should not inherit.
    if let Some(user) = user {
        let gid = Gid::from_raw(user.gid());
        unistd::setgroups(&[gid])?;
        unistd::setgid(gid)?;
        unistd::setuid(Uid::from_raw(user.uid()))?;
    }

    // 3. No program started from here can gain privileges through set-user-id bits or file
    //    capabilities, so `sudo` and its relatives stop working inside the sandbox.
    prctl::set_no_new_privs()?;

    //    With the Landlock enforcer, this is where the call's rules begin to hold, for this
    //    process and all it starts. It must come after the line above, which the kernel asks
    //    of a process that is not root, and after steps 1 and 2, which the rules would not
    //    allow. The `exec` that follows already needs the right to run the program.
    if let Some(ruleset) = landlock {
        // SAFETY: the call takes two numbers and touches no memory.
        let restricted =
            unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset.as_raw_fd(), 0) };
        Errno::result(restricted)?;
    }

    // 4. Die with the harness. This must come after the change of user, which clears the setting.
    //    If the harness is gone the programs are detached and nothing would confine this process.
    prctl::set_pdeathsig(Signal::SIGKILL)?;
    // The harness may have died before step 4 took effect; then the signal never comes.
    if unistd::getppid() != harness {
        return Err(Errno::ESRCH.into());
    }

    // 5. Take nothing along but input, output and errors. What the harness opens itself is closed
    //    at `exec` already, because the standard library opens every file that way. A descriptor
    //    the harness was started with is not: `sudo tessera run 3< some-file`, or a terminal or an
    //    editor that leaves its own open in what it starts. The tool would read it without opening
    //    anything, and so without a question to the kernel side. Marking them, and not closing them
    //    here, keeps the pipe through which the standard library reports a program that could not
    //    be started.
    // The flag (Linux 5.11) is what marks instead of closing.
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
        // The shell's descriptors, as it was started, listed by a program it starts: whoever
        // lists its own sees the one it reads the list through. The `exit` keeps the shell
        // from becoming `ls`.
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
