//! The `ptrace_access_check` hook:
//! `int ptrace_access_check(struct task_struct *child, unsigned int mode)`.
//!
//! The kernel calls it, in the process that is asking, whenever one process wants access to
//! another: to attach as a debugger, to read or write its memory (`/proc/<pid>/mem`,
//! `process_vm_writev`), or only to look at it (`/proc/<pid>/maps`). A process that controls
//! another process acts with everything that process may do. A sandboxed tool that attached to
//! a process outside the sandbox, the user's shell for instance, would have left the sandbox.
//!
//! Requests for control are refused, whatever the target. Requests to look are not: `ps` and
//! `/proc` work as before. A process never reaches this hook for itself, and a child that asks
//! to be traced by its parent (`strace <command>`) goes through another hook, so both still
//! work inside a sandbox. Attaching to a running process (`gdb -p`) does not.

use aya_ebpf::{macros::lsm, programs::LsmContext};
use tessera_common::Hook;

use crate::shared::{ALLOW, Report, Subject};

/// `PTRACE_MODE_ATTACH`: the caller asks for control, not only to read.
const PTRACE_MODE_ATTACH: u32 = 0x02;

#[lsm(hook = "ptrace_access_check")]
pub fn ptrace_access_check(ctx: LsmContext) -> i32 {
    let Some(subject) = Subject::current() else {
        return ALLOW;
    };
    let mode: u32 = ctx.arg(1);
    if mode & PTRACE_MODE_ATTACH == 0 {
        return ALLOW;
    }
    Report::new(Hook::PtraceAccessCheck, 0, &subject).finish(&subject)
}
