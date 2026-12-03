//! The `ptrace_access_check` hook:
//! `int ptrace_access_check(struct task_struct *child, unsigned int mode)`.
//!
//! The kernel calls it, in the process that is asking, whenever one process wants access to
//! another: to attach as a debugger, to read or write its memory (`/proc/<pid>/mem`,
//! `process_vm_writev`), or only to look at it (`/proc/<pid>/maps`, `/proc/<pid>/fd`). A
//! process that controls another process acts with everything that process may do. A sandboxed
//! tool that attached to a process outside the sandbox, the user's shell for instance, would
//! have left the sandbox.
//!
//! Requests for control are refused, whatever the target.
//!
//! Requests to look are refused when the target is outside the caller's own cgroup, which is
//! the sandbox of its tool call. Looking is more than it sounds: `/proc/<pid>/fd/<n>` is a
//! second way to a file another process has open, and the kernel asks for no more than this
//! permission before it lets the caller open it. A pipe between two of the user's programs, or
//! a memory file one of them holds, has no path that a capability could name, so `file_open`
//! cannot be what refuses it. Inside the sandbox nothing changes: the processes of one tool
//! call may look at each other.
//!
//! A process never reaches this hook for itself, and a child that asks to be traced by its
//! parent (`strace <command>`) goes through another hook, so both still work inside a sandbox.
//! Attaching to a running process (`gdb -p`) does not.

use aya_ebpf::{helpers::bpf_probe_read_kernel, macros::lsm, programs::LsmContext};
use tessera_common::{Hook, rights};

use crate::{
    CGROUP_KN_OFFSET, CSS_SET_DFL_CGRP_OFFSET, KERNFS_NODE_ID_OFFSET, TASK_STRUCT_CGROUPS_OFFSET,
    shared::{ALLOW, Report, Subject},
};

/// `PTRACE_MODE_ATTACH`: the caller asks for control, not only to read.
const PTRACE_MODE_ATTACH: u32 = 0x02;

#[lsm(hook = "ptrace_access_check")]
pub fn ptrace_access_check(ctx: LsmContext) -> i32 {
    let Some(subject) = Subject::current() else {
        return ALLOW;
    };
    let mode: u32 = ctx.arg(1);
    // A request for control needs no right a capability could give; a request to look is
    // reported as a read, so that the two can be told apart in the record.
    let mut report = Report::new(Hook::PtraceAccessCheck, 0, &subject);
    if mode & PTRACE_MODE_ATTACH == 0 {
        report.rights = rights::READ;
        match cgroup_of(ctx.arg(0)) {
            Ok(cgroup_id) if cgroup_id == subject.cgroup_id => return ALLOW,
            Ok(_) => {}
            Err(error) => report.error = error,
        }
    }
    report.finish(&subject)
}

/// The id of the cgroup `task` is in: `task->cgroups->dfl_cgrp->kn->id`, which is how the
/// kernel computes the id of the current process's cgroup that every hook starts with.
fn cgroup_of(task: *const u8) -> Result<u64, i32> {
    let css_set = read_pointer(task, TASK_STRUCT_CGROUPS_OFFSET.load())?;
    let cgroup = read_pointer(css_set, CSS_SET_DFL_CGRP_OFFSET.load())?;
    let node = read_pointer(cgroup, CGROUP_KN_OFFSET.load())?;
    let id_field = node.wrapping_add(KERNFS_NODE_ID_OFFSET.load() as usize);
    // SAFETY: the helper copies from kernel memory with fault handling, so even a wrong address
    // cannot crash anything: it returns an error.
    unsafe { bpf_probe_read_kernel(id_field.cast::<u64>()) }
}

/// Reads the pointer stored `offset` bytes into the kernel structure at `structure`.
fn read_pointer(structure: *const u8, offset: u64) -> Result<*const u8, i32> {
    let field = structure.wrapping_add(offset as usize);
    // SAFETY: the helper copies from kernel memory with fault handling, so even a wrong address
    // cannot crash anything: it returns an error.
    unsafe { bpf_probe_read_kernel(field.cast::<*const u8>()) }
}
