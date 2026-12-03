//! The `ptrace_access_check` hook: `(struct task_struct *child, unsigned int mode)`. Control over
//! another process is refused; a look is refused when the target is outside the caller's cgroup.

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
        // A look is more than it sounds: `/proc/<pid>/fd/<n>` opens a file another process holds,
        // and such a pipe or memory file has no path that `file_open` could refuse.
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

fn read_pointer(structure: *const u8, offset: u64) -> Result<*const u8, i32> {
    let field = structure.wrapping_add(offset as usize);
    // SAFETY: the helper copies from kernel memory with fault handling, so even a wrong address
    // cannot crash anything: it returns an error.
    unsafe { bpf_probe_read_kernel(field.cast::<*const u8>()) }
}
