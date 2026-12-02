//! The `file_open` hook: `int file_open(struct file *file)`.
//!
//! The kernel calls it after it has resolved the path, followed every symbolic link and found the
//! real file, for every way of opening a file, including the opens it makes itself to execute a
//! program.
//!
//! Audit only for now: the hook reports what a managed process opens and always allows it. The
//! capability lookup and the deny path arrive with the next step (day 2).

use core::mem::offset_of;

use aya_ebpf::{
    bindings::path,
    helpers::{
        bpf_d_path, bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
        bpf_ktime_get_ns, bpf_probe_read_kernel,
    },
    macros::lsm,
    programs::LsmContext,
};
use tessera_common::{Event, Hook, rights_for_open};

use crate::{
    EVENTS, FILE_F_FLAGS_OFFSET, FILE_F_PATH_OFFSET, MANAGED, MOUNT_MNT_NS_OFFSET,
    MOUNT_MNT_OFFSET, PATH_BUF_LEN, PATH_MNT_OFFSET, SCRATCH, Scratch,
};

/// Return value that lets the operation proceed.
const ALLOW: i32 = 0;

/// Where the path buffer starts inside [`Scratch`].
const PATH_BUF_OFFSET: usize = offset_of!(Scratch, event) + offset_of!(Event, path);

/// Largest errno the kernel encodes in a pointer (`MAX_ERRNO`).
const MAX_ERRNO: usize = 4095;

#[lsm(hook = "file_open")]
pub fn file_open(ctx: LsmContext) -> i32 {
    match try_file_open(&ctx) {
        Ok(verdict) | Err(verdict) => verdict,
    }
}

fn try_file_open(ctx: &LsmContext) -> Result<i32, i32> {
    // SAFETY: the helper takes no arguments and only reads the current task.
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    if MANAGED.get_ptr(&cgroup_id).is_none() {
        return Ok(ALLOW);
    }

    let file: *const u8 = ctx.arg(0);
    if on_internal_mount(file) {
        return Ok(ALLOW);
    }

    // Index 0 always exists; the verifier still insists on the check.
    let scratch = SCRATCH.get_ptr_mut(0).ok_or(ALLOW)?;

    // SAFETY: `file` is the hook's `struct file *`, which the kernel guarantees is valid for the
    // duration of the hook. The offset was read from this kernel's own type information, and the
    // verifier refuses to load the program unless a 4-byte field starts exactly there.
    let f_flags = unsafe {
        file.add(FILE_F_FLAGS_OFFSET.load() as usize)
            .cast::<u32>()
            .read()
    };

    // SAFETY: same pointer, same source for the offset. The result is not dereferenced here: it is
    // handed to `bpf_d_path`, and the verifier checks that it points at a `struct path` embedded
    // in the file.
    let f_path = unsafe { file.add(FILE_F_PATH_OFFSET.load() as usize) }
        .cast::<path>()
        .cast_mut();

    // SAFETY: `scratch` points at a whole `Scratch`, and `PATH_BUF_OFFSET` plus `PATH_BUF_LEN` is
    // exactly its size (see the layout notes on `Scratch`).
    let path_buf = unsafe { scratch.cast::<u8>().add(PATH_BUF_OFFSET) };

    // SAFETY: `f_path` is a `struct path` inside a live file and `path_buf` has `PATH_BUF_LEN`
    // writable bytes. On success the helper writes the NUL-terminated path at the start of the
    // buffer and returns its length including the NUL; on failure it returns a negative errno.
    let resolved = unsafe { bpf_d_path(f_path, path_buf.cast(), PATH_BUF_LEN as u32) };

    // SAFETY: the per-CPU map value is valid, aligned and not shared with another CPU.
    let event = unsafe { &mut (*scratch).event };
    // SAFETY: the helper takes no arguments.
    event.timestamp_ns = unsafe { bpf_ktime_get_ns() };
    event.cgroup_id = cgroup_id;
    // The upper half is the thread group id, which is what user space calls the process id.
    event.pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    event.hook = Hook::FileOpen as u8;
    event.rights = rights_for_open(f_flags);
    event.reserved = [0; 2];
    event.comm = bpf_get_current_comm().unwrap_or_default();
    if resolved < 0 {
        event.path_len = 0;
        event.error = resolved as i32;
    } else {
        event.path_len = resolved as u32;
        event.error = 0;
    }

    // A full ring buffer loses the event. In audit mode there is nothing better to do; once the
    // hook enforces, the verdict will already have been decided by this point.
    let _ = EVENTS.output(event, 0);

    Ok(ALLOW)
}

/// Tells whether `file` sits on a mount that belongs to no mount namespace.
///
/// Such a file has no path. A process cannot name it; it can only reach it through a descriptor
/// it already holds (a pipe or a memory file reopened through `/proc/self/fd`), or the kernel is
/// opening it for its own purposes. The second case matters: on an overlay file system, which is
/// what containers use, every open of a file makes overlayfs open the hidden file underneath, and
/// that second open passes through this hook too, in the same process, with a path that means
/// nothing outside overlayfs. The open the process actually asked for has already been through
/// the hook with its real path, so the second one is skipped.
///
/// This is the kernel's own `is_mounted()` test: the mount's namespace pointer is null or an
/// error value. If the mount cannot be read, the answer is `false`, and the file is judged by
/// its path like any other.
fn on_internal_mount(file: *const u8) -> bool {
    // `file->f_path.mnt`, a `struct vfsmount *`.
    let mnt_field = FILE_F_PATH_OFFSET.load() as usize + PATH_MNT_OFFSET.load() as usize;
    // SAFETY: the helper copies from kernel memory with fault handling, so even a wrong address
    // cannot crash anything: it returns an error.
    let Ok(vfsmount) =
        (unsafe { bpf_probe_read_kernel(file.wrapping_add(mnt_field).cast::<usize>()) })
    else {
        return false;
    };

    // A `struct vfsmount` is embedded in a `struct mount`; step back to the start of that, then
    // forward to its `mnt_ns` field.
    let mnt_ns_field = vfsmount
        .wrapping_sub(MOUNT_MNT_OFFSET.load() as usize)
        .wrapping_add(MOUNT_MNT_NS_OFFSET.load() as usize);
    // SAFETY: as above.
    let Ok(mnt_ns) = (unsafe { bpf_probe_read_kernel(mnt_ns_field as *const usize) }) else {
        return false;
    };

    mnt_ns == 0 || mnt_ns > usize::MAX - MAX_ERRNO
}
