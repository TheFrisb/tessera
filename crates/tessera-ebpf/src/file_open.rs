//! The `file_open` hook: `int file_open(struct file *file)`.
//!
//! The kernel calls it after it has resolved the path, followed every symbolic link and found the
//! real file, for every way of opening a file, including the opens it makes itself to execute a
//! program. One hook therefore decides reading, writing and executing.

use aya_ebpf::{bindings::path, helpers::bpf_probe_read_kernel, macros::lsm, programs::LsmContext};
use tessera_common::{Hook, rights_for_open};

use crate::{
    FILE_F_FLAGS_OFFSET, FILE_F_PATH_OFFSET, MOUNT_MNT_NS_OFFSET, MOUNT_MNT_OFFSET,
    PATH_MNT_OFFSET, lookup,
    shared::{ALLOW, Report, Subject},
};

/// Largest errno the kernel encodes in a pointer (`MAX_ERRNO`).
const MAX_ERRNO: usize = 4095;

#[lsm(hook = "file_open")]
pub fn file_open(ctx: LsmContext) -> i32 {
    let Some(subject) = Subject::current() else {
        return ALLOW;
    };

    let file: *const u8 = ctx.arg(0);
    if on_internal_mount(file) {
        return ALLOW;
    }

    // SAFETY: `file` is the hook's `struct file *`, which the kernel guarantees is valid for the
    // duration of the hook. The offset was read from this kernel's own type information, and the
    // verifier refuses to load the program unless a 4-byte field starts exactly there.
    let f_flags = unsafe {
        file.add(FILE_F_FLAGS_OFFSET.load() as usize)
            .cast::<u32>()
            .read()
    };
    let mut report = Report::new(Hook::FileOpen, rights_for_open(f_flags), &subject);

    // SAFETY: `file` is the hook's `struct file *` and the offset comes from this kernel's type
    // information. The result is not dereferenced here: it is handed to `bpf_d_path`, and the
    // verifier checks that it points at a `struct path` embedded in the file.
    let f_path = unsafe { file.add(FILE_F_PATH_OFFSET.load() as usize) }
        .cast::<path>()
        .cast_mut();
    lookup::judge(f_path, &subject, &mut report)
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
    let vfsmount = unsafe { bpf_probe_read_kernel(file.wrapping_add(mnt_field).cast::<usize>()) };
    let Ok(vfsmount) = vfsmount else {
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
