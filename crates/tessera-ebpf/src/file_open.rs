//! The `file_open` hook: `int file_open(struct file *file)`.
//!
//! The kernel calls it after it has resolved the path, followed every symbolic link and found the
//! real file, for every way of opening a file, including the opens it makes itself to execute a
//! program. One hook therefore decides reading, writing and executing.

use aya_ebpf::{bindings::path, helpers::bpf_probe_read_kernel, macros::lsm, programs::LsmContext};
use tessera_common::{Hook, rights, rights_for_open};

use crate::{
    FILE_F_FLAGS_OFFSET, FILE_F_PATH_OFFSET, MOUNT_MNT_NS_OFFSET, MOUNT_MNT_OFFSET,
    PATH_MNT_OFFSET, SUPER_BLOCK_S_FLAGS_OFFSET, VFSMOUNT_MNT_SB_OFFSET, lookup,
    shared::{ALLOW, Report, Subject},
};

/// Largest errno the kernel encodes in a pointer (`MAX_ERRNO`).
const MAX_ERRNO: usize = 4095;

/// `SB_KERNMOUNT` in `super_block.s_flags`: the kernel mounted this file system for its own
/// use (`kern_mount`), and no process asked for it.
const SB_KERNMOUNT: usize = 1 << 22;

#[lsm(hook = "file_open")]
pub fn file_open(ctx: LsmContext) -> i32 {
    let Some(subject) = Subject::current() else {
        return ALLOW;
    };

    let file: *const u8 = ctx.arg(0);
    // SAFETY: `file` is the hook's `struct file *`, which the kernel guarantees is valid for the
    // duration of the hook. The offset was read from this kernel's own type information, and the
    // verifier refuses to load the program unless a 4-byte field starts exactly there.
    let f_flags = unsafe {
        file.add(FILE_F_FLAGS_OFFSET.load() as usize)
            .cast::<u32>()
            .read()
    };
    let needed = rights_for_open(f_flags);

    match mount_of(file) {
        Mount::Named => {}
        Mount::Hidden => return ALLOW,
        // Reading and writing such a file takes a descriptor the process already holds.
        // Executing it is another matter: a process could copy any program into a memory file
        // and run it from there. That open is judged like every other. The path the kernel
        // gives a memory file (`/memfd:name (deleted)`) is one no grant of a file or a
        // directory can match, so it is refused, and the event names it.
        Mount::Kernel if needed != rights::EXEC => return ALLOW,
        Mount::Kernel => {}
    }

    let mut report = Report::new(Hook::FileOpen, needed, &subject);

    // SAFETY: `file` is the hook's `struct file *` and the offset comes from this kernel's type
    // information. The result is not dereferenced here: it is handed to `bpf_d_path`, and the
    // verifier checks that it points at a `struct path` embedded in the file.
    let f_path = unsafe { file.add(FILE_F_PATH_OFFSET.load() as usize) }
        .cast::<path>()
        .cast_mut();
    lookup::judge(f_path, &subject, &mut report)
}

/// The kinds of mount a file can sit on, as far as this hook cares.
enum Mount {
    /// A mount in a mount namespace: the file has a path a process can name.
    Named,
    /// A mount in no namespace, of a file system that some process mounted. This is how
    /// overlayfs holds the directories it is stacked on.
    Hidden,
    /// A mount in no namespace, of a file system the kernel keeps for itself: the one behind
    /// memory files (`memfd_create`), the one behind pipes, and a few more.
    Kernel,
}

/// Tells what kind of mount `file` sits on.
///
/// A file on a mount that belongs to no mount namespace has no path. There are two ways an open
/// of such a file gets here, and they call for different answers.
///
/// **The kernel opens it for itself.** On an overlay file system, which is what containers use,
/// every open of a file makes overlayfs open the hidden file underneath, and that second open
/// passes through this hook too, in the same process, with a path that means nothing outside
/// overlayfs. The open the process actually asked for has already been through the hook with
/// its real path, so the second one is skipped ([`Mount::Hidden`]).
///
/// **A process reopens something it holds a descriptor for**, through `/proc/self/fd`: a pipe,
/// or a memory file ([`Mount::Kernel`]). These must not be skipped blindly, because a memory
/// file can hold a program.
///
/// "No namespace" is the kernel's own `is_mounted()` test: the mount's namespace pointer is
/// null or an error value. The two cases are told apart by the superblock: the kernel marks
/// the file systems it mounts for itself with `SB_KERNMOUNT`, and overlayfs is stacked on
/// ordinary ones, which do not carry the mark. If anything here cannot be read, the answer is
/// [`Mount::Named`], and the file is judged by its path like any other.
fn mount_of(file: *const u8) -> Mount {
    // `file->f_path.mnt`, a `struct vfsmount *`.
    let mnt_field = FILE_F_PATH_OFFSET.load() as usize + PATH_MNT_OFFSET.load() as usize;
    // SAFETY: the helper copies from kernel memory with fault handling, so even a wrong address
    // cannot crash anything: it returns an error.
    let vfsmount = unsafe { bpf_probe_read_kernel(file.wrapping_add(mnt_field).cast::<usize>()) };
    let Ok(vfsmount) = vfsmount else {
        return Mount::Named;
    };

    // A `struct vfsmount` is embedded in a `struct mount`; step back to the start of that, then
    // forward to its `mnt_ns` field.
    let mnt_ns_field = vfsmount
        .wrapping_sub(MOUNT_MNT_OFFSET.load() as usize)
        .wrapping_add(MOUNT_MNT_NS_OFFSET.load() as usize);
    // SAFETY: as above.
    let Ok(mnt_ns) = (unsafe { bpf_probe_read_kernel(mnt_ns_field as *const usize) }) else {
        return Mount::Named;
    };
    if mnt_ns != 0 && mnt_ns <= usize::MAX - MAX_ERRNO {
        return Mount::Named;
    }

    // `vfsmount->mnt_sb->s_flags`.
    let mnt_sb_field = vfsmount.wrapping_add(VFSMOUNT_MNT_SB_OFFSET.load() as usize);
    // SAFETY: as above.
    let Ok(super_block) = (unsafe { bpf_probe_read_kernel(mnt_sb_field as *const usize) }) else {
        return Mount::Named;
    };
    let s_flags_field = super_block.wrapping_add(SUPER_BLOCK_S_FLAGS_OFFSET.load() as usize);
    // SAFETY: as above.
    let Ok(s_flags) = (unsafe { bpf_probe_read_kernel(s_flags_field as *const usize) }) else {
        return Mount::Named;
    };
    if s_flags & SB_KERNMOUNT == 0 {
        Mount::Hidden
    } else {
        Mount::Kernel
    }
}
