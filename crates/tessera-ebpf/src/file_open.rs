//! The `file_open` hook: `int file_open(struct file *file)`. The kernel calls it with the real
//! file for every open, its own opens for execution included: it decides read, write and exec.

use aya_ebpf::{bindings::path, helpers::bpf_probe_read_kernel, macros::lsm, programs::LsmContext};
use tessera_common::{Hook, rights, rights_for_open};

use crate::{
    FILE_F_FLAGS_OFFSET, FILE_F_PATH_OFFSET, MOUNT_MNT_NS_OFFSET, MOUNT_MNT_OFFSET,
    PATH_MNT_OFFSET, SUPER_BLOCK_S_FLAGS_OFFSET, VFSMOUNT_MNT_SB_OFFSET, lookup,
    shared::{ALLOW, Report, Subject},
};

/// The kernel's `MAX_ERRNO`: the largest errno it encodes in a pointer.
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
    // SAFETY: `file` is the hook's `struct file *`, valid for the duration of the hook. The
    // offset is from this kernel's BTF, and the verifier checks a 4-byte field starts there.
    let f_flags = unsafe {
        file.add(FILE_F_FLAGS_OFFSET.load() as usize)
            .cast::<u32>()
            .read()
    };
    let needed = rights_for_open(f_flags);

    match mount_of(file) {
        Mount::Named => {}
        Mount::Hidden => return ALLOW,
        // Executing a memory file is judged like every open: a process could copy any program
        // into one. Its path (`/memfd:name (deleted)`) matches no grant, so it is refused.
        Mount::Kernel if needed != rights::EXEC => return ALLOW,
        Mount::Kernel => {}
    }

    let mut report = Report::new(Hook::FileOpen, needed, &subject);

    // SAFETY: `file` is the hook's `struct file *` and the offset is from this kernel's BTF. The
    // result only goes to `bpf_d_path`; the verifier checks it is an embedded `struct path`.
    let f_path = unsafe { file.add(FILE_F_PATH_OFFSET.load() as usize) }
        .cast::<path>()
        .cast_mut();
    lookup::judge(f_path, &subject, &mut report)
}

enum Mount {
    /// In a mount namespace: the file has a path a process can name.
    Named,
    /// In no namespace, of a file system some process mounted: how overlayfs holds its layers.
    Hidden,
    /// In no namespace, of a file system the kernel keeps for itself: memory files, pipes.
    Kernel,
}

/// Overlayfs reopens the hidden file underneath in the same process: skipped (`Hidden`). A
/// memory file reopened through `/proc/self/fd` can hold a program (`Kernel`). Unreadable: `Named`.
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
