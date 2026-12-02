//! The `file_open` hook: `int file_open(struct file *file)`.
//!
//! The kernel calls it after it has resolved the path, followed every symbolic link and found the
//! real file, for every way of opening a file, including the opens it makes itself to execute a
//! program. One hook therefore decides reading, writing and executing.

use core::{
    mem::offset_of,
    ptr::{addr_of, addr_of_mut, copy_nonoverlapping},
};

use aya_ebpf::{
    bindings::path,
    helpers::{bpf_d_path, bpf_probe_read_kernel},
    macros::lsm,
    maps::lpm_trie::Key,
    programs::LsmContext,
};
use tessera_common::{
    EVENT_PATH_LEN, Hook, PATH_CAP_KEY_LEN, Verdict, decide, path_key_prefix_bits, rights_for_open,
};

use crate::{
    BLANK_SCRATCH, EVENTS, FILE_F_FLAGS_OFFSET, FILE_F_PATH_OFFSET, MOUNT_MNT_NS_OFFSET,
    MOUNT_MNT_OFFSET, PATH_BUF_LEN, PATH_CAPS, PATH_MNT_OFFSET, SCRATCH, Scratch,
    shared::{ALLOW, Report, Subject, return_value},
};

/// Reported when working memory that should exist cannot be found (`-ENOMEM`).
const NO_MEMORY: i32 = -12;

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
    // From here on, anything that goes wrong leaves the refusal the report starts with in place:
    // fail closed.
    let mut report = Report::new(Hook::FileOpen, rights_for_open(f_flags), &subject);

    // Working memory for this invocation alone, keyed by thread (see `SCRATCH`). The entry is
    // created as a copy of the blank one, used, and removed again.
    let Some(blank) = BLANK_SCRATCH.get_ptr(0) else {
        report.error = NO_MEMORY;
        return report.finish(&subject);
    };
    // SAFETY: `blank` points at a map value, which is valid and aligned, and nothing ever writes
    // to that map, so a shared reference is sound.
    let blank = unsafe { &*blank };
    // The only expected failure is a full map: more invocations in progress than it has room for.
    if let Err(error) = SCRATCH.insert(&subject.pid_tgid, blank, 0) {
        report.error = error;
        return report.finish(&subject);
    }
    let result = match SCRATCH.get_ptr_mut(&subject.pid_tgid) {
        Some(scratch) => judge(file, &subject, &mut report, scratch),
        None => {
            report.error = NO_MEMORY;
            report.finish(&subject)
        }
    };
    let _ = SCRATCH.remove(&subject.pid_tgid);
    result
}

/// Resolves the path of `file`, looks up what the cgroup holds on it, decides, and reports.
fn judge(file: *const u8, subject: &Subject, report: &mut Report, scratch: *mut Scratch) -> i32 {
    // SAFETY: `file` is the hook's `struct file *` and the offset comes from this kernel's type
    // information. The result is not dereferenced here: it is handed to `bpf_d_path`, and the
    // verifier checks that it points at a `struct path` embedded in the file.
    let f_path = unsafe { file.add(FILE_F_PATH_OFFSET.load() as usize) }
        .cast::<path>()
        .cast_mut();

    // SAFETY: `scratch` is valid, and `path` has `PATH_BUF_LEN` writable bytes. On success the
    // helper writes the NUL-terminated path at the start of the buffer and returns its length
    // including the NUL; on failure it returns a negative errno.
    let resolved = unsafe {
        bpf_d_path(
            f_path,
            addr_of_mut!((*scratch).path).cast(),
            PATH_BUF_LEN as u32,
        )
    };

    let mut path_len = 0;
    if resolved < 0 {
        report.error = resolved as i32;
    } else {
        path_len = resolved as u32;
        // SAFETY: `scratch` is valid. `key` and the first bytes of `path` lie next to each other
        // and together have the size and layout of the trie's key (see `Scratch`), so the
        // reference covers initialised memory inside the map value.
        let key = unsafe {
            (*scratch).key.prefix_bits = path_key_prefix_bits(path_len);
            (*scratch).key.cgroup_id = subject.cgroup_id.to_ne_bytes();
            &*addr_of!((*scratch).key).cast::<Key<[u8; PATH_CAP_KEY_LEN]>>()
        };
        let (held, capability_id) = PATH_CAPS
            .get(key)
            .map_or((0, 0), |entry| (entry.rights, entry.capability_id));
        report.verdict = decide(held, report.rights, subject.settings);
        if matches!(report.verdict, Verdict::Allow) {
            report.capability_id = capability_id;
        }
    }

    if report.is_wanted(subject) {
        // SAFETY: `scratch` is valid, and it belongs to this invocation alone.
        let event = unsafe { &mut (*scratch).event };
        report.write_to(event, subject);
        event.path_len = path_len;
        // SAFETY: both buffers are inside `scratch`, do not overlap, and are at least
        // `EVENT_PATH_LEN` bytes long.
        unsafe {
            copy_nonoverlapping(
                addr_of!((*scratch).path).cast::<u8>(),
                event.path.as_mut_ptr(),
                EVENT_PATH_LEN,
            );
        }
        // A full ring buffer loses the report, never the decision.
        let _ = EVENTS.output(event, 0);
    }

    return_value(report.verdict)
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

// The key handed to `PATH_CAPS` starts at `Scratch::key` and runs on into `Scratch::path`. These
// checks fail the build if the two ever stop being adjacent or stop matching the key's layout.
const _: () = {
    let key_start = offset_of!(Scratch, key);
    let head = size_of::<crate::PathKeyHead>();
    assert!(head == size_of::<u32>() + size_of::<u64>());
    assert!(offset_of!(Scratch, path) == key_start + head);
    assert!(size_of::<Key<[u8; PATH_CAP_KEY_LEN]>>() == size_of::<u32>() + PATH_CAP_KEY_LEN);
    assert!(PATH_BUF_LEN >= PATH_CAP_KEY_LEN - size_of::<u64>());
    assert!(PATH_BUF_LEN >= EVENT_PATH_LEN);
};
