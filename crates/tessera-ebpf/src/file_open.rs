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
    helpers::{
        bpf_d_path, bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid,
        bpf_ktime_get_ns, bpf_probe_read_kernel,
    },
    macros::lsm,
    maps::lpm_trie::Key,
    programs::LsmContext,
};
use tessera_common::{
    EVENT_PATH_LEN, Event, Hook, PATH_CAP_KEY_LEN, Verdict, decide, path_key_prefix_bits,
    rights_for_open, settings,
};

use crate::{
    BLANK_SCRATCH, EVENTS, FILE_F_FLAGS_OFFSET, FILE_F_PATH_OFFSET, MANAGED, MOUNT_MNT_NS_OFFSET,
    MOUNT_MNT_OFFSET, PATH_BUF_LEN, PATH_CAPS, PATH_MNT_OFFSET, SCRATCH, SETTINGS, Scratch,
};

/// Return value that lets the operation proceed.
const ALLOW: i32 = 0;

/// Return value that makes the operation fail with "operation not permitted" (`-EPERM`).
const DENY: i32 = -1;

/// Reported when working memory that should exist cannot be found (`-ENOMEM`).
const NO_MEMORY: i32 = -12;

/// Largest errno the kernel encodes in a pointer (`MAX_ERRNO`).
const MAX_ERRNO: usize = 4095;

/// What one invocation knows about the operation it is judging.
struct Access {
    cgroup_id: u64,
    /// Process id in the upper half, thread id in the lower.
    pid_tgid: u64,
    /// The rights the operation needs.
    needed: u8,
    /// The `SETTINGS` bits in force.
    settings: u32,
}

#[lsm(hook = "file_open")]
pub fn file_open(ctx: LsmContext) -> i32 {
    match try_file_open(&ctx) {
        Ok(verdict) | Err(verdict) => verdict,
    }
}

fn try_file_open(ctx: &LsmContext) -> Result<i32, i32> {
    // Rule 1: a process outside every managed cgroup is none of our business. Nothing above this
    // line may fail, and nothing above it may deny.
    // SAFETY: the helper takes no arguments and only reads the current task.
    let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
    if MANAGED.get_ptr(&cgroup_id).is_none() {
        return Ok(ALLOW);
    }

    let file: *const u8 = ctx.arg(0);
    if on_internal_mount(file) {
        return Ok(ALLOW);
    }

    // SAFETY: `file` is the hook's `struct file *`, which the kernel guarantees is valid for the
    // duration of the hook. The offset was read from this kernel's own type information, and the
    // verifier refuses to load the program unless a 4-byte field starts exactly there.
    let f_flags = unsafe {
        file.add(FILE_F_FLAGS_OFFSET.load() as usize)
            .cast::<u32>()
            .read()
    };
    let access = Access {
        cgroup_id,
        pid_tgid: bpf_get_current_pid_tgid(),
        needed: rights_for_open(f_flags),
        // The single entry always exists. If the lookup failed anyway, enforcing is the safe
        // reading.
        settings: SETTINGS.get(0).copied().unwrap_or(settings::ENFORCE),
    };

    // From here on, anything that goes wrong counts as "no capability": fail closed.
    //
    // Working memory for this invocation alone, keyed by thread (see `SCRATCH`). The entry is
    // created as a copy of the blank one, used, and removed again.
    let Some(blank) = BLANK_SCRATCH.get_ptr(0) else {
        return Ok(fail_closed(&access, NO_MEMORY));
    };
    // SAFETY: `blank` points at a map value, which is valid and aligned, and nothing ever writes
    // to that map, so a shared reference is sound.
    let blank = unsafe { &*blank };
    // The only expected failure is a full map: more invocations in progress than it has room for.
    if let Err(error) = SCRATCH.insert(&access.pid_tgid, blank, 0) {
        return Ok(fail_closed(&access, error));
    }
    let verdict = match SCRATCH.get_ptr_mut(&access.pid_tgid) {
        Some(scratch) => judge(file, &access, scratch),
        None => fail_closed(&access, NO_MEMORY),
    };
    let _ = SCRATCH.remove(&access.pid_tgid);

    Ok(verdict)
}

/// Resolves the path of `file`, looks up what the cgroup holds on it, and decides.
fn judge(file: *const u8, access: &Access, scratch: *mut Scratch) -> i32 {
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

    let mut held = 0;
    let mut capability_id = 0;
    let (path_len, error) = if resolved < 0 {
        (0, resolved as i32)
    } else {
        let path_len = resolved as u32;
        // SAFETY: `scratch` is valid. `key` and the first bytes of `path` lie next to each other
        // and together have the size and layout of the trie's key (see `Scratch`), so the
        // reference covers initialised memory inside the map value.
        let key = unsafe {
            (*scratch).key.prefix_bits = path_key_prefix_bits(path_len);
            (*scratch).key.cgroup_id = access.cgroup_id.to_ne_bytes();
            &*addr_of!((*scratch).key).cast::<Key<[u8; PATH_CAP_KEY_LEN]>>()
        };
        if let Some(cap) = PATH_CAPS.get(key) {
            held = cap.rights;
            capability_id = cap.capability_id;
        }
        (path_len, 0)
    };

    let verdict = decide(held, access.needed, access.settings);
    let allowed = matches!(verdict, Verdict::Allow);
    if !allowed || access.settings & settings::REPORT_ALLOWS != 0 {
        // SAFETY: `scratch` is valid, and it belongs to this invocation alone.
        let event = unsafe { &mut (*scratch).event };
        fill_header(event, access, verdict, error);
        event.capability_id = if allowed { capability_id } else { 0 };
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

    return_value(verdict)
}

/// Decides an operation that could not be examined, and reports it with the reason.
///
/// With nothing known about the resource, no capability can cover it. The event is built directly
/// in ring-buffer memory, because working memory is exactly what is unavailable here.
fn fail_closed(access: &Access, error: i32) -> i32 {
    let verdict = decide(0, access.needed, access.settings);
    if let Some(mut entry) = EVENTS.reserve::<Event>(0) {
        let event = entry.as_mut_ptr();
        // SAFETY: `event` points at reserved ring-buffer memory of the size of an `Event`. The
        // header fields are written through the reference and the two remaining fields right
        // after; `path` stays as it is, and `path_len` says that none of it is valid.
        unsafe {
            fill_header(&mut *event, access, verdict, error);
            (*event).capability_id = 0;
            (*event).path_len = 0;
        }
        entry.submit(0);
    }
    return_value(verdict)
}

/// Writes every field of `event` that does not depend on the resource.
fn fill_header(event: &mut Event, access: &Access, verdict: Verdict, error: i32) {
    // SAFETY: the helper takes no arguments.
    event.timestamp_ns = unsafe { bpf_ktime_get_ns() };
    event.cgroup_id = access.cgroup_id;
    // The upper half is the thread group id, which is what user space calls the process id.
    event.pid = (access.pid_tgid >> 32) as u32;
    event.error = error;
    event.hook = Hook::FileOpen as u8;
    event.verdict = verdict as u8;
    event.rights = access.needed;
    event.reserved = 0;
    event.comm = bpf_get_current_comm().unwrap_or_default();
}

const fn return_value(verdict: Verdict) -> i32 {
    match verdict {
        Verdict::Deny => DENY,
        // `Verdict` is non-exhaustive; anything that is not an explicit denial proceeds, which
        // today means `Allow` and `WouldDeny`.
        _ => ALLOW,
    }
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
