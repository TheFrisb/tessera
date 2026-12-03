//! Judging an operation on a file or a directory by its path: what `file_open` and the `path_*`
//! hooks have in common.

use core::{
    mem::offset_of,
    ptr::{addr_of, addr_of_mut, copy_nonoverlapping},
};

use aya_ebpf::{bindings::path, helpers::bpf_d_path, maps::lpm_trie::Key};
use tessera_common::{EVENT_PATH_LEN, PATH_CAP_KEY_LEN, Verdict, decide, path_key_prefix_bits};

use crate::{
    BLANK_SCRATCH, EVENTS, PATH_BUF_LEN, PATH_CAPS, SCRATCH, Scratch,
    shared::{Report, Subject, count_lost, return_value},
};

/// Reported when working memory that should exist cannot be found (`-ENOMEM`).
const NO_MEMORY: i32 = -12;

/// Decides whether `subject` may do to `target` what `report` says the operation needs, reports
/// the decision, and returns what the hook must return.
///
/// `target` must be a `struct path *` the kernel handed to the hook, or the address of one
/// embedded in such an argument: the verifier accepts nothing else for `bpf_d_path`.
///
/// Anything that goes wrong in here leaves the refusal the report starts with in place: fail
/// closed.
pub(crate) fn judge(target: *mut path, subject: &Subject, report: &mut Report) -> i32 {
    // Working memory for this invocation alone, keyed by thread (see `SCRATCH`). The entry is
    // created as a copy of the blank one, used, and removed again.
    let Some(blank) = BLANK_SCRATCH.get_ptr(0) else {
        report.error = NO_MEMORY;
        return report.finish(subject);
    };
    // SAFETY: `blank` points at a map value, which is valid and aligned, and nothing ever writes
    // to that map, so a shared reference is sound.
    let blank = unsafe { &*blank };
    // The only expected failure is a full map: more invocations in progress than it has room for.
    if let Err(error) = SCRATCH.insert(&subject.pid_tgid, blank, 0) {
        report.error = error;
        return report.finish(subject);
    }
    let result = match SCRATCH.get_ptr_mut(&subject.pid_tgid) {
        Some(scratch) => judge_with(target, subject, report, scratch),
        None => {
            report.error = NO_MEMORY;
            report.finish(subject)
        }
    };
    let _ = SCRATCH.remove(&subject.pid_tgid);
    result
}

/// Resolves the path of `target`, looks up what the cgroup holds on it, decides, and reports.
fn judge_with(
    target: *mut path,
    subject: &Subject,
    report: &mut Report,
    scratch: *mut Scratch,
) -> i32 {
    // SAFETY: `scratch` is valid, and `path` has `PATH_BUF_LEN` writable bytes. On success the
    // helper writes the NUL-terminated path at the start of the buffer and returns its length
    // including the NUL; on failure it returns a negative errno. The verifier checks that
    // `target` points at a `struct path`.
    let resolved = unsafe {
        bpf_d_path(
            target,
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
        // A full ring buffer loses the report, never the decision, and the loss is counted.
        if EVENTS.output(event, 0).is_err() {
            count_lost();
        }
    }

    return_value(report.verdict)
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
