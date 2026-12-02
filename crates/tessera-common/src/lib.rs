//! Types shared between the eBPF programs and the harness.
//!
//! Everything here crosses the kernel boundary as raw bytes, so every type is `#[repr(C)]`, has no
//! implicit padding, and has its size pinned by a test. This crate must not depend on `std` or on
//! any other crate: the eBPF programs are built for a target that has neither.

#![no_std]

/// Rights a capability can grant, as bits. A capability holds a set of them in one byte.
pub mod rights {
    /// Read the contents of a file or list a directory.
    pub const READ: u8 = 1 << 0;
    /// Change the contents of a file.
    pub const WRITE: u8 = 1 << 1;
    /// Run a file as a program.
    pub const EXEC: u8 = 1 << 2;
}

/// Longest path, in bytes, that an [`Event`] carries. Longer paths are cut to this length.
pub const EVENT_PATH_LEN: usize = 256;

/// Length of the process name the kernel keeps for a task (`TASK_COMM_LEN`).
pub const COMM_LEN: usize = 16;

/// Most cgroups the kernel side can manage at once.
pub const MAX_MANAGED_CGROUPS: u32 = 1024;

/// The kernel hook that produced an [`Event`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Hook {
    /// `file_open`: a file is being opened, or the kernel is opening it to execute it.
    FileOpen = 1,
}

impl Hook {
    /// Converts the byte stored in [`Event::hook`] back into a hook.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::FileOpen),
            _ => None,
        }
    }
}

/// One record in the `EVENTS` ring buffer: something a managed process tried to do.
///
/// Fields are ordered from largest to smallest so the layout has no implicit padding. `path` is
/// last on purpose: the kernel side resolves the path straight into it, see `tessera-ebpf`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Event {
    /// Kernel monotonic clock at the time of the event, in nanoseconds.
    pub timestamp_ns: u64,
    /// Id of the cgroup the process belongs to.
    pub cgroup_id: u64,
    /// Process id (thread group id) of the process.
    pub pid: u32,
    /// Length of the resolved path in bytes, including its terminating NUL. May exceed
    /// [`EVENT_PATH_LEN`], in which case `path` holds only the beginning. Zero if `error` is set.
    pub path_len: u32,
    /// Zero, or the negative errno of the kernel helper that failed while building this event.
    pub error: i32,
    /// Which hook fired, as a [`Hook`] discriminant.
    pub hook: u8,
    /// The [`rights`] the operation needs.
    pub rights: u8,
    /// Explicit padding. Always zero.
    pub reserved: [u8; 2],
    /// Name of the process, NUL-padded.
    pub comm: [u8; COMM_LEN],
    /// The resolved path, NUL-terminated if it fits. Bytes after the NUL are unspecified.
    pub path: [u8; EVENT_PATH_LEN],
}

// Open flags as the kernel stores them in `file->f_flags`. These values are the same on every
// architecture Linux supports except alpha, parisc and sparc, none of which this project targets.
const O_ACCMODE: u32 = 0o3;
const O_WRONLY: u32 = 0o1;
const O_RDWR: u32 = 0o2;
const O_TRUNC: u32 = 0o1000;
/// `__FMODE_EXEC`: set by the kernel itself, never by user space, when it opens a file in order to
/// execute it (`execve`, and the interpreter named by an ELF file or a `#!` line).
const FMODE_EXEC: u32 = 0x20;

/// Works out which [`rights`] an open needs from the flags the kernel recorded for it.
///
/// An open for execution needs [`rights::EXEC`] and nothing else, so a program can be made
/// runnable without being readable. Truncation counts as writing even when the file is opened
/// read-only, because it destroys the contents.
pub const fn rights_for_open(f_flags: u32) -> u8 {
    if f_flags & FMODE_EXEC != 0 {
        return rights::EXEC;
    }
    let mut needed = match f_flags & O_ACCMODE {
        O_WRONLY => rights::WRITE,
        // Access mode 3 is a Linux special case that permits only ioctls. Treating it like
        // read-write is the conservative choice.
        O_RDWR | O_ACCMODE => rights::READ | rights::WRITE,
        _ => rights::READ,
    };
    if f_flags & O_TRUNC != 0 {
        needed |= rights::WRITE;
    }
    needed
}

#[cfg(test)]
mod tests {
    use core::mem::{offset_of, size_of};

    use super::*;

    #[test]
    fn event_layout_is_pinned() {
        assert_eq!(size_of::<Event>(), 304);
        assert_eq!(offset_of!(Event, path), 48);
        // No bytes after `path`: the kernel side relies on the path being the tail of the record.
        assert_eq!(offset_of!(Event, path) + EVENT_PATH_LEN, size_of::<Event>());
    }

    #[test]
    fn plain_opens_need_read_or_write() {
        assert_eq!(rights_for_open(0), rights::READ);
        assert_eq!(rights_for_open(O_WRONLY), rights::WRITE);
        assert_eq!(rights_for_open(O_RDWR), rights::READ | rights::WRITE);
        assert_eq!(rights_for_open(O_ACCMODE), rights::READ | rights::WRITE);
    }

    #[test]
    fn truncating_a_read_only_open_needs_write() {
        assert_eq!(rights_for_open(O_TRUNC), rights::READ | rights::WRITE);
    }

    #[test]
    fn opening_for_execution_needs_only_exec() {
        assert_eq!(rights_for_open(FMODE_EXEC), rights::EXEC);
    }

    #[test]
    fn hook_round_trips_through_its_raw_value() {
        assert_eq!(Hook::from_raw(Hook::FileOpen as u8), Some(Hook::FileOpen));
        assert_eq!(Hook::from_raw(0), None);
    }
}
