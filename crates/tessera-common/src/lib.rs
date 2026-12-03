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
    /// Open a network connection to an address.
    pub const CONNECT: u8 = 1 << 3;
}

/// Longest path, in bytes, that an [`Event`] carries. Longer paths are cut to this length.
pub const EVENT_PATH_LEN: usize = 256;

/// Length of the process name the kernel keeps for a task (`TASK_COMM_LEN`).
pub const COMM_LEN: usize = 16;

/// Most cgroups the kernel side can manage at once.
pub const MAX_MANAGED_CGROUPS: u32 = 1024;

/// Most path capability entries the kernel side can hold, summed over all cgroups.
pub const MAX_PATH_CAPS: u32 = 16384;

/// Most network capability entries the kernel side can hold, summed over all cgroups.
pub const MAX_NET_CAPS: u32 = 4096;

/// Bits in the value of a `MANAGED` entry: how one managed cgroup is treated.
pub mod managed {
    /// Let processes connect to Unix domain sockets. Off by default: local services listen on
    /// them, and some of those hand out more than the sandbox should have.
    pub const ALLOW_UNIX_SOCKETS: u8 = 1 << 0;
}

/// Socket address families, as the kernel numbers them.
pub mod family {
    /// `AF_UNSPEC`. Connecting to it dissolves a connection; it has no destination.
    pub const UNSPEC: u16 = 0;
    /// `AF_UNIX`: Unix domain sockets.
    pub const UNIX: u16 = 1;
    /// `AF_INET`: IPv4.
    pub const INET: u16 = 2;
}

/// Bytes of a path that take part in capability matching. A longer path is matched by its first
/// [`PATH_KEY_LEN`] bytes, and no capability may name a longer one.
pub const PATH_KEY_LEN: usize = PATH_KEY_LEN_U32 as usize;

/// [`PATH_KEY_LEN`] in the type the kernel uses for lengths.
const PATH_KEY_LEN_U32: u32 = 248;

/// Size of the data part of a `PATH_CAPS` key: the cgroup id followed by the path bytes.
pub const PATH_CAP_KEY_LEN: usize = size_of::<u64>() + PATH_KEY_LEN;

/// Bits in the single entry of the `SETTINGS` map. All clear is the safe default: audit mode.
pub mod settings {
    /// Deny what no capability allows. When clear, such operations are only reported.
    pub const ENFORCE: u32 = 1 << 0;
    /// Report allowed operations too. Off by default: `file_open` fires constantly.
    pub const REPORT_ALLOWS: u32 = 1 << 1;
}

/// The kernel hook that produced an [`Event`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Hook {
    /// `file_open`: a file is being opened, or the kernel is opening it to execute it.
    FileOpen = 1,
    /// `socket_connect`: a socket is being connected to an address.
    SocketConnect = 2,
    /// `bpf`: the `bpf` system call, in any of its uses.
    Bpf = 3,
    /// `userns_create`: a new user namespace is being created.
    UsernsCreate = 4,
    /// `path_unlink`: a file is being deleted from a directory.
    PathUnlink = 5,
    /// `path_rmdir`: an empty directory is being removed from a directory.
    PathRmdir = 6,
    /// `path_mkdir`: a directory is being created in a directory.
    PathMkdir = 7,
    /// `path_rename`: an entry is being moved out of one directory and into another.
    PathRename = 8,
    /// `path_symlink`: a symbolic link is being created in a directory.
    PathSymlink = 9,
    /// `path_truncate`: a file is being cut to a length, by its path.
    PathTruncate = 10,
    /// `path_link`: an existing file is being given a second name (a hard link).
    PathLink = 11,
    /// `ptrace_access_check`: a process asks for control over another process.
    PtraceAccessCheck = 12,
    /// `socket_sendmsg`: something is being sent on a socket. What matters is a send that
    /// names its destination, because that one has not been through `socket_connect`.
    SocketSendmsg = 13,
}

impl Hook {
    /// Every hook the kernel side has a program for.
    pub const ALL: [Self; 13] = [
        Self::FileOpen,
        Self::SocketConnect,
        Self::Bpf,
        Self::UsernsCreate,
        Self::PathUnlink,
        Self::PathRmdir,
        Self::PathMkdir,
        Self::PathRename,
        Self::PathSymlink,
        Self::PathTruncate,
        Self::PathLink,
        Self::PtraceAccessCheck,
        Self::SocketSendmsg,
    ];

    /// The kernel's name for the hook. The eBPF program for a hook has the same name, and so
    /// has the hook in the run log.
    pub const fn name(self) -> &'static str {
        match self {
            Self::FileOpen => "file_open",
            Self::SocketConnect => "socket_connect",
            Self::Bpf => "bpf",
            Self::UsernsCreate => "userns_create",
            Self::PathUnlink => "path_unlink",
            Self::PathRmdir => "path_rmdir",
            Self::PathMkdir => "path_mkdir",
            Self::PathRename => "path_rename",
            Self::PathSymlink => "path_symlink",
            Self::PathTruncate => "path_truncate",
            Self::PathLink => "path_link",
            Self::PtraceAccessCheck => "ptrace_access_check",
            Self::SocketSendmsg => "socket_sendmsg",
        }
    }

    /// Converts the byte stored in [`Event::hook`] back into a hook.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::FileOpen),
            2 => Some(Self::SocketConnect),
            3 => Some(Self::Bpf),
            4 => Some(Self::UsernsCreate),
            5 => Some(Self::PathUnlink),
            6 => Some(Self::PathRmdir),
            7 => Some(Self::PathMkdir),
            8 => Some(Self::PathRename),
            9 => Some(Self::PathSymlink),
            10 => Some(Self::PathTruncate),
            11 => Some(Self::PathLink),
            12 => Some(Self::PtraceAccessCheck),
            13 => Some(Self::SocketSendmsg),
            _ => None,
        }
    }

    /// Whether an event of this hook carries a path: the file for `file_open` and
    /// `path_truncate`, the directory concerned for the other `path_*` hooks that look one up.
    pub const fn has_path(self) -> bool {
        matches!(
            self,
            Self::FileOpen
                | Self::PathUnlink
                | Self::PathRmdir
                | Self::PathMkdir
                | Self::PathRename
                | Self::PathSymlink
                | Self::PathTruncate
        )
    }

    /// Whether an event of this hook carries a destination: the address family, and for IPv4
    /// the address and the port.
    pub const fn has_peer(self) -> bool {
        matches!(self, Self::SocketConnect | Self::SocketSendmsg)
    }
}

/// What the kernel side decided about an operation.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verdict {
    /// A capability covers the operation. It proceeds.
    Allow = 0,
    /// No capability covers the operation. It fails with "operation not permitted".
    Deny = 1,
    /// No capability covers the operation, but the kernel side is in audit mode, so it proceeds.
    WouldDeny = 2,
}

impl Verdict {
    /// Converts the byte stored in [`Event::verdict`] back into a verdict.
    pub const fn from_raw(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Allow),
            1 => Some(Self::Deny),
            2 => Some(Self::WouldDeny),
            _ => None,
        }
    }
}

/// The decision every hook makes once it knows which rights the cgroup holds on the resource
/// (`held`, zero if no entry matched) and which rights the operation needs.
pub const fn decide(held: u8, needed: u8, settings: u32) -> Verdict {
    if held & needed == needed {
        Verdict::Allow
    } else {
        refuse(settings)
    }
}

/// The verdict for an operation that no capability covers, or that is never permitted inside a
/// sandbox: a denial in enforce mode, a report in audit mode.
pub const fn refuse(settings: u32) -> Verdict {
    if settings & settings::ENFORCE != 0 {
        Verdict::Deny
    } else {
        Verdict::WouldDeny
    }
}

/// The value stored in the `PATH_CAPS` and `NET_CAPS` maps: what a cgroup holds on one path
/// pattern or one network endpoint.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapEntry {
    /// Id of the capability this entry was compiled from, so a decision can be traced back to it.
    pub capability_id: u64,
    /// The [`rights`] granted.
    pub rights: u8,
    /// Explicit padding. Always zero.
    pub reserved: [u8; 7],
}

impl CapEntry {
    /// Creates an entry.
    pub const fn new(capability_id: u64, rights: u8) -> Self {
        Self {
            capability_id,
            rights,
            reserved: [0; 7],
        }
    }

    /// The entry as the bytes the kernel side reads. User space writes map values this way so
    /// that it needs no `unsafe` code.
    pub const fn to_bytes(self) -> [u8; size_of::<Self>()] {
        let id = self.capability_id.to_ne_bytes();
        let mut bytes = [0; size_of::<Self>()];
        let mut index = 0;
        while index < id.len() {
            bytes[index] = id[index];
            index += 1;
        }
        bytes[id.len()] = self.rights;
        bytes
    }
}

/// How many leading bits of a `PATH_CAPS` key are significant for a path of `path_len` bytes.
///
/// The key is the cgroup id followed by the path. The id always counts in full; of the path, at
/// most [`PATH_KEY_LEN`] bytes do. Both sides use this function: the harness with the length of a
/// pattern when it writes an entry, the kernel with the length of the resolved path when it looks
/// one up.
pub const fn path_key_prefix_bits(path_len: u32) -> u32 {
    let path_len = if path_len > PATH_KEY_LEN_U32 {
        PATH_KEY_LEN_U32
    } else {
        path_len
    };
    u64::BITS + path_len * u8::BITS
}

/// The key of the `NET_CAPS` map: one IPv4 endpoint as seen from one cgroup.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetKey {
    /// Id of the cgroup the entry belongs to.
    pub cgroup_id: u64,
    /// The IPv4 address, in the order it is written: `[192, 0, 2, 1]`.
    pub addr: [u8; 4],
    /// The port, as an ordinary number. Zero stands for "any port": no connection goes to port
    /// zero, and no capability may name it.
    pub port: u16,
    /// Explicit padding. Always zero.
    pub reserved: u16,
}

impl NetKey {
    /// The port value of an entry that covers every port of its address.
    pub const ANY_PORT: u16 = 0;

    /// Creates a key.
    pub const fn new(cgroup_id: u64, addr: [u8; 4], port: u16) -> Self {
        Self {
            cgroup_id,
            addr,
            port,
            reserved: 0,
        }
    }

    /// The key as the bytes the kernel side hashes. See [`CapEntry::to_bytes`].
    pub const fn to_bytes(self) -> [u8; size_of::<Self>()] {
        let id = self.cgroup_id.to_ne_bytes();
        let port = self.port.to_ne_bytes();
        let mut bytes = [0; size_of::<Self>()];
        let mut index = 0;
        while index < id.len() {
            bytes[index] = id[index];
            index += 1;
        }
        index = 0;
        while index < self.addr.len() {
            bytes[id.len() + index] = self.addr[index];
            index += 1;
        }
        bytes[id.len() + self.addr.len()] = port[0];
        bytes[id.len() + self.addr.len() + 1] = port[1];
        bytes
    }
}

/// One record in the `EVENTS` ring buffer: something a managed process tried to do.
///
/// Fields are ordered from largest to smallest so the layout has no implicit padding.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Event {
    /// Kernel monotonic clock at the time of the event, in nanoseconds.
    pub timestamp_ns: u64,
    /// Id of the cgroup the process belongs to.
    pub cgroup_id: u64,
    /// Id of the capability that allowed the operation, or zero if none did.
    pub capability_id: u64,
    /// Process id (thread group id) of the process.
    pub pid: u32,
    /// Length of the resolved path in bytes, including its terminating NUL. May exceed
    /// [`EVENT_PATH_LEN`], in which case `path` holds only the beginning. Zero if `error` is set.
    pub path_len: u32,
    /// Zero, or the negative errno of the kernel helper that failed while building this event.
    pub error: i32,
    /// For the socket hooks ([`Hook::has_peer`]) and an IPv4 destination: the address.
    /// Otherwise zero.
    pub addr: [u8; 4],
    /// For the socket hooks: the address [`family`] of the destination. Otherwise zero.
    pub family: u16,
    /// For the socket hooks and an IPv4 destination: the port. Otherwise zero.
    pub port: u16,
    /// Which hook fired, as a [`Hook`] discriminant.
    pub hook: u8,
    /// What was decided, as a [`Verdict`] discriminant.
    pub verdict: u8,
    /// The [`rights`] the operation needs.
    pub rights: u8,
    /// Explicit padding. Always zero.
    pub reserved: u8,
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
        assert_eq!(size_of::<Event>(), 320);
        assert_eq!(offset_of!(Event, path), 64);
        // No padding anywhere: the fields add up to the size.
        assert_eq!(offset_of!(Event, path) + EVENT_PATH_LEN, size_of::<Event>());
    }

    #[test]
    fn cap_entry_layout_matches_its_byte_encoding() {
        assert_eq!(size_of::<CapEntry>(), 16);
        assert_eq!(offset_of!(CapEntry, rights), 8);
        let bytes = CapEntry::new(0x0102_0304_0506_0708, rights::READ | rights::EXEC).to_bytes();
        assert_eq!(bytes[..8], 0x0102_0304_0506_0708_u64.to_ne_bytes());
        assert_eq!(bytes[8], rights::READ | rights::EXEC);
        assert_eq!(bytes[9..], [0; 7]);
    }

    #[test]
    fn net_key_layout_matches_its_byte_encoding() {
        assert_eq!(size_of::<NetKey>(), 16);
        assert_eq!(offset_of!(NetKey, addr), 8);
        assert_eq!(offset_of!(NetKey, port), 12);
        let bytes = NetKey::new(0x0102_0304_0506_0708, [192, 0, 2, 1], 443).to_bytes();
        assert_eq!(bytes[..8], 0x0102_0304_0506_0708_u64.to_ne_bytes());
        assert_eq!(bytes[8..12], [192, 0, 2, 1]);
        assert_eq!(bytes[12..14], 443_u16.to_ne_bytes());
        assert_eq!(bytes[14..], [0; 2]);
    }

    #[test]
    fn path_key_is_the_largest_an_lpm_trie_accepts() {
        // The kernel limits the data part of a longest-prefix-match key to 256 bytes.
        assert_eq!(PATH_CAP_KEY_LEN, 256);
    }

    #[test]
    fn prefix_covers_the_cgroup_id_and_the_path_up_to_the_limit() {
        assert_eq!(path_key_prefix_bits(0), 64);
        assert_eq!(path_key_prefix_bits(6), 64 + 48);
        assert_eq!(path_key_prefix_bits(248), 2048);
        assert_eq!(path_key_prefix_bits(4096), 2048);
    }

    #[test]
    fn an_operation_is_allowed_only_if_every_needed_right_is_held() {
        let rw = rights::READ | rights::WRITE;
        assert_eq!(decide(rw, rights::READ, settings::ENFORCE), Verdict::Allow);
        assert_eq!(decide(rw, rw, settings::ENFORCE), Verdict::Allow);
        assert_eq!(decide(rights::READ, rw, settings::ENFORCE), Verdict::Deny);
        assert_eq!(decide(0, rights::EXEC, settings::ENFORCE), Verdict::Deny);
    }

    #[test]
    fn audit_mode_never_denies() {
        assert_eq!(decide(0, rights::READ, 0), Verdict::WouldDeny);
        assert_eq!(
            decide(0, rights::READ, settings::REPORT_ALLOWS),
            Verdict::WouldDeny
        );
        assert_eq!(decide(rights::READ, rights::READ, 0), Verdict::Allow);
    }

    #[test]
    fn verdict_round_trips_through_its_raw_value() {
        for verdict in [Verdict::Allow, Verdict::Deny, Verdict::WouldDeny] {
            assert_eq!(Verdict::from_raw(verdict as u8), Some(verdict));
        }
        assert_eq!(Verdict::from_raw(3), None);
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
        for hook in Hook::ALL {
            assert_eq!(Hook::from_raw(hook as u8), Some(hook));
        }
        assert_eq!(Hook::from_raw(0), None);
        assert_eq!(Hook::from_raw(14), None);
    }

    #[test]
    fn every_hook_is_listed_once_under_a_name_of_its_own() {
        for (index, hook) in Hook::ALL.iter().enumerate() {
            // The discriminants are 1, 2, 3, ... in the order of the list, so none is missing.
            assert_eq!(*hook as usize, index + 1);
            let same_name = Hook::ALL.iter().filter(|other| other.name() == hook.name());
            assert_eq!(same_name.count(), 1, "{}", hook.name());
        }
    }

    #[test]
    fn the_hooks_that_look_a_path_up_report_it() {
        let with_path = Hook::ALL.iter().filter(|hook| hook.has_path()).count();
        assert_eq!(with_path, 7);
        assert!(Hook::PathTruncate.has_path());
        assert!(!Hook::PathLink.has_path());
        assert!(!Hook::SocketConnect.has_path());
    }

    #[test]
    fn the_two_socket_hooks_report_a_destination() {
        let with_peer: [Hook; 2] = [Hook::SocketConnect, Hook::SocketSendmsg];
        for hook in Hook::ALL {
            assert_eq!(
                hook.has_peer(),
                with_peer.contains(&hook),
                "{}",
                hook.name()
            );
        }
    }

    #[test]
    fn what_is_never_permitted_is_denied_only_in_enforce_mode() {
        assert_eq!(refuse(settings::ENFORCE), Verdict::Deny);
        assert_eq!(refuse(0), Verdict::WouldDeny);
        assert_eq!(decide(0, 0, settings::ENFORCE), Verdict::Allow);
    }
}
