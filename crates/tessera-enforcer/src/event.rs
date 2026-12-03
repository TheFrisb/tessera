//! Events reported by the kernel side, decoded into ordinary Rust values.

use std::{
    ffi::OsString, mem::offset_of, net::Ipv4Addr, os::unix::ffi::OsStringExt as _, path::PathBuf,
};

use tessera_common::{COMM_LEN, EVENT_PATH_LEN, Event, Hook, Verdict};

use crate::{CgroupId, EnforcerError};

/// Something a managed process tried to do, as seen by an eBPF program.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct KernelEvent {
    /// Kernel monotonic clock at the time of the event, in nanoseconds.
    pub timestamp_ns: u64,
    /// The cgroup the process belongs to.
    pub cgroup: CgroupId,
    /// Process id of the process.
    pub pid: u32,
    /// Name of the process, as the kernel knows it (at most 15 bytes).
    pub comm: String,
    /// The hook that fired.
    pub hook: Hook,
    /// What the kernel side decided.
    pub verdict: Verdict,
    /// The rights the operation needs, as [`tessera_common::rights`] bits.
    pub rights: u8,
    /// Raw id of the capability that allowed the operation. `None` unless the verdict is
    /// [`Verdict::Allow`].
    pub capability_id: Option<u64>,
    /// For the hooks that look a path up ([`Hook::has_path`]): the file concerned, or the
    /// directory whose entries were to change, with every symbolic link already resolved by the
    /// kernel. Empty for other hooks.
    pub path: PathBuf,
    /// `true` if the real path was longer than an event can carry and `path` is only its start.
    pub path_truncated: bool,
    /// For the socket hooks ([`Hook::has_peer`]): where the connection or the send was to go.
    /// `None` for other hooks.
    pub peer: Option<Peer>,
    /// The negative errno of the kernel helper that failed while the event was built, if any. An
    /// event with an error has an empty `path`.
    pub error: Option<i32>,
}

/// The destination of a `connect`, or of a send that names one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    /// The address family asked for, as the kernel numbers them (`AF_INET` is 2).
    pub family: u16,
    /// The IPv4 address. Unspecified (`0.0.0.0`) unless the family is IPv4.
    pub addr: Ipv4Addr,
    /// The port. Zero unless the family is IPv4.
    pub port: u16,
}

impl KernelEvent {
    /// Decodes one record from the event ring buffer.
    ///
    /// The record is the raw bytes of a [`tessera_common::Event`]. Each field is read at its
    /// offset in that struct, so the decoder follows the layout without any `unsafe` code.
    ///
    /// # Errors
    ///
    /// Fails if the record has the wrong size, or names a hook or verdict this build does not
    /// know.
    pub fn decode(record: &[u8]) -> Result<Self, EnforcerError> {
        if record.len() != size_of::<Event>() {
            return Err(EnforcerError::MalformedEvent("unexpected record size"));
        }
        let hook = Hook::from_raw(record[offset_of!(Event, hook)])
            .ok_or(EnforcerError::MalformedEvent("unknown hook"))?;
        let verdict = Verdict::from_raw(record[offset_of!(Event, verdict)])
            .ok_or(EnforcerError::MalformedEvent("unknown verdict"))?;
        let capability_id = u64::from_ne_bytes(array_at(record, offset_of!(Event, capability_id)));

        let comm: [u8; COMM_LEN] = array_at(record, offset_of!(Event, comm));
        let comm_len = comm.iter().position(|&byte| byte == 0).unwrap_or(COMM_LEN);

        // `path_len` counts the terminating NUL and may exceed what the event carries.
        let path_len = u32::from_ne_bytes(array_at(record, offset_of!(Event, path_len))) as usize;
        let path: [u8; EVENT_PATH_LEN] = array_at(record, offset_of!(Event, path));
        let path_truncated = path_len > EVENT_PATH_LEN;
        let carried = if path_truncated {
            EVENT_PATH_LEN
        } else {
            path_len.saturating_sub(1)
        };

        let error = i32::from_ne_bytes(array_at(record, offset_of!(Event, error)));
        let peer = hook.has_peer().then(|| Peer {
            family: u16::from_ne_bytes(array_at(record, offset_of!(Event, family))),
            addr: Ipv4Addr::from(array_at::<4>(record, offset_of!(Event, addr))),
            port: u16::from_ne_bytes(array_at(record, offset_of!(Event, port))),
        });

        Ok(Self {
            timestamp_ns: u64::from_ne_bytes(array_at(record, offset_of!(Event, timestamp_ns))),
            cgroup: CgroupId::new(u64::from_ne_bytes(array_at(
                record,
                offset_of!(Event, cgroup_id),
            ))),
            pid: u32::from_ne_bytes(array_at(record, offset_of!(Event, pid))),
            comm: String::from_utf8_lossy(&comm[..comm_len]).into_owned(),
            hook,
            verdict,
            rights: record[offset_of!(Event, rights)],
            capability_id: (capability_id != 0).then_some(capability_id),
            path: PathBuf::from(OsString::from_vec(path[..carried].to_vec())),
            path_truncated,
            peer,
            error: (error != 0).then_some(error),
        })
    }
}

/// Copies `N` bytes out of `record`, starting at `offset`.
///
/// Callers pass offsets of fields of [`Event`] after the record's size has been checked against
/// the size of [`Event`], so the range is always inside the record.
fn array_at<const N: usize>(record: &[u8], offset: usize) -> [u8; N] {
    let mut bytes = [0; N];
    bytes.copy_from_slice(&record[offset..offset + N]);
    bytes
}

#[cfg(test)]
mod tests {
    use tessera_common::rights;

    use super::*;

    /// Builds the bytes of a record the way the kernel side would.
    fn record(path: &[u8], path_len: u32, error: i32) -> Vec<u8> {
        let mut bytes = vec![0xAA; size_of::<Event>()];
        let mut put = |offset: usize, field: &[u8]| {
            bytes[offset..offset + field.len()].copy_from_slice(field);
        };
        put(offset_of!(Event, timestamp_ns), &42u64.to_ne_bytes());
        put(offset_of!(Event, cgroup_id), &7u64.to_ne_bytes());
        put(offset_of!(Event, pid), &1234u32.to_ne_bytes());
        put(offset_of!(Event, path_len), &path_len.to_ne_bytes());
        put(offset_of!(Event, error), &error.to_ne_bytes());
        put(offset_of!(Event, capability_id), &9u64.to_ne_bytes());
        put(offset_of!(Event, hook), &[Hook::FileOpen as u8]);
        put(offset_of!(Event, verdict), &[Verdict::Allow as u8]);
        put(offset_of!(Event, rights), &[rights::READ]);
        put(offset_of!(Event, comm), b"cat\0");
        put(offset_of!(Event, path), path);
        bytes
    }

    #[test]
    fn decodes_every_field() {
        let event = KernelEvent::decode(&record(b"/etc/hosts\0", 11, 0)).unwrap();
        assert_eq!(event.timestamp_ns, 42);
        assert_eq!(event.cgroup, CgroupId::new(7));
        assert_eq!(event.pid, 1234);
        assert_eq!(event.comm, "cat");
        assert_eq!(event.hook, Hook::FileOpen);
        assert_eq!(event.verdict, Verdict::Allow);
        assert_eq!(event.rights, rights::READ);
        assert_eq!(event.capability_id, Some(9));
        assert_eq!(event.path, PathBuf::from("/etc/hosts"));
        assert!(!event.path_truncated);
        assert_eq!(event.peer, None);
        assert_eq!(event.error, None);
    }

    #[test]
    fn a_connect_event_carries_its_destination() {
        let mut bytes = record(b"", 0, 0);
        bytes[offset_of!(Event, hook)] = Hook::SocketConnect as u8;
        bytes[offset_of!(Event, family)..][..2].copy_from_slice(&2u16.to_ne_bytes());
        bytes[offset_of!(Event, addr)..][..4].copy_from_slice(&[192, 0, 2, 1]);
        bytes[offset_of!(Event, port)..][..2].copy_from_slice(&443u16.to_ne_bytes());
        let event = KernelEvent::decode(&bytes).unwrap();
        let peer = Peer {
            family: 2,
            addr: Ipv4Addr::new(192, 0, 2, 1),
            port: 443,
        };
        assert_eq!(event.peer, Some(peer));
        assert_eq!(event.path, PathBuf::new());
    }

    #[test]
    fn stale_bytes_after_the_path_are_ignored() {
        // The kernel side reuses its buffer, so whatever follows the NUL is left over from an
        // earlier, longer path.
        let event = KernelEvent::decode(&record(b"/a\0/old/leftover", 3, 0)).unwrap();
        assert_eq!(event.path, PathBuf::from("/a"));
    }

    #[test]
    fn a_path_longer_than_the_event_is_marked_truncated() {
        let long = [b'x'; EVENT_PATH_LEN];
        let event = KernelEvent::decode(&record(&long, 1000, 0)).unwrap();
        assert!(event.path_truncated);
        assert_eq!(event.path.as_os_str().len(), EVENT_PATH_LEN);
    }

    #[test]
    fn a_helper_failure_is_reported_with_an_empty_path() {
        let event = KernelEvent::decode(&record(b"", 0, -36)).unwrap();
        assert_eq!(event.error, Some(-36));
        assert_eq!(event.path, PathBuf::new());
    }

    #[test]
    fn a_record_of_the_wrong_size_is_rejected() {
        let error = KernelEvent::decode(&[0; 16]).unwrap_err();
        assert!(matches!(error, EnforcerError::MalformedEvent(_)));
    }

    #[test]
    fn an_unknown_verdict_is_rejected() {
        let mut bytes = record(b"/a\0", 3, 0);
        bytes[offset_of!(Event, verdict)] = 200;
        let error = KernelEvent::decode(&bytes).unwrap_err();
        assert!(matches!(error, EnforcerError::MalformedEvent(_)));
    }

    #[test]
    fn an_unknown_hook_is_rejected() {
        let mut bytes = record(b"/a\0", 3, 0);
        bytes[offset_of!(Event, hook)] = 0;
        let error = KernelEvent::decode(&bytes).unwrap_err();
        assert!(matches!(error, EnforcerError::MalformedEvent(_)));
    }
}
