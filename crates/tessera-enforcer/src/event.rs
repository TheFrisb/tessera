//! Events reported by the kernel side, decoded into ordinary Rust values.

use std::{
    ffi::OsString, mem::offset_of, net::Ipv4Addr, os::unix::ffi::OsStringExt as _, path::PathBuf,
};

use tessera_common::{COMM_LEN, EVENT_PATH_LEN, Event, Hook, Verdict};

use crate::{CgroupId, EnforcerError};

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct KernelEvent {
    /// Kernel monotonic clock, in nanoseconds.
    pub timestamp_ns: u64,
    pub cgroup: CgroupId,
    pub pid: u32,
    /// At most 15 bytes.
    pub comm: String,
    pub hook: Hook,
    pub verdict: Verdict,
    /// As [`tessera_common::rights`] bits.
    pub rights: u8,
    /// `None` unless the verdict is [`Verdict::Allow`].
    pub capability_id: Option<u64>,
    /// The file concerned, or the directory whose entries were to change, with every symbolic
    /// link resolved by the kernel. Empty for hooks without a path.
    pub path: PathBuf,
    /// `path` is only the start of a path too long for an event.
    pub path_truncated: bool,
    /// `None` for hooks other than the socket hooks.
    pub peer: Option<Peer>,
    /// Negative errno of the kernel helper that failed while the event was built. Then `path` is
    /// empty.
    pub error: Option<i32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Peer {
    /// As the kernel numbers them (`AF_INET` is 2).
    pub family: u16,
    /// Unspecified (`0.0.0.0`) unless the family is IPv4.
    pub addr: Ipv4Addr,
    /// Zero unless the family is IPv4.
    pub port: u16,
}

impl KernelEvent {
    /// The record is the raw bytes of a `tessera_common::Event`; each field is read at its offset
    /// in that struct, without `unsafe` code.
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

/// The record's size was checked against `Event`, so a field's range is always inside it.
fn array_at<const N: usize>(record: &[u8], offset: usize) -> [u8; N] {
    let mut bytes = [0; N];
    bytes.copy_from_slice(&record[offset..offset + N]);
    bytes
}

#[cfg(test)]
mod tests {
    use tessera_common::rights;

    use super::*;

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
