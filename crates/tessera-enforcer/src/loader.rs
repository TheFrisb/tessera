//! Loading the eBPF programs into the kernel and talking to them through their maps.

use std::net::Ipv4Addr;

use aya::{
    Btf, Ebpf, EbpfLoader,
    maps::{Array, HashMap, MapData, PerCpuArray, RingBuf, lpm_trie},
    programs::Lsm,
};
use tessera_common::{
    CapEntry, Hook, NetKey, PATH_CAP_KEY_LEN, PATH_KEY_LEN, managed, path_key_prefix_bits, rights,
    settings,
};

use crate::{CgroupId, EnforcerError, KernelEvent, KernelOffsets};

/// The eBPF object built from `tessera-ebpf` by this crate's build script.
static EBPF_OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/tessera-ebpf"));

/// The data part of a `PATH_CAPS` key: cgroup id, then path pattern, zero-padded.
type PathKey = [u8; PATH_CAP_KEY_LEN];

/// A `NET_CAPS` key as plain bytes. Writing the shared `#[repr(C)]` types through their byte
/// encoding keeps this crate free of `unsafe`.
type NetKeyBytes = [u8; size_of::<NetKey>()];

/// A `PATH_CAPS` or `NET_CAPS` value as plain bytes.
type CapEntryBytes = [u8; size_of::<CapEntry>()];

/// What the kernel side does with an operation no capability covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Report it and let it proceed. The state the programs start in.
    Audit,
    /// Refuse it.
    Enforce,
}

/// The eBPF programs, loaded into the kernel and attached to their hooks.
///
/// Nothing is pinned. When this value is dropped, or the process dies for any reason, the kernel
/// detaches the programs and frees the maps. A crashed harness can therefore never leave the
/// machine in an enforcing state. The price is that enforcement ends with the harness.
pub struct LoadedPrograms {
    /// Owns the programs and their attachments. Never read, but must stay alive.
    _ebpf: Ebpf,
    managed: HashMap<MapData, u64, u8>,
    path_caps: lpm_trie::LpmTrie<MapData, PathKey, CapEntryBytes>,
    net_caps: HashMap<MapData, NetKeyBytes, CapEntryBytes>,
    settings: Array<MapData, u32>,
    events: RingBuf<MapData>,
    lost: PerCpuArray<MapData, u64>,
}

impl LoadedPrograms {
    /// Loads the programs, lets the kernel verify them, and attaches them to their hooks.
    ///
    /// The programs start in [`Mode::Audit`] and with no managed cgroup, so loading alone changes
    /// nothing for any process.
    ///
    /// # Errors
    ///
    /// Fails if the process lacks the privilege to load eBPF programs, if the kernel has no BPF
    /// LSM support, or if the verifier rejects a program. In the last case the error carries the
    /// verifier's log.
    pub fn load(offsets: &KernelOffsets) -> Result<Self, EnforcerError> {
        // Each offset goes into the global of the programs that is named after its field.
        let globals = [
            ("FILE_F_PATH_OFFSET", &offsets.file_f_path),
            ("FILE_F_FLAGS_OFFSET", &offsets.file_f_flags),
            ("PATH_MNT_OFFSET", &offsets.path_mnt),
            ("MOUNT_MNT_OFFSET", &offsets.mount_mnt),
            ("MOUNT_MNT_NS_OFFSET", &offsets.mount_mnt_ns),
            ("VFSMOUNT_MNT_SB_OFFSET", &offsets.vfsmount_mnt_sb),
            ("SUPER_BLOCK_S_FLAGS_OFFSET", &offsets.super_block_s_flags),
            ("MSGHDR_MSG_NAME_OFFSET", &offsets.msghdr_msg_name),
            ("MSGHDR_MSG_NAMELEN_OFFSET", &offsets.msghdr_msg_namelen),
            ("TASK_STRUCT_CGROUPS_OFFSET", &offsets.task_struct_cgroups),
            ("CSS_SET_DFL_CGRP_OFFSET", &offsets.css_set_dfl_cgrp),
            ("CGROUP_KN_OFFSET", &offsets.cgroup_kn),
            ("KERNFS_NODE_ID_OFFSET", &offsets.kernfs_node_id),
        ];
        let mut loader = EbpfLoader::new();
        for (name, offset) in globals {
            loader.override_global(name, offset, true);
        }
        let mut ebpf = loader.load(EBPF_OBJECT)?;

        let btf = Btf::from_sys_fs()?;
        // The object has one program per hook, named after it.
        for name in Hook::ALL.map(Hook::name) {
            let program_error = |source| EnforcerError::Program { name, source };
            let program: &mut Lsm = ebpf
                .program_mut(name)
                .ok_or(EnforcerError::MissingProgram(name))?
                .try_into()
                .map_err(program_error)?;
            program.load(name, &btf).map_err(program_error)?;
            program.attach().map_err(program_error)?;
        }

        let mut take = |name| ebpf.take_map(name).ok_or(EnforcerError::MissingMap(name));
        let managed = HashMap::try_from(take("MANAGED")?)?;
        let path_caps = lpm_trie::LpmTrie::try_from(take("PATH_CAPS")?)?;
        let net_caps = HashMap::try_from(take("NET_CAPS")?)?;
        let settings = Array::try_from(take("SETTINGS")?)?;
        let events = RingBuf::try_from(take("EVENTS")?)?;
        let lost = PerCpuArray::try_from(take("LOST")?)?;
        Ok(Self {
            _ebpf: ebpf,
            managed,
            path_caps,
            net_caps,
            settings,
            events,
            lost,
        })
    }

    /// Chooses what happens to operations no capability covers, and whether allowed operations
    /// are reported as well. Takes effect for the next operation of every managed process.
    ///
    /// # Errors
    ///
    /// Fails if the settings map cannot be written.
    pub fn configure(&mut self, mode: Mode, report_allows: bool) -> Result<(), EnforcerError> {
        let mut bits = 0;
        if mode == Mode::Enforce {
            bits |= settings::ENFORCE;
        }
        if report_allows {
            bits |= settings::REPORT_ALLOWS;
        }
        Ok(self.settings.set(0, &bits, 0)?)
    }

    /// Starts managing every process in `cgroup`.
    ///
    /// A managed cgroup starts with no capabilities: in [`Mode::Enforce`] its processes can open
    /// nothing until [`grant_path`](Self::grant_path) is called. Grant first, then manage, or
    /// manage before any process has joined.
    ///
    /// With `allow_unix_sockets`, its processes may connect to Unix domain sockets. Whether they
    /// can reach a particular one is then up to the socket file's ordinary permissions.
    ///
    /// # Errors
    ///
    /// Fails if the map of managed cgroups is full or cannot be written.
    pub fn manage(
        &mut self,
        cgroup: CgroupId,
        allow_unix_sockets: bool,
    ) -> Result<(), EnforcerError> {
        let flags = if allow_unix_sockets {
            managed::ALLOW_UNIX_SOCKETS
        } else {
            0
        };
        Ok(self.managed.insert(&cgroup.as_u64(), &flags, 0)?)
    }

    /// Stops managing `cgroup`. Its processes are treated like any other process again.
    ///
    /// # Errors
    ///
    /// Fails if the cgroup was not managed or the map cannot be written.
    pub fn unmanage(&mut self, cgroup: CgroupId) -> Result<(), EnforcerError> {
        Ok(self.managed.remove(&cgroup.as_u64())?)
    }

    /// Lets processes in `cgroup` use `rights` on every path that starts with `pattern`.
    ///
    /// `pattern` is raw bytes, compared with the start of the path the kernel resolved, which is
    /// always absolute, free of symbolic links, and ends in a NUL byte. The caller decides what a
    /// pattern means by how it ends:
    ///
    /// * `"/etc/hosts\0"` matches that one file,
    /// * `"/work/"` matches everything inside `/work`, and `"/work\0"` the directory itself.
    ///
    /// If several patterns match a path, the longest decides alone. Granting the same pattern
    /// again replaces the earlier entry. `capability_id` is reported back in events.
    ///
    /// # Errors
    ///
    /// Fails if the pattern is empty or longer than the map's key, or if the map is full.
    pub fn grant_path(
        &mut self,
        cgroup: CgroupId,
        pattern: &[u8],
        rights: u8,
        capability_id: u64,
    ) -> Result<(), EnforcerError> {
        let key = path_key(cgroup, pattern)?;
        let value = CapEntry::new(capability_id, rights).to_bytes();
        Ok(self.path_caps.insert(&key, &value, 0)?)
    }

    /// Withdraws what [`grant_path`](Self::grant_path) granted for exactly this `pattern`.
    ///
    /// The next operation of a running process is already judged without it. Files the process
    /// has open stay open.
    ///
    /// # Errors
    ///
    /// Fails if there is no entry for this cgroup and pattern.
    pub fn revoke_path(&mut self, cgroup: CgroupId, pattern: &[u8]) -> Result<(), EnforcerError> {
        Ok(self.path_caps.remove(&path_key(cgroup, pattern)?)?)
    }

    /// Lets processes in `cgroup` connect to `addr`, on `port` or, with `None`, on any port.
    ///
    /// Granting the same endpoint again replaces the earlier entry. `capability_id` is reported
    /// back in events.
    ///
    /// # Errors
    ///
    /// Fails if `port` is zero, which the map uses for "any port", or if the map is full.
    pub fn grant_net(
        &mut self,
        cgroup: CgroupId,
        addr: Ipv4Addr,
        port: Option<u16>,
        capability_id: u64,
    ) -> Result<(), EnforcerError> {
        let key = net_key(cgroup, addr, port)?;
        let value = CapEntry::new(capability_id, rights::CONNECT).to_bytes();
        Ok(self.net_caps.insert(&key, &value, 0)?)
    }

    /// Withdraws what [`grant_net`](Self::grant_net) granted for exactly this endpoint.
    ///
    /// Connections that exist stay up; the next `connect` is judged without the entry.
    ///
    /// # Errors
    ///
    /// Fails if there is no entry for this cgroup and endpoint.
    pub fn revoke_net(
        &mut self,
        cgroup: CgroupId,
        addr: Ipv4Addr,
        port: Option<u16>,
    ) -> Result<(), EnforcerError> {
        Ok(self.net_caps.remove(&net_key(cgroup, addr, port)?)?)
    }

    /// Takes the oldest unread event out of the ring buffer, if there is one.
    ///
    /// Never blocks. An event is in the buffer before the system call that caused it returns, so
    /// once a process has exited, everything it did can be read.
    ///
    /// # Errors
    ///
    /// Fails if a record in the buffer does not decode. The record is consumed either way.
    pub fn next_event(&mut self) -> Result<Option<KernelEvent>, EnforcerError> {
        self.events
            .next()
            .map(|record| KernelEvent::decode(&record))
            .transpose()
    }
}

impl LoadedPrograms {
    /// How many reports the programs could not put into the event buffer since they were
    /// loaded, because it was full. Each of those decisions was carried out; only its record
    /// is missing.
    ///
    /// A lower bound that is almost always exact: the programs count per CPU without a lock.
    ///
    /// # Errors
    ///
    /// Fails if the count cannot be read.
    pub fn lost_reports(&self) -> Result<u64, EnforcerError> {
        let per_cpu = self.lost.get(&0, 0)?;
        Ok(per_cpu.iter().fold(0, |sum, lost| sum.wrapping_add(*lost)))
    }
}

impl std::fmt::Debug for LoadedPrograms {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadedPrograms")
            .field("hooks", &Hook::ALL.map(Hook::name))
            .finish_non_exhaustive()
    }
}

/// Builds the `PATH_CAPS` key for `pattern` in `cgroup`.
fn path_key(cgroup: CgroupId, pattern: &[u8]) -> Result<lpm_trie::Key<PathKey>, EnforcerError> {
    if pattern.is_empty() || pattern.len() > PATH_KEY_LEN {
        return Err(EnforcerError::PatternLength {
            len: pattern.len(),
            max: PATH_KEY_LEN,
        });
    }
    let mut data = [0; PATH_CAP_KEY_LEN];
    let (id, path) = data.split_at_mut(size_of::<u64>());
    // Native byte order, like the kernel side: both run on the same machine.
    id.copy_from_slice(&cgroup.as_u64().to_ne_bytes());
    path[..pattern.len()].copy_from_slice(pattern);
    // The length was checked above, so it fits a `u32` with room to spare.
    let prefix_bits = path_key_prefix_bits(u32::try_from(pattern.len()).unwrap_or(u32::MAX));
    Ok(lpm_trie::Key::new(prefix_bits, data))
}

/// Builds the `NET_CAPS` key for an endpoint in `cgroup`.
fn net_key(
    cgroup: CgroupId,
    addr: Ipv4Addr,
    port: Option<u16>,
) -> Result<NetKeyBytes, EnforcerError> {
    if port == Some(NetKey::ANY_PORT) {
        return Err(EnforcerError::PortZero);
    }
    let port = port.unwrap_or(NetKey::ANY_PORT);
    Ok(NetKey::new(cgroup.as_u64(), addr.octets(), port).to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_zero_cannot_be_granted_because_it_means_any_port() {
        let cgroup = CgroupId::new(1);
        let addr = Ipv4Addr::LOCALHOST;
        assert!(matches!(
            net_key(cgroup, addr, Some(0)),
            Err(EnforcerError::PortZero)
        ));
        let any = net_key(cgroup, addr, None).unwrap();
        let https = net_key(cgroup, addr, Some(443)).unwrap();
        assert_ne!(any, https);
        assert_eq!(any, NetKey::new(1, [127, 0, 0, 1], 0).to_bytes());
    }

    #[test]
    fn key_holds_the_cgroup_id_then_the_pattern() {
        let key = path_key(CgroupId::new(0x1122), b"/work/").unwrap();
        assert_eq!(key.prefix_len(), 64 + 6 * 8);
        let data = key.data();
        assert_eq!(data[..8], 0x1122_u64.to_ne_bytes());
        assert_eq!(&data[8..14], b"/work/");
        assert!(data[14..].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn the_longest_pattern_fills_the_key_exactly() {
        let key = path_key(CgroupId::new(1), &[b'x'; PATH_KEY_LEN]).unwrap();
        assert_eq!(key.prefix_len(), 2048);
    }

    #[test]
    fn empty_and_oversized_patterns_are_rejected() {
        for pattern in [&[][..], &[b'x'; PATH_KEY_LEN + 1][..]] {
            let result = path_key(CgroupId::new(1), pattern);
            assert!(matches!(result, Err(EnforcerError::PatternLength { .. })));
        }
    }
}
