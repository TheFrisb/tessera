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

static EBPF_OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/tessera-ebpf"));

/// Cgroup id, then path pattern, zero-padded.
type PathKey = [u8; PATH_CAP_KEY_LEN];

/// Plain bytes: writing the shared `#[repr(C)]` types through their byte encoding keeps this
/// crate free of `unsafe`.
type NetKeyBytes = [u8; size_of::<NetKey>()];

type CapEntryBytes = [u8; size_of::<CapEntry>()];

/// What the kernel side does with an operation no capability covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Report it and let it proceed. The state the programs start in.
    Audit,
    Enforce,
}

/// Nothing is pinned: when this is dropped or the process dies, the kernel detaches the programs
/// and frees the maps, so a crashed harness never leaves the machine enforcing.
pub struct LoadedPrograms {
    /// Never read, but must stay alive: it owns the programs and their attachments.
    _ebpf: Ebpf,
    managed: HashMap<MapData, u64, u8>,
    path_caps: lpm_trie::LpmTrie<MapData, PathKey, CapEntryBytes>,
    net_caps: HashMap<MapData, NetKeyBytes, CapEntryBytes>,
    settings: Array<MapData, u32>,
    events: RingBuf<MapData>,
    lost: PerCpuArray<MapData, u64>,
}

impl LoadedPrograms {
    /// The programs start in [`Mode::Audit`] with no managed cgroup: loading alone changes nothing.
    pub fn load(offsets: &KernelOffsets) -> Result<Self, EnforcerError> {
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

    /// Takes effect for the next operation of every managed process.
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

    /// A managed cgroup starts with no capabilities: in `Mode::Enforce` its processes can open
    /// nothing. Grant first, then manage, or manage before any process has joined.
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

    pub fn unmanage(&mut self, cgroup: CgroupId) -> Result<(), EnforcerError> {
        Ok(self.managed.remove(&cgroup.as_u64())?)
    }

    /// `pattern` is raw bytes, compared with the start of the resolved path, which ends in a NUL:
    /// `"/work/"` is everything inside, `"/work\0"` the directory. The longest match decides.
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

    /// The next operation is judged without it. Files the process has open stay open.
    pub fn revoke_path(&mut self, cgroup: CgroupId, pattern: &[u8]) -> Result<(), EnforcerError> {
        Ok(self.path_caps.remove(&path_key(cgroup, pattern)?)?)
    }

    /// With `None`, any port. Port zero is refused: the map uses it for any port.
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

    /// Connections that exist stay up; the next `connect` is judged without the entry.
    pub fn revoke_net(
        &mut self,
        cgroup: CgroupId,
        addr: Ipv4Addr,
        port: Option<u16>,
    ) -> Result<(), EnforcerError> {
        Ok(self.net_caps.remove(&net_key(cgroup, addr, port)?)?)
    }

    /// Never blocks. An event is in the buffer before the system call that caused it returns. A
    /// record that does not decode is consumed all the same.
    pub fn next_event(&mut self) -> Result<Option<KernelEvent>, EnforcerError> {
        self.events
            .next()
            .map(|record| KernelEvent::decode(&record))
            .transpose()
    }
}

impl LoadedPrograms {
    /// Reports that did not fit the event buffer; each decision was still carried out. A lower
    /// bound that is almost always exact: the programs count per CPU without a lock.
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
