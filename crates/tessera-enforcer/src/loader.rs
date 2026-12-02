//! Loading the eBPF programs into the kernel and talking to them through their maps.

use aya::{
    Btf, Ebpf, EbpfLoader,
    maps::{HashMap, MapData, RingBuf},
    programs::Lsm,
};

use crate::{CgroupId, EnforcerError, KernelEvent, KernelOffsets};

/// The eBPF object built from `tessera-ebpf` by this crate's build script.
static EBPF_OBJECT: &[u8] = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/tessera-ebpf"));

/// LSM hooks the object has a program for. Each program is named after its hook.
const HOOKS: [&str; 1] = ["file_open"];

/// The eBPF programs, loaded into the kernel and attached to their hooks.
///
/// Nothing is pinned. When this value is dropped, or the process dies for any reason, the kernel
/// detaches the programs and frees the maps. A crashed harness can therefore never leave the
/// machine in an enforcing state. The price is that enforcement ends with the harness.
pub struct LoadedPrograms {
    /// Owns the programs and their attachments. Never read, but must stay alive.
    _ebpf: Ebpf,
    managed: HashMap<MapData, u64, u8>,
    events: RingBuf<MapData>,
}

impl LoadedPrograms {
    /// Loads the programs, lets the kernel verify them, and attaches them to their hooks.
    ///
    /// From this point every managed cgroup is watched. No cgroup is managed until
    /// [`manage`](Self::manage) is called, so loading alone changes nothing for any process.
    ///
    /// # Errors
    ///
    /// Fails if the process lacks the privilege to load eBPF programs, if the kernel has no BPF
    /// LSM support, or if the verifier rejects a program. In the last case the error carries the
    /// verifier's log.
    pub fn load(offsets: &KernelOffsets) -> Result<Self, EnforcerError> {
        let mut ebpf = EbpfLoader::new()
            .override_global("FILE_F_PATH_OFFSET", &offsets.file_f_path, true)
            .override_global("FILE_F_FLAGS_OFFSET", &offsets.file_f_flags, true)
            .override_global("PATH_MNT_OFFSET", &offsets.path_mnt, true)
            .override_global("MOUNT_MNT_OFFSET", &offsets.mount_mnt, true)
            .override_global("MOUNT_MNT_NS_OFFSET", &offsets.mount_mnt_ns, true)
            .load(EBPF_OBJECT)?;

        let btf = Btf::from_sys_fs()?;
        for name in HOOKS {
            let program_error = |source| EnforcerError::Program { name, source };
            let program: &mut Lsm = ebpf
                .program_mut(name)
                .ok_or(EnforcerError::MissingProgram(name))?
                .try_into()
                .map_err(program_error)?;
            program.load(name, &btf).map_err(program_error)?;
            program.attach().map_err(program_error)?;
        }

        let managed = ebpf
            .take_map("MANAGED")
            .ok_or(EnforcerError::MissingMap("MANAGED"))?;
        let events = ebpf
            .take_map("EVENTS")
            .ok_or(EnforcerError::MissingMap("EVENTS"))?;
        Ok(Self {
            _ebpf: ebpf,
            managed: HashMap::try_from(managed)?,
            events: RingBuf::try_from(events)?,
        })
    }

    /// Starts watching every process in `cgroup`.
    ///
    /// # Errors
    ///
    /// Fails if the map of managed cgroups is full or cannot be written.
    pub fn manage(&mut self, cgroup: CgroupId) -> Result<(), EnforcerError> {
        Ok(self.managed.insert(&cgroup.as_u64(), &1, 0)?)
    }

    /// Stops watching `cgroup`. Its processes are treated like any other process again.
    ///
    /// # Errors
    ///
    /// Fails if the cgroup was not managed or the map cannot be written.
    pub fn unmanage(&mut self, cgroup: CgroupId) -> Result<(), EnforcerError> {
        Ok(self.managed.remove(&cgroup.as_u64())?)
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

impl std::fmt::Debug for LoadedPrograms {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadedPrograms")
            .field("hooks", &HOOKS)
            .finish_non_exhaustive()
    }
}
