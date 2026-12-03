//! What the kernel says about the BPF programs it holds on LSM hooks, whoever loaded them.

use aya::programs::loaded_programs;

use crate::EnforcerError;

/// `BPF_PROG_TYPE_LSM`.
const LSM: u32 = 29;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LsmProgram {
    /// New with every load.
    pub id: u32,
    /// The kernel cuts it off after 15 bytes.
    pub name: String,
    /// Counted only while the kernel keeps statistics (`kernel.bpf_stats_enabled`).
    pub run_count: u64,
    /// In nanoseconds, over the same time.
    pub run_time_ns: u64,
}

/// Listing programs needs root.
pub fn lsm_programs() -> Result<Vec<LsmProgram>, EnforcerError> {
    let mut programs = Vec::new();
    for info in loaded_programs() {
        let info = info.map_err(EnforcerError::Programs)?;
        if info.program_type() as u32 == LSM {
            programs.push(LsmProgram {
                id: info.id(),
                name: info.name_as_str().unwrap_or_default().to_owned(),
                run_count: info.run_count(),
                run_time_ns: u64::try_from(info.run_time().as_nanos()).unwrap_or(u64::MAX),
            });
        }
    }
    Ok(programs)
}
