//! What the kernel says about the BPF programs it holds on LSM hooks, whoever loaded them.
//!
//! Two uses, both in the evaluation. A measurement of what this harness costs should say what
//! else sat on the same hooks. And the kernel can keep count of how often each program ran and
//! for how long (`kernel.bpf_stats_enabled`), which is a second opinion on the benchmarks.

use aya::programs::loaded_programs;

use crate::EnforcerError;

/// The kernel's number for the type of a program on an LSM hook (`BPF_PROG_TYPE_LSM`).
const LSM: u32 = 29;

/// One BPF program on an LSM hook.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LsmProgram {
    /// The kernel's id of the program, new with every load.
    pub id: u32,
    /// Its name, which the kernel cuts off after 15 bytes.
    pub name: String,
    /// How often it ran while the kernel was counting.
    pub run_count: u64,
    /// How long it ran in all while the kernel was counting, in nanoseconds.
    pub run_time_ns: u64,
}

/// Every BPF program on an LSM hook that the kernel holds now.
///
/// # Errors
///
/// Fails if the kernel does not let this process list programs: that needs root.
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
