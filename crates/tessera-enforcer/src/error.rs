//! The error type of this crate.

use std::{io, path::PathBuf};

/// Everything that can go wrong between the harness and the kernel.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EnforcerError {
    /// The kernel's type information could not be read or parsed.
    #[error("failed to read kernel type information from {path}")]
    Btf {
        /// The BTF file that was being read.
        path: PathBuf,
        /// What the parser reported.
        #[source]
        source: btf_rs::Error,
    },

    /// The running kernel has no such field. The programs cannot work on this kernel.
    #[error("kernel type information has no usable field `{field}` in `struct {structure}`")]
    MissingField {
        /// Name of the kernel structure.
        structure: &'static str,
        /// Name of the field that was looked for.
        field: &'static str,
    },

    /// The eBPF object could not be parsed, or its maps could not be created.
    #[error("failed to load the eBPF object")]
    Load(#[from] aya::EbpfError),

    /// The kernel's type information could not be loaded for attaching a program.
    #[error("failed to load kernel type information for attaching")]
    AttachBtf(#[from] aya::BtfError),

    /// The eBPF object does not contain a program it should. This is a build problem.
    #[error("the eBPF object has no program `{0}`")]
    MissingProgram(&'static str),

    /// The eBPF object does not contain a map it should. This is a build problem.
    #[error("the eBPF object has no map `{0}`")]
    MissingMap(&'static str),

    /// The verifier rejected a program, or attaching it failed.
    #[error("failed to load or attach the program `{name}`")]
    Program {
        /// Name of the program.
        name: &'static str,
        /// What the kernel reported, including the verifier log if there is one.
        #[source]
        source: aya::programs::ProgramError,
    },

    /// Reading or writing a map failed.
    #[error("eBPF map operation failed")]
    Map(#[from] aya::maps::MapError),

    /// A cgroup could not be created, inspected or removed.
    #[error("cgroup operation failed on {path}")]
    Cgroup {
        /// The cgroup directory.
        path: PathBuf,
        /// The underlying I/O error.
        #[source]
        source: io::Error,
    },

    /// A path pattern cannot be stored in the kernel's capability map.
    #[error("path pattern of {len} bytes cannot be stored: it must have 1 to {max} bytes")]
    PatternLength {
        /// Length of the rejected pattern.
        len: usize,
        /// Longest pattern the map takes.
        max: usize,
    },

    /// A network grant named port zero, which stands for "any port" on the kernel side.
    #[error("port 0 cannot be granted")]
    PortZero,

    /// A record in the event ring buffer did not have the expected shape.
    #[error("malformed kernel event: {0}")]
    MalformedEvent(&'static str),
}
