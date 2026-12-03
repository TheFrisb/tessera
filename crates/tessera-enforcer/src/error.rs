//! The error type of this crate.

use std::{io, path::PathBuf};

use tessera_cap::ToolCallId;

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

    /// The kernel did not list the programs it holds.
    #[error("failed to list the loaded BPF programs")]
    Programs(#[source] aya::programs::ProgramError),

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

    /// The kernel does not call BPF programs on its security hooks. Programs would load and
    /// attach without any error and then never run, so this is checked before loading.
    #[error(
        "the BPF security module is not active: `bpf` is missing from {}; add `lsm=...,bpf` to \
         the kernel command line",
        path.display()
    )]
    LsmNotActive {
        /// The file that lists the active security modules.
        path: PathBuf,
    },

    /// A call was begun twice.
    #[error("tool call {0} already has a sandbox")]
    CallExists(ToolCallId),

    /// A call was updated or ended that has no sandbox, or no longer has one.
    #[error("tool call {0} has no sandbox")]
    UnknownCall(ToolCallId),

    /// A command could not be prepared for running in a sandbox.
    #[error("failed to prepare a sandboxed command")]
    Command(#[source] io::Error),

    /// Landlock could not be used: the kernel does not offer it, or refused a rule.
    #[error("Landlock: {0}")]
    Landlock(String),

    /// The enforcer cannot change what a call that is running may do. Landlock is like that:
    /// a process can only restrict itself further.
    #[error(
        "what tool call {0} may do was fixed when it started: this enforcer cannot change it \
         while the call runs"
    )]
    RunningCallIsFixed(ToolCallId),

    /// A network grant named port zero, which stands for "any port" on the kernel side.
    #[error("port 0 cannot be granted")]
    PortZero,

    /// A record in the event ring buffer did not have the expected shape.
    #[error("malformed kernel event: {0}")]
    MalformedEvent(&'static str),
}
