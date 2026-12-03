use std::{io, path::PathBuf};

use tessera_cap::ToolCallId;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum EnforcerError {
    #[error("failed to read kernel type information from {path}")]
    Btf {
        path: PathBuf,
        #[source]
        source: btf_rs::Error,
    },

    #[error("kernel type information has no usable field `{field}` in `struct {structure}`")]
    MissingField {
        structure: &'static str,
        field: &'static str,
    },

    #[error("failed to load the eBPF object")]
    Load(#[from] aya::EbpfError),

    #[error("failed to load kernel type information for attaching")]
    AttachBtf(#[from] aya::BtfError),

    /// A build problem.
    #[error("the eBPF object has no program `{0}`")]
    MissingProgram(&'static str),

    /// A build problem.
    #[error("the eBPF object has no map `{0}`")]
    MissingMap(&'static str),

    #[error("failed to load or attach the program `{name}`")]
    Program {
        name: &'static str,
        #[source]
        source: aya::programs::ProgramError,
    },

    #[error("failed to list the loaded BPF programs")]
    Programs(#[source] aya::programs::ProgramError),

    #[error("eBPF map operation failed")]
    Map(#[from] aya::maps::MapError),

    #[error("cgroup operation failed on {path}")]
    Cgroup {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("path pattern of {len} bytes cannot be stored: it must have 1 to {max} bytes")]
    PatternLength { len: usize, max: usize },

    /// Without it programs load and attach without error and never run: checked before loading.
    #[error(
        "the BPF security module is not active: `bpf` is missing from {}; add `lsm=...,bpf` to \
         the kernel command line",
        path.display()
    )]
    LsmNotActive { path: PathBuf },

    #[error("tool call {0} already has a sandbox")]
    CallExists(ToolCallId),

    #[error("tool call {0} has no sandbox")]
    UnknownCall(ToolCallId),

    #[error("failed to prepare a sandboxed command")]
    Command(#[source] io::Error),

    #[error("Landlock: {0}")]
    Landlock(String),

    /// Landlock is like that: a process can only restrict itself further.
    #[error(
        "what tool call {0} may do was fixed when it started: this enforcer cannot change it \
         while the call runs"
    )]
    RunningCallIsFixed(ToolCallId),

    /// Port zero stands for any port on the kernel side.
    #[error("port 0 cannot be granted")]
    PortZero,

    #[error("malformed kernel event: {0}")]
    MalformedEvent(&'static str),
}
