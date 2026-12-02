//! The link between the harness and the kernel.
//!
//! This crate loads the eBPF programs from `tessera-ebpf`, tells them which cgroups to watch, and
//! reads the events they report. It knows nothing about models, tools or the agent loop, and it
//! must stay that way: everything above it reaches the kernel only through this crate.

mod cgroup;
mod error;
mod event;
mod loader;
mod offsets;

pub use tessera_common::{Hook, Verdict, rights};

pub use crate::{
    cgroup::{Cgroup, CgroupId},
    error::EnforcerError,
    event::{KernelEvent, Peer},
    loader::{LoadedPrograms, Mode},
    offsets::KernelOffsets,
};
