//! The link between the harness and the kernel.
//!
//! The harness sees the [`Enforcer`] trait: begin a tool call with its capabilities, get a
//! [`Sandbox`] to start processes in, update the capabilities while it runs, end it. Behind the
//! trait, [`EbpfEnforcer`] loads the eBPF programs from `tessera-ebpf`, gives every call a cgroup,
//! writes the call's capabilities into the kernel maps and reads the decisions the programs
//! report; [`NoEnforcer`] does nothing, as the baseline; [`CgroupEnforcer`] gives every call a
//! cgroup and does nothing else, as the baseline of the benchmarks; [`LandlockEnforcer`] confines
//! a call with the kernel's own sandbox, as the comparison.
//!
//! This crate knows nothing about models, tools or the agent loop, and it must stay that way:
//! everything above it reaches the kernel only through this crate.

mod cgroup;
mod cgroups;
mod ebpf;
mod enforcer;
mod error;
mod event;
mod landlock;
mod loader;
mod none;
mod offsets;
mod prerequisites;
mod programs;
mod sandbox;
mod sys;

pub use tessera_common::{Hook, Verdict, rights};

pub use crate::{
    cgroup::{Cgroup, CgroupId},
    cgroups::CgroupEnforcer,
    ebpf::{EbpfConfig, EbpfEnforcer},
    enforcer::{CallEvent, Enforcer, Reports},
    error::EnforcerError,
    event::{KernelEvent, Peer},
    landlock::LandlockEnforcer,
    loader::{LoadedPrograms, Mode},
    none::NoEnforcer,
    offsets::KernelOffsets,
    prerequisites::{Check, Status, prerequisites},
    programs::{LsmProgram, lsm_programs},
    sandbox::{Sandbox, User},
};
