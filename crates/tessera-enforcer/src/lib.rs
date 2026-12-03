//! The link between the harness and the kernel: the `Enforcer` trait and its implementations.
//! This crate knows nothing about models, tools or the agent loop, and must stay that way.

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
