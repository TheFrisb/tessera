//! The capability model: who may do what to which resource. Pure by design (no I/O, no kernel,
//! not async), so that every rule in it can be tested without privileges.

mod capability;
mod compile;
mod error;
mod path;
mod policy;
mod resource;
mod rights;
mod store;

pub use self::{
    capability::{Capability, CapabilityId, Holder, ToolCallId},
    compile::{PathEntry, net_entries, path_entries},
    error::CapError,
    path::{AbsPath, PathScope},
    policy::{Grant, Policy, parse_host},
    resource::{Access, Resource},
    rights::Rights,
    store::CapabilityStore,
};
