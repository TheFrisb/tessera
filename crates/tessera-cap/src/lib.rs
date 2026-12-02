//! The capability model: who may do what to which resource.
//!
//! A [`Capability`] says that a [`Holder`] has some [`Rights`] on a [`Resource`]. The
//! [`CapabilityStore`] is the only place capabilities are made, and it offers exactly three ways
//! to change what exists:
//!
//! * [`mint`](CapabilityStore::mint) creates authority from nothing. Only code acting for the user
//!   calls it.
//! * [`attenuate`](CapabilityStore::attenuate) derives a capability from an existing one. The
//!   result never grants more than its parent.
//! * [`revoke`](CapabilityStore::revoke) removes a capability together with everything derived from
//!   it.
//!
//! Authority only adds up. What a holder may do is the union of what its capabilities grant; there
//! is no capability that takes something away.
//!
//! A [`Policy`] is the file the user writes: a list of grants to mint when a session starts.
//!
//! This crate is pure: it does no I/O, knows no kernel, and is not async, so every rule in it can
//! be tested without privileges. It must stay that way. It depends on `tessera-common` only for
//! the numeric values of the rights and the size limit of a path pattern, which the kernel side
//! shares.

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
