//! A capability, and the names for who holds it.

use std::fmt;

use crate::{Access, Resource, Rights};

/// Identifies a capability for as long as the store that made it lives. Never reused.
///
/// Zero is never issued: the kernel side uses it for "no capability".
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CapabilityId(u64);

impl CapabilityId {
    /// Wraps a raw id, for example one the kernel reported in an event.
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

    /// The raw id, as stored in the eBPF maps.
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for CapabilityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{}", self.0)
    }
}

/// Identifies one tool call within a session.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ToolCallId(u64);

impl ToolCallId {
    /// Wraps a raw call number.
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// The raw call number.
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for ToolCallId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Who holds a capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Holder {
    /// The session: what the user has granted the agent as a whole.
    Session,
    /// One tool call: what the processes of that call may do. On the kernel side this is the
    /// call's cgroup.
    Call(ToolCallId),
}

impl fmt::Display for Holder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Session => f.write_str("session"),
            Self::Call(call) => write!(f, "call {call}"),
        }
    }
}

/// The statement that `holder` has `rights` on `resource`.
///
/// Only a [`CapabilityStore`](crate::CapabilityStore) makes these.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Capability {
    /// Its id.
    pub id: CapabilityId,
    /// The capability it was attenuated from, or `None` if it was minted.
    pub parent: Option<CapabilityId>,
    /// Who holds it.
    pub holder: Holder,
    /// What it is about.
    pub resource: Resource,
    /// What it permits on that resource.
    pub rights: Rights,
}

impl Capability {
    /// Whether this capability alone permits `access`.
    pub fn allows(&self, access: &Access<'_>) -> bool {
        self.resource.is_target_of(access) && self.rights.contains(access.rights())
    }
}
