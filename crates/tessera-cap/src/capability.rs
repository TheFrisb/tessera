//! A capability, and the names for who holds it.

use std::fmt;

use crate::{Access, Resource, Rights};

/// Never reused while its store lives. Zero is never issued: the kernel side uses it for "no
/// capability".
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CapabilityId(u64);

impl CapabilityId {
    pub const fn from_raw(raw: u64) -> Self {
        Self(raw)
    }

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
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl fmt::Display for ToolCallId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Holder {
    /// What the user has granted the agent as a whole.
    Session,
    /// On the kernel side this is the call's cgroup.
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

/// Only a `CapabilityStore` makes these.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Capability {
    pub id: CapabilityId,
    /// `None` if it was minted, not attenuated.
    pub parent: Option<CapabilityId>,
    pub holder: Holder,
    pub resource: Resource,
    pub rights: Rights,
}

impl Capability {
    /// Whether this capability alone permits `access`.
    pub fn allows(&self, access: &Access<'_>) -> bool {
        self.resource.is_target_of(access) && self.rights.contains(access.rights())
    }
}
