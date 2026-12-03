//! Turning capabilities into what the kernel side stores. The result for a holder depends only
//! on what it holds, so the caller can compile again after a change and write the difference.

use std::{collections::BTreeMap, net::Ipv4Addr};

use crate::{Capability, CapabilityId, Resource, Rights};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathEntry {
    /// The rights on every path the pattern is the longest match for.
    pub rights: Rights,
    /// The capability the pattern comes from; the lowest id if several name the same pattern.
    /// Reported in events. Some of the rights may come from broader capabilities.
    pub capability: CapabilityId,
}

/// The kernel lets the longest matching pattern decide alone, but authority adds up: so each
/// entry carries the rights of every capability that covers all of the entry's pattern.
pub fn path_entries<'a>(
    capabilities: impl IntoIterator<Item = &'a Capability>,
) -> BTreeMap<Vec<u8>, PathEntry> {
    let mut held: Vec<(&Capability, Vec<Vec<u8>>)> = capabilities
        .into_iter()
        .map(|capability| (capability, capability.resource.path_patterns()))
        .collect();
    // Oldest first, so that the first capability to name a pattern is the one with the lowest id.
    held.sort_by_key(|(capability, _)| capability.id);

    let mut entries = BTreeMap::new();
    for (capability, patterns) in &held {
        for pattern in patterns {
            entries.entry(pattern.clone()).or_insert(PathEntry {
                rights: Rights::NONE,
                capability: capability.id,
            });
        }
    }
    for (pattern, entry) in &mut entries {
        for (capability, patterns) in &held {
            if patterns.iter().any(|broader| pattern.starts_with(broader)) {
                entry.rights = entry.rights | capability.rights;
            }
        }
    }
    entries
}

/// Keyed by address and port (`None` for any port); the lowest id if several name an endpoint.
/// The kernel looks up the exact endpoint, then the address with any port: no merging needed.
pub fn net_entries<'a>(
    capabilities: impl IntoIterator<Item = &'a Capability>,
) -> BTreeMap<(Ipv4Addr, Option<u16>), CapabilityId> {
    let mut entries = BTreeMap::new();
    for capability in capabilities {
        if let Resource::Net { addr, port } = capability.resource {
            let id = entries.entry((addr, port)).or_insert(capability.id);
            *id = capability.id.min(*id);
        }
    }
    entries
}
