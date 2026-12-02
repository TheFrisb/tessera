//! Turning capabilities into what the kernel side stores.
//!
//! Both functions take any set of capabilities and look at nothing else, so the result for a
//! holder depends only on what that holder has. The caller can compile again after every change
//! and write the difference.

use std::{collections::BTreeMap, net::Ipv4Addr};

use crate::{Capability, CapabilityId, Resource, Rights};

/// What the kernel side stores for one path pattern of one holder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathEntry {
    /// The rights the holder has on every path the pattern is the longest match for.
    pub rights: Rights,
    /// The capability the pattern comes from; the lowest id if several name the same pattern.
    /// Reported in events. Some of the rights may come from broader capabilities.
    pub capability: CapabilityId,
}

/// Compiles the file capabilities among `capabilities` into the entries the kernel side matches.
///
/// The result maps each byte pattern to what the kernel stores for it. Capabilities on other
/// kinds of resources are skipped.
///
/// The kernel finds the entry with the longest pattern that matches a path and lets that entry
/// decide alone. Authority, however, adds up: a holder with read access to `/work` and write
/// access to `/work/out` may read and write `/work/out`. So each entry carries the rights of
/// every capability that covers all of the entry's pattern, not just those of the capability the
/// pattern comes from. All patterns matching one path are prefixes of each other, so the longest
/// one has collected the rights of all of them.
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

/// Compiles the network capabilities among `capabilities` into the endpoints the kernel side
/// looks up.
///
/// The result maps each endpoint (an address with a port, or with `None` for any port) to the
/// capability it comes from; the lowest id if several name the same endpoint. Capabilities on
/// other kinds of resources are skipped. The kernel looks for the exact endpoint first and for
/// the address with any port second, so the entries need no merging.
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
