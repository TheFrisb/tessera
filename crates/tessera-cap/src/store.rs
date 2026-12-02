//! The store: every capability that exists, and the only operations that change the set.

use std::collections::{BTreeMap, BTreeSet};

use crate::{Access, CapError, Capability, CapabilityId, Holder, Resource, Rights};

/// What the kernel side stores for one path pattern of one holder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathEntry {
    /// The rights the holder has on every path the pattern is the longest match for.
    pub rights: Rights,
    /// The capability the pattern comes from; the lowest id if several name the same pattern.
    /// Reported in events. Some of the rights may come from broader capabilities.
    pub capability: CapabilityId,
}

/// Every capability that currently exists.
#[derive(Debug, Default)]
pub struct CapabilityStore {
    /// The id given out last. Ids only grow, so a capability always has a higher id than the one
    /// it was derived from.
    last_id: u64,
    capabilities: BTreeMap<CapabilityId, Capability>,
}

impl CapabilityStore {
    /// Creates an empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a capability from nothing.
    ///
    /// This is where authority enters the system, so only code that acts for the user may call
    /// it: the policy file loader and the `/grant` command.
    ///
    /// # Errors
    ///
    /// Fails if `rights` is empty or contains a right that does not apply to the resource.
    pub fn mint(
        &mut self,
        holder: Holder,
        resource: Resource,
        rights: Rights,
    ) -> Result<CapabilityId, CapError> {
        check_rights(&resource, rights)?;
        Ok(self.insert(None, holder, resource, rights))
    }

    /// Derives a capability from `parent` for `holder`.
    ///
    /// The new capability is at most as strong as its parent: its resource lies inside the
    /// parent's and its rights are a subset. It lives only as long as the parent does.
    ///
    /// # Errors
    ///
    /// Fails if `parent` does not exist, if `resource` is not inside the parent's resource, or if
    /// `rights` is empty or contains a right the parent lacks.
    pub fn attenuate(
        &mut self,
        parent: CapabilityId,
        holder: Holder,
        resource: Resource,
        rights: Rights,
    ) -> Result<CapabilityId, CapError> {
        let held = self
            .capabilities
            .get(&parent)
            .ok_or(CapError::Unknown(parent))?;
        check_rights(&resource, rights)?;
        if !held.resource.covers(&resource) {
            return Err(CapError::OutsideParent { parent });
        }
        if !held.rights.contains(rights) {
            return Err(CapError::RightsExceedParent { parent, rights });
        }
        Ok(self.insert(Some(parent), holder, resource, rights))
    }

    /// Removes a capability and everything derived from it, at any distance.
    ///
    /// Returns what was removed, oldest first, so that the caller can tell which holders lost
    /// something and bring the kernel side up to date.
    ///
    /// # Errors
    ///
    /// Fails if no capability with this id exists.
    pub fn revoke(&mut self, id: CapabilityId) -> Result<Vec<Capability>, CapError> {
        if !self.capabilities.contains_key(&id) {
            return Err(CapError::Unknown(id));
        }
        // A child always has a higher id than its parent, so one pass in id order finds every
        // descendant: by the time a capability is looked at, its parent has been decided.
        let mut doomed = BTreeSet::from([id]);
        for capability in self.capabilities.values() {
            if capability
                .parent
                .is_some_and(|parent| doomed.contains(&parent))
            {
                doomed.insert(capability.id);
            }
        }
        Ok(doomed
            .iter()
            .filter_map(|id| self.capabilities.remove(id))
            .collect())
    }

    /// Looks up a capability.
    pub fn get(&self, id: CapabilityId) -> Option<&Capability> {
        self.capabilities.get(&id)
    }

    /// Every capability, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = &Capability> {
        self.capabilities.values()
    }

    /// The capabilities `holder` has, oldest first.
    pub fn held_by(&self, holder: Holder) -> impl Iterator<Item = &Capability> {
        self.iter()
            .filter(move |capability| capability.holder == holder)
    }

    /// Whether `holder` may perform `access`.
    ///
    /// The rights of all capabilities of the holder that cover the target are added up, and the
    /// access is permitted if they include every right it needs. This is the same answer the
    /// kernel side gives from the entries of [`path_entries`](Self::path_entries).
    pub fn check(&self, holder: Holder, access: &Access<'_>) -> bool {
        let held = self
            .held_by(holder)
            .filter(|capability| capability.resource.is_target_of(access))
            .fold(Rights::NONE, |held, capability| held | capability.rights);
        held.contains(access.rights())
    }

    /// Compiles the file capabilities of `holder` into the entries the kernel side matches.
    ///
    /// The result maps each byte pattern to what the kernel stores for it. It depends on nothing
    /// but the capabilities `holder` has right now, so the caller can compute it again after any
    /// change and write the difference.
    ///
    /// The kernel finds the entry with the longest pattern that matches a path and lets that
    /// entry decide alone. Authority, however, adds up: a holder with read access to `/work` and
    /// write access to `/work/out` may read and write `/work/out`. So each entry carries the
    /// rights of every capability that covers all of the entry's pattern, not just those of the
    /// capability the pattern comes from. All patterns matching one path are prefixes of each
    /// other, so the longest one has collected the rights of all of them.
    pub fn path_entries(&self, holder: Holder) -> BTreeMap<Vec<u8>, PathEntry> {
        let held: Vec<(&Capability, Vec<Vec<u8>>)> = self
            .held_by(holder)
            .map(|capability| (capability, capability.resource.path_patterns()))
            .collect();

        let mut entries = BTreeMap::new();
        for (capability, patterns) in &held {
            for pattern in patterns {
                // Oldest first, so the first capability to name a pattern has the lowest id.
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

    fn insert(
        &mut self,
        parent: Option<CapabilityId>,
        holder: Holder,
        resource: Resource,
        rights: Rights,
    ) -> CapabilityId {
        self.last_id += 1;
        let id = CapabilityId::from_raw(self.last_id);
        self.capabilities.insert(
            id,
            Capability {
                id,
                parent,
                holder,
                resource,
                rights,
            },
        );
        id
    }
}

/// Rejects rights that are empty or make no sense for the resource.
fn check_rights(resource: &Resource, rights: Rights) -> Result<(), CapError> {
    if rights.is_empty() {
        return Err(CapError::NoRights);
    }
    if !resource.applicable_rights().contains(rights) {
        return Err(CapError::RightsDoNotApply { rights });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, path::Path};

    use super::*;
    use crate::{AbsPath, ToolCallId};

    const CALL: Holder = Holder::Call(ToolCallId::new(1));

    fn subtree(path: &str) -> Resource {
        Resource::subtree(AbsPath::new(path).unwrap())
    }

    fn exact(path: &str) -> Resource {
        Resource::exact(AbsPath::new(path).unwrap())
    }

    fn open(path: &str, rights: Rights) -> Access<'_> {
        Access::File {
            path: Path::new(path),
            rights,
        }
    }

    #[test]
    fn a_minted_capability_has_no_parent_and_a_non_zero_id() {
        let mut store = CapabilityStore::new();
        let id = store
            .mint(Holder::Session, subtree("/work"), Rights::READ)
            .unwrap();
        assert_ne!(id.as_u64(), 0);
        assert_eq!(store.get(id).unwrap().parent, None);
    }

    #[test]
    fn rights_must_be_present_and_fit_the_resource() {
        let mut store = CapabilityStore::new();
        let none = store.mint(Holder::Session, subtree("/work"), Rights::NONE);
        assert!(matches!(none, Err(CapError::NoRights)));
        let connect_to_file = store.mint(Holder::Session, subtree("/work"), Rights::CONNECT);
        assert!(matches!(
            connect_to_file,
            Err(CapError::RightsDoNotApply { .. })
        ));
        let endpoint = Resource::Net {
            addr: Ipv4Addr::LOCALHOST,
            port: None,
        };
        let read_endpoint = store.mint(Holder::Session, endpoint, Rights::READ);
        assert!(matches!(
            read_endpoint,
            Err(CapError::RightsDoNotApply { .. })
        ));
    }

    #[test]
    fn attenuation_narrows_resource_and_rights() {
        let mut store = CapabilityStore::new();
        let read_write = Rights::READ | Rights::WRITE;
        let session = store
            .mint(Holder::Session, subtree("/work"), read_write)
            .unwrap();

        let call = store
            .attenuate(session, CALL, exact("/work/a.txt"), Rights::READ)
            .unwrap();

        assert_eq!(store.get(call).unwrap().parent, Some(session));
        assert!(store.check(CALL, &open("/work/a.txt", Rights::READ)));
        assert!(!store.check(CALL, &open("/work/a.txt", Rights::WRITE)));
        assert!(!store.check(CALL, &open("/work/b.txt", Rights::READ)));
    }

    #[test]
    fn attenuation_cannot_widen() {
        let mut store = CapabilityStore::new();
        let session = store
            .mint(Holder::Session, subtree("/work"), Rights::READ)
            .unwrap();

        let outside = store.attenuate(session, CALL, exact("/etc/shadow"), Rights::READ);
        assert!(matches!(outside, Err(CapError::OutsideParent { .. })));
        let lookalike = store.attenuate(session, CALL, exact("/work-evil"), Rights::READ);
        assert!(matches!(lookalike, Err(CapError::OutsideParent { .. })));
        let more = store.attenuate(
            session,
            CALL,
            exact("/work/a"),
            Rights::READ | Rights::WRITE,
        );
        assert!(matches!(more, Err(CapError::RightsExceedParent { .. })));
        assert!(store.held_by(CALL).next().is_none());
    }

    #[test]
    fn revoking_parent_removes_derived_capabilities() {
        let mut store = CapabilityStore::new();
        let session = store
            .mint(Holder::Session, subtree("/work"), Rights::READ)
            .unwrap();
        let other = store
            .mint(Holder::Session, subtree("/usr"), Rights::READ)
            .unwrap();
        let child = store
            .attenuate(session, CALL, subtree("/work/a"), Rights::READ)
            .unwrap();
        let grandchild = store
            .attenuate(child, CALL, exact("/work/a/b"), Rights::READ)
            .unwrap();

        let removed = store.revoke(session).unwrap();

        let removed_ids: Vec<_> = removed.iter().map(|capability| capability.id).collect();
        assert_eq!(removed_ids, [session, child, grandchild]);
        assert!(!store.check(CALL, &open("/work/a/b", Rights::READ)));
        assert!(store.get(other).is_some());
        assert!(matches!(store.revoke(session), Err(CapError::Unknown(_))));
        assert!(matches!(
            store.attenuate(child, CALL, exact("/work/a/b"), Rights::READ),
            Err(CapError::Unknown(_))
        ));
    }

    #[test]
    fn subtree_and_exact_capabilities_compile_to_their_patterns() {
        let mut store = CapabilityStore::new();
        let work = store.mint(CALL, subtree("/work"), Rights::READ).unwrap();
        let hosts = store.mint(CALL, exact("/etc/hosts"), Rights::READ).unwrap();

        let entries = store.path_entries(CALL);

        let expected = BTreeMap::from([
            (
                b"/work/".to_vec(),
                PathEntry {
                    rights: Rights::READ,
                    capability: work,
                },
            ),
            (
                b"/work\0".to_vec(),
                PathEntry {
                    rights: Rights::READ,
                    capability: work,
                },
            ),
            (
                b"/etc/hosts\0".to_vec(),
                PathEntry {
                    rights: Rights::READ,
                    capability: hosts,
                },
            ),
        ]);
        assert_eq!(entries, expected);
    }

    /// The kernel lets the longest pattern decide alone. If an entry carried only the rights of
    /// its own capability, write access to one file would silently take away the read access the
    /// holder has to the whole directory.
    #[test]
    fn a_narrower_entry_also_carries_the_rights_of_broader_capabilities() {
        let mut store = CapabilityStore::new();
        store.mint(CALL, subtree("/work"), Rights::READ).unwrap();
        let out = store.mint(CALL, exact("/work/out"), Rights::WRITE).unwrap();

        let entries = store.path_entries(CALL);

        assert_eq!(
            entries[&b"/work/out\0".to_vec()],
            PathEntry {
                rights: Rights::READ | Rights::WRITE,
                capability: out
            }
        );
        assert_eq!(entries[&b"/work/".to_vec()].rights, Rights::READ);
        assert!(store.check(CALL, &open("/work/out", Rights::READ | Rights::WRITE)));
        assert!(!store.check(CALL, &open("/work/other", Rights::WRITE)));
    }

    #[test]
    fn capabilities_on_the_same_pattern_add_up() {
        let mut store = CapabilityStore::new();
        let first = store.mint(CALL, exact("/work/a"), Rights::READ).unwrap();
        store.mint(CALL, exact("/work/a"), Rights::WRITE).unwrap();

        let entries = store.path_entries(CALL);

        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[&b"/work/a\0".to_vec()],
            PathEntry {
                rights: Rights::READ | Rights::WRITE,
                capability: first
            }
        );
    }

    #[test]
    fn network_capabilities_are_checked_by_address_and_port() {
        let mut store = CapabilityStore::new();
        let addr = Ipv4Addr::new(192, 0, 2, 1);
        store
            .mint(
                CALL,
                Resource::Net {
                    addr,
                    port: Some(443),
                },
                Rights::CONNECT,
            )
            .unwrap();

        assert!(store.check(CALL, &Access::Connect { addr, port: 443 }));
        assert!(!store.check(CALL, &Access::Connect { addr, port: 80 }));
        assert!(!store.check(
            CALL,
            &Access::Connect {
                addr: Ipv4Addr::LOCALHOST,
                port: 443
            }
        ));
        assert!(!store.check(Holder::Session, &Access::Connect { addr, port: 443 }));
        // Network capabilities have no path patterns.
        assert!(store.path_entries(CALL).is_empty());
    }
}
