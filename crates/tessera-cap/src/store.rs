//! The store: every capability that exists, and the only operations that change the set.

use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
};

use crate::{
    Access, CapError, Capability, CapabilityId, Holder, PathEntry, Resource, Rights,
    compile::{net_entries, path_entries},
};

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
    /// Fails if `rights` is empty or contains a right that does not apply to the resource, or if
    /// the resource is a network endpoint with port zero.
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
    /// `rights` is empty or contains a right the parent lacks. Also fails for what
    /// [`mint`](Self::mint) rejects.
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

    /// Removes every capability `holder` has, with everything derived from them. Used when a
    /// tool call ends. Returns what was removed, oldest first.
    pub fn revoke_holder(&mut self, holder: Holder) -> Vec<Capability> {
        let held: Vec<CapabilityId> = self
            .held_by(holder)
            .map(|capability| capability.id)
            .collect();
        let mut removed = Vec::new();
        for id in held {
            // One of the holder's capabilities may derive from another and be gone already.
            removed.extend(self.revoke(id).unwrap_or_default());
        }
        removed.sort_by_key(|capability| capability.id);
        removed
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

    /// The path entries the kernel side needs for `holder`. See [`path_entries`].
    pub fn path_entries(&self, holder: Holder) -> BTreeMap<Vec<u8>, PathEntry> {
        path_entries(self.held_by(holder))
    }

    /// The network endpoints the kernel side needs for `holder`. See [`net_entries`].
    pub fn net_entries(&self, holder: Holder) -> BTreeMap<(Ipv4Addr, Option<u16>), CapabilityId> {
        net_entries(self.held_by(holder))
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

/// Rejects rights that are empty or make no sense for the resource, and resources the kernel side
/// cannot represent.
fn check_rights(resource: &Resource, rights: Rights) -> Result<(), CapError> {
    if matches!(resource, Resource::Net { port: Some(0), .. }) {
        return Err(CapError::PortZero);
    }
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
    use std::path::Path;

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
    fn revoking_a_holder_removes_all_it_has_and_leaves_its_parents() {
        let mut store = CapabilityStore::new();
        let session = store
            .mint(Holder::Session, subtree("/work"), Rights::READ)
            .unwrap();
        let child = store
            .attenuate(session, CALL, subtree("/work/a"), Rights::READ)
            .unwrap();
        let grandchild = store
            .attenuate(child, CALL, exact("/work/a/b"), Rights::READ)
            .unwrap();

        let removed = store.revoke_holder(CALL);

        let removed_ids: Vec<_> = removed.iter().map(|capability| capability.id).collect();
        assert_eq!(removed_ids, [child, grandchild]);
        assert!(store.get(session).is_some());
        assert_eq!(store.revoke_holder(CALL), Vec::new());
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
        assert_eq!(store.path_entries(CALL), BTreeMap::new());
    }

    #[test]
    fn network_capabilities_compile_to_their_endpoints() {
        let mut store = CapabilityStore::new();
        let addr = Ipv4Addr::new(192, 0, 2, 1);
        let https = Resource::Net {
            addr,
            port: Some(443),
        };
        let first = store.mint(CALL, https.clone(), Rights::CONNECT).unwrap();
        store.mint(CALL, https, Rights::CONNECT).unwrap();
        let any = store
            .mint(CALL, Resource::Net { addr, port: None }, Rights::CONNECT)
            .unwrap();
        store.mint(CALL, subtree("/work"), Rights::READ).unwrap();

        let expected = BTreeMap::from([((addr, Some(443)), first), ((addr, None), any)]);
        assert_eq!(store.net_entries(CALL), expected);
    }

    /// The kernel side uses port zero for "any port", so a capability for port zero would be
    /// stored as one for every port.
    #[test]
    fn port_zero_cannot_be_named() {
        let mut store = CapabilityStore::new();
        let endpoint = Resource::Net {
            addr: Ipv4Addr::LOCALHOST,
            port: Some(0),
        };
        let result = store.mint(CALL, endpoint, Rights::CONNECT);
        assert!(matches!(result, Err(CapError::PortZero)));
    }
}
