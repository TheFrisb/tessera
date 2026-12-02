//! The invariants of the capability model, checked on random histories.
//!
//! Each test builds a store by applying a random sequence of mint, attenuate and revoke
//! operations, then asserts something that must hold whatever the sequence was. Paths are drawn
//! from a handful of short components, so that capabilities overlap, nest and sit next to
//! lookalikes (`/a` and `/ab`) far more often than they would with free-form names.

#![expect(
    clippy::unwrap_used,
    reason = "helpers shared by tests may panic the way tests do"
)]

use std::{
    collections::{BTreeMap, BTreeSet},
    net::Ipv4Addr,
    path::PathBuf,
};

use proptest::{
    collection::vec,
    prelude::*,
    sample::{Index, select},
};
use tessera_cap::{
    AbsPath, Access, CapabilityId, CapabilityStore, Holder, PathEntry, PathScope, Resource, Rights,
    ToolCallId,
};
use tessera_common::PATH_KEY_LEN;

/// One step in the history of a store.
#[derive(Clone, Debug)]
enum Op {
    Mint(Holder, Resource, Rights),
    /// Derive from an existing capability with a resource and rights picked at random. Usually
    /// refused, which is the point.
    AttenuateAnyhow(Index, Holder, Resource, Rights),
    /// Derive from an existing file capability by going deeper into its tree and dropping some
    /// rights. Always acceptable.
    AttenuateInside(Index, Holder, Vec<&'static str>, PathScope, Rights),
    Revoke(Index),
}

fn component() -> impl Strategy<Value = &'static str> {
    select(vec!["a", "b", "ab", "a-b"])
}

fn abs_path() -> impl Strategy<Value = AbsPath> {
    vec(component(), 0..4).prop_map(|parts| AbsPath::new(format!("/{}", parts.join("/"))).unwrap())
}

fn scope() -> impl Strategy<Value = PathScope> {
    select(vec![PathScope::Exact, PathScope::Subtree])
}

fn holder() -> impl Strategy<Value = Holder> {
    select(vec![
        Holder::Session,
        Holder::Call(ToolCallId::new(1)),
        Holder::Call(ToolCallId::new(2)),
    ])
}

fn file_rights() -> impl Strategy<Value = Rights> {
    (1..=Rights::FILE.bits()).prop_map(|bits| Rights::from_bits(bits).unwrap())
}

fn addr() -> impl Strategy<Value = Ipv4Addr> {
    select(vec![
        Ipv4Addr::new(192, 0, 2, 1),
        Ipv4Addr::new(192, 0, 2, 2),
    ])
}

fn grant() -> impl Strategy<Value = (Resource, Rights)> {
    prop_oneof![
        4 => (abs_path(), scope(), file_rights())
            .prop_map(|(path, scope, rights)| (Resource::File { path, scope }, rights)),
        1 => (addr(), select(vec![None, Some(80), Some(443)]))
            .prop_map(|(addr, port)| (Resource::Net { addr, port }, Rights::CONNECT)),
    ]
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => (holder(), grant()).prop_map(|(holder, (resource, rights))| {
            Op::Mint(holder, resource, rights)
        }),
        1 => (any::<Index>(), holder(), grant()).prop_map(|(parent, holder, (resource, rights))| {
            Op::AttenuateAnyhow(parent, holder, resource, rights)
        }),
        3 => (any::<Index>(), holder(), vec(component(), 0..3), scope(), file_rights()).prop_map(
            |(parent, holder, deeper, scope, keep)| {
                Op::AttenuateInside(parent, holder, deeper, scope, keep)
            }
        ),
        1 => any::<Index>().prop_map(Op::Revoke),
    ]
}

fn ops() -> impl Strategy<Value = Vec<Op>> {
    vec(op(), 0..40)
}

/// A path a process might open: like the ones capabilities name, but also deeper, and sometimes
/// longer than the kernel side can match in full.
fn target_path() -> impl Strategy<Value = PathBuf> {
    (vec(component(), 0..6), any::<bool>()).prop_map(|(mut parts, long)| {
        let tail = "x".repeat(PATH_KEY_LEN + 50);
        if long {
            parts.push(&tail);
        }
        PathBuf::from(format!("/{}", parts.join("/")))
    })
}

/// An access a process might attempt, in owned form.
#[derive(Clone, Debug)]
enum Attempt {
    Open(PathBuf, Rights),
    Connect(Ipv4Addr, u16),
}

impl Attempt {
    fn access(&self) -> Access<'_> {
        match self {
            Self::Open(path, rights) => Access::File {
                path,
                rights: *rights,
            },
            Self::Connect(addr, port) => Access::Connect {
                addr: *addr,
                port: *port,
            },
        }
    }
}

fn attempt() -> impl Strategy<Value = Attempt> {
    prop_oneof![
        4 => (target_path(), file_rights()).prop_map(|(path, rights)| Attempt::Open(path, rights)),
        1 => (addr(), select(vec![80, 443, 8080]))
            .prop_map(|(addr, port)| Attempt::Connect(addr, port)),
    ]
}

/// Applies `op` to `store`. Refused operations leave the store as it was.
fn apply(store: &mut CapabilityStore, op: &Op) {
    let ids: Vec<CapabilityId> = store.iter().map(|capability| capability.id).collect();
    match op {
        Op::Mint(holder, resource, rights) => {
            store.mint(*holder, resource.clone(), *rights).unwrap();
        }
        Op::AttenuateAnyhow(parent, holder, resource, rights) if !ids.is_empty() => {
            // Refusal is an acceptable outcome here.
            store
                .attenuate(*parent.get(&ids), *holder, resource.clone(), *rights)
                .ok();
        }
        Op::AttenuateInside(parent, holder, deeper, scope, keep) if !ids.is_empty() => {
            let parent = store.get(*parent.get(&ids)).unwrap().clone();
            let Resource::File {
                path,
                scope: PathScope::Subtree,
            } = &parent.resource
            else {
                return;
            };
            let Ok(path) = AbsPath::new(
                deeper
                    .iter()
                    .fold(path.as_path().to_owned(), |p, c| p.join(c)),
            ) else {
                return;
            };
            let kept = Rights::from_bits(parent.rights.bits() & keep.bits()).unwrap();
            let rights = if kept.is_empty() { parent.rights } else { kept };
            let resource = Resource::File {
                path,
                scope: *scope,
            };
            store
                .attenuate(parent.id, *holder, resource, rights)
                .unwrap();
        }
        Op::Revoke(index) if !ids.is_empty() => {
            store.revoke(*index.get(&ids)).unwrap();
        }
        _ => {}
    }
}

fn build(ops: &[Op]) -> CapabilityStore {
    let mut store = CapabilityStore::new();
    for op in ops {
        apply(&mut store, op);
    }
    store
}

/// What the kernel does with the compiled entries: the longest pattern that is a prefix of the
/// path and its terminating NUL, cut to the size of the key, decides alone.
fn kernel_lookup(entries: &BTreeMap<Vec<u8>, PathEntry>, path: &[u8]) -> Rights {
    let mut key = [path, b"\0"].concat();
    key.truncate(PATH_KEY_LEN);
    entries
        .iter()
        .filter(|(pattern, _)| key.starts_with(pattern))
        .max_by_key(|(pattern, _)| pattern.len())
        .map_or(Rights::NONE, |(_, entry)| entry.rights)
}

proptest! {
    /// Invariant 1: a derived capability never grants more than its parent.
    #[test]
    fn a_derived_capability_never_grants_more_than_its_parent(
        ops in ops(),
        attempts in vec(attempt(), 1..20),
    ) {
        let store = build(&ops);
        for child in store.iter() {
            let Some(parent) = child.parent else { continue };
            let parent = store.get(parent).expect("a capability outlived its parent");
            prop_assert!(parent.resource.covers(&child.resource));
            prop_assert!(parent.rights.contains(child.rights));
            for attempt in &attempts {
                let access = attempt.access();
                prop_assert!(
                    !child.allows(&access) || parent.allows(&access),
                    "{child:?} allows {access:?} but its parent {parent:?} does not"
                );
            }
        }
    }

    /// Invariant 2: after a revocation the capability and all its descendants are gone, and
    /// nothing else is.
    #[test]
    fn revoking_removes_exactly_the_capability_and_its_descendants(
        ops in ops(),
        victim in any::<Index>(),
    ) {
        let mut store = build(&ops);
        let before: BTreeMap<CapabilityId, Option<CapabilityId>> =
            store.iter().map(|capability| (capability.id, capability.parent)).collect();
        prop_assume!(!before.is_empty());
        let ids: Vec<CapabilityId> = before.keys().copied().collect();
        let victim = *victim.get(&ids);

        // Worked out independently of the store: repeat until no more descendants turn up.
        let mut expected = BTreeSet::from([victim]);
        loop {
            let found = before
                .iter()
                .filter(|(_, parent)| parent.is_some_and(|parent| expected.contains(&parent)))
                .map(|(id, _)| *id)
                .collect::<BTreeSet<_>>();
            if found.is_subset(&expected) {
                break;
            }
            expected.extend(found);
        }

        let removed: BTreeSet<CapabilityId> =
            store.revoke(victim).unwrap().iter().map(|capability| capability.id).collect();

        prop_assert_eq!(&removed, &expected);
        let left: BTreeSet<CapabilityId> = store.iter().map(|capability| capability.id).collect();
        let kept: BTreeSet<CapabilityId> =
            before.keys().copied().filter(|id| !expected.contains(id)).collect();
        prop_assert_eq!(&left, &kept);
        for capability in store.iter() {
            prop_assert!(capability.parent.is_none_or(|parent| left.contains(&parent)));
        }
    }

    /// Invariant 3: the kernel entries of a holder depend only on that holder's capabilities.
    #[test]
    fn kernel_entries_depend_only_on_the_holders_own_capabilities(
        ops in ops(),
        elsewhere in vec((grant(), any::<Index>(), any::<bool>()), 0..20),
    ) {
        let subject = Holder::Call(ToolCallId::new(1));
        let other = Holder::Call(ToolCallId::new(2));
        let mut store = build(&ops);
        let before = store.path_entries(subject);

        // Whatever is given to someone else, minted or derived, also from the subject's own
        // capabilities, changes nothing for the subject.
        for ((resource, rights), parent, derive) in elsewhere {
            let ids: Vec<CapabilityId> = store.iter().map(|capability| capability.id).collect();
            if derive && !ids.is_empty() {
                store.attenuate(*parent.get(&ids), other, resource, rights).ok();
            } else {
                store.mint(other, resource, rights).unwrap();
            }
        }

        prop_assert_eq!(store.path_entries(subject), before);
    }

    /// Invariant 4: the check in user space and the kernel's lookup give the same answer.
    #[test]
    fn check_agrees_with_longest_prefix_matching_on_the_compiled_entries(
        ops in ops(),
        holder in holder(),
        targets in vec((target_path(), file_rights()), 1..30),
    ) {
        let store = build(&ops);
        let entries = store.path_entries(holder);
        for (path, rights) in &targets {
            let held = kernel_lookup(&entries, path.as_os_str().as_encoded_bytes());
            let access = Access::File { path, rights: *rights };
            prop_assert_eq!(
                held.contains(*rights),
                store.check(holder, &access),
                "kernel holds {:?} on {:?}, access needs {:?}", held, path, rights
            );
        }
    }

    /// Invariant 4 for the network: the kernel looks for the exact endpoint, then for the address
    /// with any port.
    #[test]
    fn check_agrees_with_the_two_endpoint_lookups(
        ops in ops(),
        holder in holder(),
        targets in vec((addr(), select(vec![80_u16, 443, 8080])), 1..10),
    ) {
        let store = build(&ops);
        let entries = store.net_entries(holder);
        for (addr, port) in targets {
            let found = entries.contains_key(&(addr, Some(port)))
                || entries.contains_key(&(addr, None));
            let access = Access::Connect { addr, port };
            prop_assert_eq!(found, store.check(holder, &access));
        }
    }

    /// Every pattern handed to the kernel fits its key, and belongs to a capability of the holder.
    #[test]
    fn compiled_entries_are_well_formed(ops in ops(), holder in holder()) {
        let store = build(&ops);
        for (pattern, entry) in store.path_entries(holder) {
            prop_assert!(!pattern.is_empty() && pattern.len() <= PATH_KEY_LEN);
            prop_assert!(!entry.rights.is_empty() && Rights::FILE.contains(entry.rights));
            prop_assert_eq!(store.get(entry.capability).map(|capability| capability.holder), Some(holder));
        }
    }
}
