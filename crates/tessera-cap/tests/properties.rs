//! The invariants of the capability model, checked on random histories.
//!
//! Each test builds a store by applying a random sequence of mint, attenuate and revoke
//! operations, then asserts something that must hold whatever the sequence was. Paths are drawn
//! from a handful of short components, so that capabilities overlap, nest and sit next to
//! lookalikes (`/a` and `/ab`) far more often than they would with free-form names.
//!
//! What a capability allows is worked out a second time here, by [`reading`], which uses no
//! code of the model: it compares paths component by component with the standard library. The
//! model's own check, the entries it compiles for the kernel, and the invariants about parents
//! and ancestors are all held against that reading. Earlier versions of the
//! tests compared the model with itself: both sides of an assertion went through the same
//! function that makes patterns of a path, so a mistake in it would have passed.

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
    AbsPath, Access, Capability, CapabilityId, CapabilityStore, Holder, PathEntry, PathScope,
    Resource, Rights, ToolCallId,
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
    /// The rights the attempt needs.
    fn rights(&self) -> Rights {
        match self {
            Self::Open(_, rights) => *rights,
            Self::Connect(..) => Rights::CONNECT,
        }
    }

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

/// Applies `op` to `store` and returns the id of the capability it made, if it made one.
/// Refused operations leave the store as it was.
fn apply(store: &mut CapabilityStore, op: &Op) -> Option<CapabilityId> {
    let ids: Vec<CapabilityId> = store.iter().map(|capability| capability.id).collect();
    match op {
        Op::Mint(holder, resource, rights) => {
            Some(store.mint(*holder, resource.clone(), *rights).unwrap())
        }
        Op::AttenuateAnyhow(parent, holder, resource, rights) if !ids.is_empty() => {
            // Refusal is an acceptable outcome here.
            store
                .attenuate(*parent.get(&ids), *holder, resource.clone(), *rights)
                .ok()
        }
        Op::AttenuateInside(parent, holder, deeper, scope, keep) if !ids.is_empty() => {
            let parent = store.get(*parent.get(&ids)).unwrap().clone();
            let Resource::File {
                path,
                scope: PathScope::Subtree,
            } = &parent.resource
            else {
                return None;
            };
            let Ok(path) = AbsPath::new(
                deeper
                    .iter()
                    .fold(path.as_path().to_owned(), |p, c| p.join(c)),
            ) else {
                return None;
            };
            let kept = Rights::from_bits(parent.rights.bits() & keep.bits()).unwrap();
            let rights = if kept.is_empty() { parent.rights } else { kept };
            let resource = Resource::File {
                path,
                scope: *scope,
            };
            Some(
                store
                    .attenuate(parent.id, *holder, resource, rights)
                    .unwrap(),
            )
        }
        Op::Revoke(index) if !ids.is_empty() => {
            store.revoke(*index.get(&ids)).unwrap();
            None
        }
        _ => None,
    }
}

/// The rights `capability` gives for `attempt`, read off its fields without any code of the
/// model. A file capability covers its own path and, as a subtree, every path that has all of
/// its components at the start, by the standard library's comparison of paths. A network
/// capability covers its address at its port, or at every port if it names none.
fn reading(capability: &Capability, attempt: &Attempt) -> Rights {
    let covered = match (&capability.resource, attempt) {
        (Resource::File { path, scope }, Attempt::Open(target, _)) => match scope {
            PathScope::Exact => target.as_path() == path.as_path(),
            PathScope::Subtree => target.starts_with(path.as_path()),
        },
        (Resource::Net { addr, port }, Attempt::Connect(to, to_port)) => {
            addr == to && port.is_none_or(|port| port == *to_port)
        }
        _ => false,
    };
    if covered {
        capability.rights
    } else {
        Rights::NONE
    }
}

/// The rights all of `capabilities` give for `attempt`, by [`reading`]. Rights add up.
fn reading_of<'a>(
    capabilities: impl IntoIterator<Item = &'a Capability>,
    attempt: &Attempt,
) -> Rights {
    capabilities
        .into_iter()
        .fold(Rights::NONE, |held, capability| {
            held | reading(capability, attempt)
        })
}

/// The minted capability that `capability` comes from, by its chain of parents.
fn minted_ancestor<'a>(store: &'a CapabilityStore, capability: &'a Capability) -> &'a Capability {
    let mut ancestor = capability;
    while let Some(parent) = ancestor.parent {
        ancestor = store.get(parent).unwrap();
    }
    ancestor
}

fn build(ops: &[Op]) -> CapabilityStore {
    let mut store = CapabilityStore::new();
    for op in ops {
        apply(&mut store, op);
    }
    store
}

fn is_subset(inner: Rights, outer: Rights) -> bool {
    outer.contains(inner)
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
            // The two lines above are the checks `attenuate` makes, by the model's own
            // `covers`. What follows does not use it: whatever the child gives for an attempt,
            // the parent gives too.
            for attempt in &attempts {
                prop_assert!(
                    is_subset(reading(child, attempt), reading(parent, attempt)),
                    "{child:?} gives more for {attempt:?} than its parent {parent:?}"
                );
            }
        }
    }

    /// Goal G2, "each tool call holds no more than it was given", over a whole history: what
    /// a holder may do, the minted capabilities its own ones come from allow. However many
    /// steps of attenuation lie between, and whatever was revoked on the way.
    #[test]
    fn a_holders_authority_stays_within_its_minted_ancestors(
        ops in ops(),
        holder in holder(),
        attempts in vec(attempt(), 1..20),
    ) {
        let store = build(&ops);
        let held: Vec<&Capability> = store.held_by(holder).collect();
        let ancestors: Vec<&Capability> =
            held.iter().map(|capability| minted_ancestor(&store, capability)).collect();
        for attempt in &attempts {
            for (capability, ancestor) in held.iter().zip(&ancestors) {
                prop_assert!(
                    is_subset(reading(capability, attempt), reading(ancestor, attempt)),
                    "{capability:?} gives more for {attempt:?} than {ancestor:?}, which it comes from"
                );
            }
            if store.check(holder, &attempt.access()) {
                let given = reading_of(ancestors.iter().copied(), attempt);
                prop_assert!(
                    given.contains(attempt.rights()),
                    "{holder:?} may {attempt:?}, and its minted ancestors give only {given:?}"
                );
            }
        }
    }

    /// An id names one capability for ever: a later capability never gets the id of an
    /// earlier one, also not of one that was revoked. An event in a log, or an entry in a
    /// kernel map that is about to be removed, can therefore not come to mean another
    /// capability.
    #[test]
    fn an_id_is_never_given_twice(ops in ops()) {
        let mut store = CapabilityStore::new();
        let mut issued = BTreeSet::new();
        let mut last = None;
        for op in &ops {
            if let Some(id) = apply(&mut store, op) {
                prop_assert!(issued.insert(id), "{id} was issued twice");
                prop_assert!(last < Some(id), "{id} came after {last:?}");
                last = Some(id);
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

    /// Invariant 4: the check in user space and the kernel's lookup give the same answer, and
    /// it is the answer of the independent reading. The lookup must even give the same
    /// rights, not only the same verdict.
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
            let attempt = Attempt::Open(path.clone(), *rights);
            let read = reading_of(store.held_by(holder), &attempt);
            prop_assert_eq!(
                held, read,
                "the compiled entries give {:?} on {:?}, the capabilities read {:?}", held, path, read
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
            let read = reading_of(store.held_by(holder), &Attempt::Connect(addr, port));
            prop_assert_eq!(found, read.contains(Rights::CONNECT));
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
