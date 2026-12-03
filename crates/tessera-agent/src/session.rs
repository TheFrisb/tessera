//! The session: what the user has granted, and how a tool call gets its share of it.

use std::{
    net::Ipv4Addr,
    path::{Path, PathBuf},
};

use tessera_cap::{
    AbsPath, Access, CapError, Capability, CapabilityId, CapabilityStore, Grant, Holder, Resource,
    Rights, ToolCallId,
};

use crate::{AgentError, Needs};

/// The authority of one session, and the workspace it is about.
///
/// The session's capabilities are minted from the grants of the policy file. A tool call never
/// uses them directly: for each call the harness derives capabilities of the call's own, which
/// last until the call ends.
#[derive(Debug)]
pub struct Session {
    workspace: PathBuf,
    store: CapabilityStore,
    /// The session's capabilities that every call receives, whatever the tool: what a process
    /// needs in order to start at all.
    runtime: Vec<CapabilityId>,
    /// The tool call in progress, and whether it holds everything the session holds. There is
    /// at most one: the agent makes calls one after the other.
    active: Option<(ToolCallId, bool)>,
}

impl Session {
    /// Starts a session in `workspace` with the grants of a policy.
    ///
    /// `workspace` must be the real path of the directory, with links resolved.
    ///
    /// # Errors
    ///
    /// Fails if a grant cannot be minted.
    pub fn new(workspace: &AbsPath, grants: &[Grant]) -> Result<Self, AgentError> {
        let mut store = CapabilityStore::new();
        let mut runtime = Vec::new();
        for grant in grants {
            let id = store.mint(Holder::Session, grant.resource.clone(), grant.rights)?;
            if grant.runtime {
                runtime.push(id);
            }
        }
        Ok(Self {
            workspace: workspace.as_path().to_owned(),
            store,
            runtime,
            active: None,
        })
    }

    /// The directory tools start in and relative paths are relative to.
    pub fn workspace(&self) -> &Path {
        &self.workspace
    }

    /// The capabilities the session holds, oldest first.
    pub fn capabilities(&self) -> impl Iterator<Item = &Capability> {
        self.store.held_by(Holder::Session)
    }

    /// Whether the session's capabilities allow `rights` on the file at `path`, which must be a
    /// real path.
    pub fn may(&self, path: &Path, rights: Rights) -> bool {
        self.store
            .check(Holder::Session, &Access::File { path, rights })
    }

    /// Whether the session's capabilities allow connecting to `addr` at `port`.
    pub fn may_connect(&self, addr: Ipv4Addr, port: u16) -> bool {
        self.store
            .check(Holder::Session, &Access::Connect { addr, port })
    }

    /// Derives the capabilities of a tool call and returns them.
    ///
    /// Every call gets the runtime capabilities. Beyond that, a call that needs one file gets
    /// that file and those rights, and a call that needs one connection gets that address and
    /// port, if the session covers them; if it does not, nothing is derived, and the kernel
    /// will refuse the access. A shell command gets everything the session holds.
    ///
    /// A file whose path is longer than a capability can name ([`AbsPath::MAX_LEN`]) is given
    /// as the nearest directory above it that can be named, with all below it: see
    /// [`nameable`].
    pub(crate) fn begin_call(
        &mut self,
        call: ToolCallId,
        needs: &Needs,
    ) -> Result<Vec<Capability>, AgentError> {
        let holder = Holder::Call(call);
        let session: Vec<Capability> = self.capabilities().cloned().collect();
        let whole_session = matches!(needs, Needs::Session { .. });
        self.active = Some((call, whole_session));
        for capability in &session {
            if whole_session || self.runtime.contains(&capability.id) {
                let resource = capability.resource.clone();
                self.store
                    .attenuate(capability.id, holder, resource, capability.rights)?;
            }
        }
        // The one thing the call is about, if it is about one thing.
        let wanted = match needs {
            Needs::File { path, rights } => nameable(path).map(|resource| (resource, *rights)),
            Needs::Connect { addr, port } => Some((
                Resource::Net {
                    addr: *addr,
                    port: Some(*port),
                },
                Rights::CONNECT,
            )),
            Needs::Session { .. } => None,
        };
        if let Some((resource, rights)) = wanted {
            let parent = session.iter().find(|capability| {
                capability.resource.covers(&resource) && capability.rights.contains(rights)
            });
            if let Some(parent) = parent {
                self.store.attenuate(parent.id, holder, resource, rights)?;
            }
        }
        Ok(self.store.held_by(holder).cloned().collect())
    }

    /// Removes the capabilities of a call that is over and returns them.
    pub(crate) fn end_call(&mut self, call: ToolCallId) -> Vec<Capability> {
        self.active = None;
        self.store.revoke_holder(Holder::Call(call))
    }

    /// What `call` holds at this moment.
    pub(crate) fn call_capabilities(&self, call: ToolCallId) -> Vec<Capability> {
        self.store.held_by(Holder::Call(call)).cloned().collect()
    }

    /// Adds authority to the session because the user said so, and returns the new
    /// capabilities: the session's, and after it the one derived for the call in progress, if
    /// there is one and it holds the whole session.
    ///
    /// A shell command in progress therefore gains the access while it runs. A file tool call
    /// does not: it was given one file, and what the session gains later is none of its
    /// business.
    ///
    /// # Errors
    ///
    /// Fails if the rights do not fit the resource.
    pub(crate) fn grant(
        &mut self,
        resource: Resource,
        rights: Rights,
    ) -> Result<Vec<Capability>, CapError> {
        let minted = self.store.mint(Holder::Session, resource.clone(), rights)?;
        let mut new = vec![minted];
        if let Some((call, true)) = self.active {
            new.push(
                self.store
                    .attenuate(minted, Holder::Call(call), resource, rights)?,
            );
        }
        Ok(new
            .into_iter()
            .filter_map(|id| self.store.get(id).cloned())
            .collect())
    }

    /// Takes a capability away from the session, with everything derived from it, and returns
    /// what was removed. That includes what the call in progress held through it.
    ///
    /// # Errors
    ///
    /// Fails if the session holds no capability with this id. A capability of a tool call
    /// cannot be named: it goes when its call ends or its parent is revoked.
    pub(crate) fn revoke(&mut self, id: CapabilityId) -> Result<Vec<Capability>, CapError> {
        let held = self.store.get(id).map(|capability| capability.holder);
        if held != Some(Holder::Session) {
            return Err(CapError::Unknown(id));
        }
        self.runtime.retain(|runtime| *runtime != id);
        self.store.revoke(id)
    }
}

/// What a call that is about the one file at `path` is given a capability on.
///
/// Normally the file itself. A capability names a path of at most [`AbsPath::MAX_LEN`] bytes,
/// because that is what a key of the kernel side's table holds, and a file deep in a project
/// can lie beyond that. Such a file is covered by a rule for a directory above it, which is
/// how the session's own grant covers it. So the call gets the nearest directory whose path
/// fits, and everything below it: more than the one file, but the least that can be said,
/// and never more than the session holds, since the session's grant is a directory at or
/// above that one.
///
/// `None` for a path no capability could name at all: a relative one.
fn nameable(path: &Path) -> Option<Resource> {
    match AbsPath::new(path) {
        Ok(path) => Some(Resource::exact(path)),
        Err(CapError::PathTooLong { .. }) => path
            .ancestors()
            .skip(1)
            .find_map(|directory| AbsPath::new(directory).ok())
            .map(Resource::subtree),
        Err(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CALL: ToolCallId = ToolCallId::new(1);

    fn grant(resource: Resource, rights: Rights, runtime: bool) -> Grant {
        Grant {
            resource,
            rights,
            runtime,
        }
    }

    fn subtree(path: &str) -> Resource {
        Resource::subtree(AbsPath::new(path).unwrap())
    }

    fn session() -> Session {
        let grants = [
            grant(subtree("/work"), Rights::READ | Rights::WRITE, false),
            grant(subtree("/usr"), Rights::READ | Rights::EXEC, true),
            grant(subtree("/data"), Rights::READ, false),
        ];
        Session::new(&AbsPath::new("/work").unwrap(), &grants).unwrap()
    }

    fn endpoint(addr: [u8; 4], port: Option<u16>) -> Resource {
        Resource::Net {
            addr: addr.into(),
            port,
        }
    }

    #[test]
    fn a_fetch_gets_the_runtime_and_its_one_endpoint() {
        let grants = [
            grant(subtree("/usr"), Rights::READ | Rights::EXEC, true),
            grant(subtree("/work"), Rights::READ | Rights::WRITE, false),
            // Every port of one host, and one port of another.
            grant(endpoint([192, 0, 2, 1], None), Rights::CONNECT, false),
            grant(endpoint([192, 0, 2, 2], Some(443)), Rights::CONNECT, false),
        ];
        let mut session = Session::new(&AbsPath::new("/work").unwrap(), &grants).unwrap();
        let mut derived = |addr: [u8; 4], port| {
            let needs = Needs::Connect {
                addr: addr.into(),
                port,
            };
            let capabilities = session.begin_call(CALL, &needs).unwrap();
            session.end_call(CALL);
            shown(&capabilities)
        };

        // The call gets the one port it asked for, not all the session has, and no files.
        assert_eq!(
            derived([192, 0, 2, 1], 8080),
            ["/usr/** rx", "192.0.2.1:8080 c"]
        );
        assert_eq!(
            derived([192, 0, 2, 2], 443),
            ["/usr/** rx", "192.0.2.2:443 c"]
        );
        assert_eq!(derived([192, 0, 2, 2], 80), ["/usr/** rx"]);
        assert_eq!(derived([192, 0, 2, 3], 443), ["/usr/** rx"]);
    }

    fn shown(capabilities: &[Capability]) -> Vec<String> {
        capabilities
            .iter()
            .map(|capability| format!("{} {}", capability.resource, capability.rights))
            .collect()
    }

    #[test]
    fn a_file_call_gets_the_runtime_and_its_one_file() {
        let mut session = session();
        let needs = Needs::File {
            path: "/work/notes.txt".into(),
            rights: Rights::READ,
        };

        let capabilities = session.begin_call(CALL, &needs).unwrap();

        assert_eq!(shown(&capabilities), ["/usr/** rx", "/work/notes.txt r"]);
        assert!(
            capabilities
                .iter()
                .all(|capability| capability.parent.is_some())
        );
    }

    #[test]
    fn a_file_the_session_does_not_cover_yields_nothing() {
        let mut session = session();
        for needs in [
            Needs::File {
                path: "/etc/shadow".into(),
                rights: Rights::READ,
            },
            Needs::File {
                path: "/data/set.csv".into(),
                rights: Rights::WRITE,
            },
            Needs::File {
                path: "relative".into(),
                rights: Rights::READ,
            },
        ] {
            let capabilities = session.begin_call(CALL, &needs).unwrap();
            assert_eq!(shown(&capabilities), ["/usr/** rx"], "{needs:?}");
            session.end_call(CALL);
        }
    }

    /// Once, for such a path nothing was derived,
    /// the kernel refused the file tool, and the model was told that no capability covers a
    /// file that the session does cover.
    #[test]
    fn a_path_too_long_to_name_is_given_as_the_nearest_directory_that_fits() {
        let mut session = session();
        let deep = format!("/work/{}", ["directory"; 30].join("/"));
        let path = PathBuf::from(format!("{deep}/notes.txt"));
        assert!(path.as_os_str().len() > AbsPath::MAX_LEN);
        let needs = Needs::File {
            path: path.clone(),
            rights: Rights::READ,
        };

        let capabilities = session.begin_call(CALL, &needs).unwrap();

        let [_, derived] = capabilities.as_slice() else {
            unreachable!("the runtime capability and one more: {capabilities:?}");
        };
        let Resource::File { path: named, .. } = &derived.resource else {
            unreachable!("a path: {derived:?}");
        };
        // The longest directory above the file that a capability can name, and all below it.
        assert!(derived.resource.to_string().ends_with("/**"), "{derived:?}");
        assert!(path.starts_with(named.as_path()));
        assert!(named.as_path().as_os_str().len() + "/directory".len() > AbsPath::MAX_LEN);
        assert_eq!(derived.rights, Rights::READ);
        session.end_call(CALL);

        // Outside what the session holds, the length changes nothing: nothing is derived.
        let outside = Needs::File {
            path: format!("/etc/{}/x", ["directory"; 30].join("/")).into(),
            rights: Rights::READ,
        };
        let capabilities = session.begin_call(CALL, &outside).unwrap();
        assert_eq!(shown(&capabilities), ["/usr/** rx"]);
    }

    #[test]
    fn a_shell_call_gets_everything_the_session_holds() {
        let mut session = session();
        let needs = Needs::Session {
            command: "make".to_owned(),
        };

        let capabilities = session.begin_call(CALL, &needs).unwrap();

        assert_eq!(
            shown(&capabilities),
            ["/work/** rw", "/usr/** rx", "/data/** r"]
        );
    }

    #[test]
    fn ending_a_call_takes_its_capabilities_and_leaves_the_session() {
        let mut session = session();
        let needs = Needs::Session {
            command: "make".to_owned(),
        };
        session.begin_call(CALL, &needs).unwrap();

        let removed = session.end_call(CALL);

        assert_eq!(removed.len(), 3);
        assert_eq!(session.capabilities().count(), 3);
        assert!(session.begin_call(CALL, &needs).is_ok());
    }

    fn shell() -> Needs {
        Needs::Session {
            command: "make".to_owned(),
        }
    }

    fn secret() -> Resource {
        Resource::exact(AbsPath::new("/etc/secret").unwrap())
    }

    #[test]
    fn a_grant_reaches_a_shell_call_in_progress() {
        let mut session = session();
        session.begin_call(CALL, &shell()).unwrap();

        let new = session.grant(secret(), Rights::READ).unwrap();

        assert_eq!(shown(&new), ["/etc/secret r", "/etc/secret r"]);
        assert_eq!(new[0].holder, Holder::Session);
        assert_eq!(new[1].holder, Holder::Call(CALL));
        assert_eq!(new[1].parent, Some(new[0].id));
        assert!(session.may(Path::new("/etc/secret"), Rights::READ));
        assert_eq!(session.call_capabilities(CALL).len(), 4);
    }

    #[test]
    fn a_grant_does_not_widen_a_file_call_in_progress() {
        let mut session = session();
        let needs = Needs::File {
            path: "/work/notes.txt".into(),
            rights: Rights::READ,
        };
        session.begin_call(CALL, &needs).unwrap();

        let new = session.grant(secret(), Rights::READ).unwrap();

        assert_eq!(new.len(), 1);
        assert_eq!(
            shown(&session.call_capabilities(CALL)),
            ["/usr/** rx", "/work/notes.txt r"]
        );
    }

    #[test]
    fn without_a_call_a_grant_is_the_sessions_alone() {
        let mut session = session();
        session.begin_call(CALL, &shell()).unwrap();
        session.end_call(CALL);

        let new = session.grant(secret(), Rights::READ).unwrap();

        assert_eq!(new.len(), 1);
        assert!(session.grant(secret(), Rights::CONNECT).is_err());
    }

    #[test]
    fn a_revocation_takes_what_the_call_in_progress_derived() {
        let mut session = session();
        let work = session.capabilities().next().unwrap().id;
        session.begin_call(CALL, &shell()).unwrap();

        let removed = session.revoke(work).unwrap();

        let holders: Vec<Holder> = removed.iter().map(|capability| capability.holder).collect();
        assert_eq!(holders, [Holder::Session, Holder::Call(CALL)]);
        assert_eq!(
            shown(&session.call_capabilities(CALL)),
            ["/usr/** rx", "/data/** r"]
        );
        assert!(!session.may(Path::new("/work/a"), Rights::READ));
    }

    #[test]
    fn only_a_capability_of_the_session_can_be_revoked() {
        let mut session = session();
        let of_the_call = session.begin_call(CALL, &shell()).unwrap()[0].id;

        assert!(matches!(
            session.revoke(of_the_call),
            Err(CapError::Unknown(_))
        ));
        assert!(matches!(
            session.revoke(CapabilityId::from_raw(999)),
            Err(CapError::Unknown(_))
        ));
        assert_eq!(session.call_capabilities(CALL).len(), 3);
    }

    #[test]
    fn a_revoked_runtime_capability_is_not_handed_out_again() {
        let mut session = session();
        let usr = session.capabilities().nth(1).unwrap().id;
        session.revoke(usr).unwrap();
        let needs = Needs::File {
            path: "/work/notes.txt".into(),
            rights: Rights::READ,
        };

        let capabilities = session.begin_call(CALL, &needs).unwrap();

        assert_eq!(shown(&capabilities), ["/work/notes.txt r"]);
    }

    #[test]
    fn may_answers_for_the_session() {
        let session = session();
        assert!(session.may(Path::new("/work/a"), Rights::WRITE));
        assert!(session.may(Path::new("/usr/bin/cat"), Rights::EXEC));
        assert!(!session.may(Path::new("/data/a"), Rights::WRITE));
        assert!(!session.may(Path::new("/etc/shadow"), Rights::READ));
    }
}
