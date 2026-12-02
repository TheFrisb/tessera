//! The session: what the user has granted, and how a tool call gets its share of it.

use std::path::{Path, PathBuf};

use tessera_cap::{
    AbsPath, Access, Capability, CapabilityId, CapabilityStore, Grant, Holder, Resource, Rights,
    ToolCallId,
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

    /// Derives the capabilities of a tool call and returns them.
    ///
    /// Every call gets the runtime capabilities. Beyond that, a call that needs one file gets
    /// that file and those rights, if the session covers them; if it does not, nothing is
    /// derived, and the kernel will refuse the access. A shell command gets everything the
    /// session holds.
    pub(crate) fn begin_call(
        &mut self,
        call: ToolCallId,
        needs: &Needs,
    ) -> Result<Vec<Capability>, AgentError> {
        let holder = Holder::Call(call);
        let session: Vec<Capability> = self.capabilities().cloned().collect();
        let whole_session = matches!(needs, Needs::Session { .. });
        for capability in &session {
            if whole_session || self.runtime.contains(&capability.id) {
                let resource = capability.resource.clone();
                self.store
                    .attenuate(capability.id, holder, resource, capability.rights)?;
            }
        }
        if let Needs::File { path, rights } = needs
            && let Ok(path) = AbsPath::new(path)
        {
            let file = Resource::exact(path);
            let parent = session.iter().find(|capability| {
                capability.resource.covers(&file) && capability.rights.contains(*rights)
            });
            if let Some(parent) = parent {
                self.store.attenuate(parent.id, holder, file, *rights)?;
            }
        }
        Ok(self.store.held_by(holder).cloned().collect())
    }

    /// Removes the capabilities of a call that is over and returns them.
    pub(crate) fn end_call(&mut self, call: ToolCallId) -> Vec<Capability> {
        self.store.revoke_holder(Holder::Call(call))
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

    #[test]
    fn may_answers_for_the_session() {
        let session = session();
        assert!(session.may(Path::new("/work/a"), Rights::WRITE));
        assert!(session.may(Path::new("/usr/bin/cat"), Rights::EXEC));
        assert!(!session.may(Path::new("/data/a"), Rights::WRITE));
        assert!(!session.may(Path::new("/etc/shadow"), Rights::READ));
    }
}
