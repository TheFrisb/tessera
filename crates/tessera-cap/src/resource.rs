//! What a capability is about, and what a process may attempt.

use std::{fmt, net::Ipv4Addr, os::unix::ffi::OsStrExt as _, path::Path};

use crate::{
    AbsPath, PathScope, Rights,
    path::{covers, patterns},
};

/// The thing a capability grants rights on.
///
/// Running a program is the [`Rights::EXEC`] right on a file, not a kind of resource of its own.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Resource {
    /// A file, a directory, or a whole directory tree.
    File {
        /// Where it is, with every symbolic link already resolved.
        path: AbsPath,
        /// Whether the capability covers just that path or everything below it too.
        scope: PathScope,
    },
    /// A network endpoint.
    Net {
        /// Its IPv4 address.
        addr: Ipv4Addr,
        /// Its port. `None` means every port at that address.
        port: Option<u16>,
    },
}

impl Resource {
    /// The single file or directory at `path`.
    pub const fn exact(path: AbsPath) -> Self {
        Self::File {
            path,
            scope: PathScope::Exact,
        }
    }

    /// The directory at `path` and everything inside it.
    pub const fn subtree(path: AbsPath) -> Self {
        Self::File {
            path,
            scope: PathScope::Subtree,
        }
    }

    /// Whether this resource includes all of `other`, so that a capability on this one may be
    /// attenuated to one on `other`.
    pub fn covers(&self, other: &Self) -> bool {
        match (self, other) {
            (
                Self::File { path, scope },
                Self::File {
                    path: inner,
                    scope: inner_scope,
                },
            ) => {
                // A subtree fits only inside a subtree; a single path fits inside either.
                covers(path, *scope, inner.as_bytes())
                    && (*inner_scope == PathScope::Exact || *scope == PathScope::Subtree)
            }
            (
                Self::Net { addr, port },
                Self::Net {
                    addr: inner,
                    port: inner_port,
                },
            ) => addr == inner && (port.is_none() || port == inner_port),
            _ => false,
        }
    }

    /// Whether `access` is aimed at something inside this resource. Says nothing about rights.
    pub(crate) fn is_target_of(&self, access: &Access<'_>) -> bool {
        match (self, access) {
            (Self::File { path, scope }, Access::File { path: target, .. }) => {
                covers(path, *scope, target.as_os_str().as_bytes())
            }
            (
                Self::Net { addr, port },
                Access::Connect {
                    addr: target,
                    port: target_port,
                },
            ) => addr == target && port.is_none_or(|port| port == *target_port),
            _ => false,
        }
    }

    /// The rights that make sense for this kind of resource.
    pub(crate) const fn applicable_rights(&self) -> Rights {
        match self {
            Self::File { .. } => Rights::FILE,
            Self::Net { .. } => Rights::CONNECT,
        }
    }

    /// The byte patterns the kernel side matches for this resource, if it is a file.
    pub(crate) fn path_patterns(&self) -> Vec<Vec<u8>> {
        match self {
            Self::File { path, scope } => patterns(path, *scope),
            Self::Net { .. } => Vec::new(),
        }
    }
}

/// Written the way the policy file writes it: `/etc/hosts`, `/work/**`, `192.0.2.1:443`,
/// `192.0.2.1:*`.
impl fmt::Display for Resource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File {
                path,
                scope: PathScope::Exact,
            } => write!(f, "{}", path.as_path().display()),
            Self::File {
                path,
                scope: PathScope::Subtree,
            } => {
                let path = path.as_path().display().to_string();
                write!(f, "{}/**", path.trim_end_matches('/'))
            }
            Self::Net {
                addr,
                port: Some(port),
            } => write!(f, "{addr}:{port}"),
            Self::Net { addr, port: None } => write!(f, "{addr}:*"),
        }
    }
}

/// One thing a process attempts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Access<'a> {
    /// Opening a file or directory.
    File {
        /// The file's real, absolute path. It is compared byte for byte, the way the kernel side
        /// compares the path it resolved, so it must not contain `.`, `..` or symbolic links.
        path: &'a Path,
        /// The rights the open needs.
        rights: Rights,
    },
    /// Connecting to a network endpoint.
    Connect {
        /// The IPv4 address.
        addr: Ipv4Addr,
        /// The port.
        port: u16,
    },
}

impl Access<'_> {
    /// The rights this access needs.
    pub const fn rights(&self) -> Rights {
        match self {
            Self::File { rights, .. } => *rights,
            Self::Connect { .. } => Rights::CONNECT,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn abs(path: &str) -> AbsPath {
        AbsPath::new(path).unwrap()
    }

    #[test]
    fn a_subtree_covers_paths_and_subtrees_inside_it() {
        let work = Resource::subtree(abs("/work"));
        assert!(work.covers(&Resource::exact(abs("/work/a"))));
        assert!(work.covers(&Resource::subtree(abs("/work/a"))));
        assert!(work.covers(&work));
        assert!(!work.covers(&Resource::subtree(abs("/"))));
        assert!(!work.covers(&Resource::exact(abs("/work-evil"))));
    }

    #[test]
    fn an_exact_path_never_covers_a_subtree() {
        let dir = Resource::exact(abs("/work"));
        assert!(dir.covers(&dir));
        assert!(!dir.covers(&Resource::subtree(abs("/work"))));
    }

    #[test]
    fn any_port_covers_a_specific_port_but_not_the_reverse() {
        let addr = Ipv4Addr::new(192, 0, 2, 1);
        let any = Resource::Net { addr, port: None };
        let https = Resource::Net {
            addr,
            port: Some(443),
        };
        assert!(any.covers(&https));
        assert!(https.covers(&https));
        assert!(!https.covers(&any));
        assert!(!https.covers(&Resource::Net {
            addr,
            port: Some(80)
        }));
    }

    #[test]
    fn resources_print_the_way_the_policy_file_writes_them() {
        assert_eq!(Resource::exact(abs("/etc/hosts")).to_string(), "/etc/hosts");
        assert_eq!(Resource::subtree(abs("/work")).to_string(), "/work/**");
        assert_eq!(Resource::subtree(abs("/")).to_string(), "/**");
        let addr = Ipv4Addr::new(192, 0, 2, 1);
        assert_eq!(
            Resource::Net {
                addr,
                port: Some(443)
            }
            .to_string(),
            "192.0.2.1:443"
        );
        assert_eq!(
            Resource::Net { addr, port: None }.to_string(),
            "192.0.2.1:*"
        );
    }

    #[test]
    fn files_and_endpoints_never_cover_each_other() {
        let file = Resource::subtree(abs("/"));
        let net = Resource::Net {
            addr: Ipv4Addr::LOCALHOST,
            port: None,
        };
        assert!(!file.covers(&net));
        assert!(!net.covers(&file));
    }
}
