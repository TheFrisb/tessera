//! Paths as capabilities name them.

use std::{
    os::unix::ffi::OsStrExt as _,
    path::{Component, Path, PathBuf},
};

use tessera_common::PATH_KEY_LEN;

use crate::CapError;

/// An absolute path in the one spelling this crate accepts.
///
/// It starts at the root, has no `.` or `..` components, no doubled or trailing slash, and no NUL
/// byte, and it is short enough for the kernel side to match in full. Checked once, here; every
/// other piece of code relies on it.
///
/// What this type cannot check is whether the path is the *real* one. The kernel judges a file by
/// its location after every symbolic link has been followed, so a capability must name that
/// location. Resolving links needs the file system, which this crate does not touch: whoever
/// builds an `AbsPath` from user input resolves it first.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AbsPath(PathBuf);

impl AbsPath {
    /// Longest path a capability may name, in bytes.
    ///
    /// One less than the kernel side's key holds, because the stored pattern is the path plus one
    /// more byte: a NUL for an exact match, a slash for a subtree.
    pub const MAX_LEN: usize = PATH_KEY_LEN - 1;

    /// Checks `path` and brings it into the accepted spelling.
    ///
    /// Doubled slashes, `.` components and a trailing slash are dropped, because they never change
    /// which file is meant.
    ///
    /// # Errors
    ///
    /// Fails if the path is relative, contains `..` or a NUL byte, or is longer than
    /// [`MAX_LEN`](Self::MAX_LEN) bytes.
    pub fn new(path: impl AsRef<Path>) -> Result<Self, CapError> {
        let path = path.as_ref();
        if !path.has_root() {
            return Err(CapError::PathNotAbsolute(path.to_owned()));
        }
        if path.as_os_str().as_bytes().contains(&0) {
            return Err(CapError::PathContainsNul(path.to_owned()));
        }
        let mut clean = PathBuf::new();
        for component in path.components() {
            if component == Component::ParentDir {
                return Err(CapError::PathHasParentComponent(path.to_owned()));
            }
            // `components` has already left out `.` and empty components.
            clean.push(component);
        }
        let len = clean.as_os_str().len();
        if len > Self::MAX_LEN {
            return Err(CapError::PathTooLong {
                len,
                max: Self::MAX_LEN,
            });
        }
        Ok(Self(clean))
    }

    /// The path.
    pub fn as_path(&self) -> &Path {
        &self.0
    }

    /// The path as bytes, without a terminating NUL.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_os_str().as_bytes()
    }
}

/// How much a file capability covers, starting from its path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PathScope {
    /// The file or directory at the path, and nothing else.
    Exact,
    /// The directory at the path and everything inside it, at any depth.
    Subtree,
}

/// The byte patterns the kernel side matches for a file capability.
///
/// A pattern covers a file if it is a prefix of the file's path followed by a NUL byte.
///
/// | Capability | Patterns |
/// |---|---|
/// | exactly `/etc/hosts` | `"/etc/hosts\0"` |
/// | subtree `/work` | `"/work/"` and `"/work\0"` |
///
/// The NUL and the slash are what keep `/work` from covering `/work-evil`: neither pattern is a
/// prefix of that path.
pub(crate) fn patterns(path: &AbsPath, scope: PathScope) -> Vec<Vec<u8>> {
    let bytes = path.as_bytes();
    let exact = [bytes, b"\0"].concat();
    match scope {
        PathScope::Exact => vec![exact],
        // The root directory already ends in the slash that separates it from its contents.
        PathScope::Subtree if bytes == b"/" => vec![bytes.to_vec(), exact],
        PathScope::Subtree => vec![[bytes, b"/"].concat(), exact],
    }
}

/// Whether a capability for `path` with `scope` covers the file at `target`.
pub(crate) fn covers(path: &AbsPath, scope: PathScope, target: &[u8]) -> bool {
    let key = [target, b"\0"].concat();
    patterns(path, scope)
        .iter()
        .any(|pattern| key.starts_with(pattern))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn abs(path: &str) -> AbsPath {
        AbsPath::new(path).unwrap()
    }

    #[test]
    fn harmless_variations_in_spelling_are_removed() {
        assert_eq!(abs("/work//src/./lib.rs").as_bytes(), b"/work/src/lib.rs");
        assert_eq!(abs("/work/").as_bytes(), b"/work");
        assert_eq!(abs("/").as_bytes(), b"/");
    }

    #[test]
    fn relative_paths_are_rejected() {
        assert!(matches!(
            AbsPath::new("work/a"),
            Err(CapError::PathNotAbsolute(_))
        ));
        assert!(matches!(
            AbsPath::new(""),
            Err(CapError::PathNotAbsolute(_))
        ));
    }

    #[test]
    fn parent_components_are_rejected() {
        let result = AbsPath::new("/work/../etc/shadow");
        assert!(matches!(result, Err(CapError::PathHasParentComponent(_))));
    }

    #[test]
    fn nul_bytes_are_rejected() {
        assert!(matches!(
            AbsPath::new("/work/a\0b"),
            Err(CapError::PathContainsNul(_))
        ));
    }

    #[test]
    fn the_longest_path_still_fits_the_kernel_key_with_its_extra_byte() {
        let longest = format!("/{}", "x".repeat(AbsPath::MAX_LEN - 1));
        let path = abs(&longest);
        for pattern in patterns(&path, PathScope::Subtree) {
            assert!(pattern.len() <= PATH_KEY_LEN);
        }
        let too_long = format!("{longest}x");
        assert!(matches!(
            AbsPath::new(too_long),
            Err(CapError::PathTooLong { .. })
        ));
    }

    #[test]
    fn an_exact_capability_covers_only_its_own_path() {
        let hosts = abs("/etc/hosts");
        assert!(covers(&hosts, PathScope::Exact, b"/etc/hosts"));
        assert!(!covers(&hosts, PathScope::Exact, b"/etc/hosts.allow"));
        assert!(!covers(&hosts, PathScope::Exact, b"/etc/hosts/x"));
        assert!(!covers(&hosts, PathScope::Exact, b"/etc"));
    }

    #[test]
    fn a_subtree_stops_at_the_directory_boundary() {
        let work = abs("/work");
        assert!(covers(&work, PathScope::Subtree, b"/work"));
        assert!(covers(&work, PathScope::Subtree, b"/work/a/b"));
        assert!(!covers(&work, PathScope::Subtree, b"/work-evil"));
        assert!(!covers(&work, PathScope::Subtree, b"/work-evil/a"));
        assert!(!covers(&work, PathScope::Subtree, b"/"));
    }

    #[test]
    fn the_root_subtree_covers_everything() {
        let root = abs("/");
        assert!(covers(&root, PathScope::Subtree, b"/"));
        assert!(covers(&root, PathScope::Subtree, b"/etc/shadow"));
        assert!(!covers(&root, PathScope::Exact, b"/etc"));
    }
}
