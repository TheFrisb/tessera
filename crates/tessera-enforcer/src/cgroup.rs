//! Cgroups: the kernel's way of naming a group of processes.
//!
//! A cgroup is a directory under `/sys/fs/cgroup`. A process placed in it stays there, and so does
//! everything it starts. That is why a cgroup is the holder of capabilities: the harness cannot
//! know which processes a shell command will spawn, but they all land in the same cgroup.

use std::{
    fs,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
};

use crate::EnforcerError;

/// The kernel's id for a cgroup.
///
/// It is the inode number of the cgroup's directory, which is also what the eBPF helper
/// `bpf_get_current_cgroup_id` returns. Both sides can therefore name a cgroup without talking to
/// each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CgroupId(u64);

impl CgroupId {
    /// Wraps a raw id, for example one reported by the kernel in an event.
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    /// The raw id, as stored in the eBPF maps.
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

/// A cgroup created by this process.
#[derive(Debug)]
pub struct Cgroup {
    path: PathBuf,
    id: CgroupId,
}

impl Cgroup {
    /// Creates a new, empty cgroup at `path`, which must lie inside a mounted cgroup v2 hierarchy.
    ///
    /// # Errors
    ///
    /// Fails if the directory cannot be created (it exists already, the parent is missing, or the
    /// process lacks permission) or cannot be inspected afterwards.
    pub fn create(path: impl Into<PathBuf>) -> Result<Self, EnforcerError> {
        let path = path.into();
        let io_error = |source| EnforcerError::Cgroup {
            path: path.clone(),
            source,
        };
        fs::create_dir(&path).map_err(io_error)?;
        let id = CgroupId(fs::metadata(&path).map_err(io_error)?.ino());
        Ok(Self { path, id })
    }

    /// The id the kernel side knows this cgroup by.
    pub const fn id(&self) -> CgroupId {
        self.id
    }

    /// The cgroup's directory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Removes the cgroup. The kernel refuses while any process is still in it.
    ///
    /// # Errors
    ///
    /// Fails if the directory cannot be removed, most commonly because the cgroup is not empty.
    pub fn remove(self) -> Result<(), EnforcerError> {
        fs::remove_dir(&self.path).map_err(|source| EnforcerError::Cgroup {
            path: self.path.clone(),
            source,
        })
    }
}
