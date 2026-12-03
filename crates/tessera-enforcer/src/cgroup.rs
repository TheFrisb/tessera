//! Cgroups. A process placed in one stays there, and so does everything it starts: that is
//! why a cgroup is the holder of capabilities.

use std::{
    fs::{self, File},
    io,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

use crate::EnforcerError;

/// The inode number of the cgroup's directory, which is also what the eBPF helper
/// `bpf_get_current_cgroup_id` returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CgroupId(u64);

impl CgroupId {
    pub const fn new(raw: u64) -> Self {
        Self(raw)
    }

    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

const KILL_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub struct Cgroup {
    path: PathBuf,
    id: CgroupId,
    /// The directory, open and locked, if this is the cgroup of a run: see `create_run`.
    claim: Option<File>,
}

impl Cgroup {
    /// `path` must lie inside a mounted cgroup v2 hierarchy.
    pub fn create(path: impl Into<PathBuf>) -> Result<Self, EnforcerError> {
        let path = path.into();
        let io_error = |source| EnforcerError::Cgroup {
            path: path.clone(),
            source,
        };
        fs::create_dir(&path).map_err(io_error)?;
        let id = CgroupId(fs::metadata(&path).map_err(io_error)?.ino());
        Ok(Self {
            path,
            id,
            claim: None,
        })
    }

    /// First clears away what dead runs left under `root`. A run keeps its directory locked
    /// (`flock`) while it lives; the kernel drops the lock when the process ends, however it ends.
    pub fn create_run(root: &Path, run_id: &str) -> Result<Self, EnforcerError> {
        fs::create_dir_all(root).map_err(|source| EnforcerError::Cgroup {
            path: root.to_owned(),
            source,
        })?;
        clear_dead_runs(root);
        let mut run = Self::create(root.join(run_id))?;
        let claimed = File::open(&run.path).and_then(|directory| {
            directory.try_lock().map_err(io::Error::from)?;
            Ok(directory)
        });
        match claimed {
            Ok(claim) => {
                run.claim = Some(claim);
                Ok(run)
            }
            Err(source) => {
                let path = run.path.clone();
                run.remove().ok();
                Err(EnforcerError::Cgroup { path, source })
            }
        }
    }

    pub const fn id(&self) -> CgroupId {
        self.id
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn procs_path(&self) -> PathBuf {
        self.path.join("cgroup.procs")
    }

    /// The kernel kills in one step (`cgroup.kill`), so a process cannot escape by forking faster
    /// than it is killed. The processes are gone a moment later, not on return.
    pub fn kill(&self) -> Result<(), EnforcerError> {
        fs::write(self.path.join("cgroup.kill"), "1").map_err(|source| self.error(source))
    }

    pub fn is_populated(&self) -> Result<bool, EnforcerError> {
        let events = fs::read_to_string(self.path.join("cgroup.events"))
            .map_err(|source| self.error(source))?;
        Ok(events.lines().any(|line| line == "populated 1"))
    }

    /// Blocks. Fails if processes are still there after `KILL_TIMEOUT`.
    #[expect(
        clippy::disallowed_methods,
        reason = "the methods of `Enforcer` are documented to block; they are not called on the async runtime"
    )]
    pub fn wait_until_empty(&self) -> Result<(), EnforcerError> {
        let deadline = Instant::now() + KILL_TIMEOUT;
        while self.is_populated()? {
            if Instant::now() > deadline {
                return Err(self.error(io::ErrorKind::TimedOut.into()));
            }
            thread::sleep(Duration::from_millis(1));
        }
        Ok(())
    }

    fn error(&self, source: io::Error) -> EnforcerError {
        EnforcerError::Cgroup {
            path: self.path.clone(),
            source,
        }
    }

    /// The kernel refuses while any process is still in the cgroup.
    pub fn remove(self) -> Result<(), EnforcerError> {
        fs::remove_dir(&self.path).map_err(|source| EnforcerError::Cgroup {
            path: self.path.clone(),
            source,
        })
    }
}

/// A dead run is one whose directory nobody holds locked. Best effort: what cannot be removed
/// stays.
fn clear_dead_runs(root: &Path) {
    let Ok(runs) = fs::read_dir(root) else {
        return;
    };
    for run in runs.flatten() {
        let path = run.path();
        // The cgroup above the runs has files of its own (`cgroup.procs`): not a run.
        if !path.is_dir() {
            continue;
        }
        let Ok(directory) = File::open(&path) else {
            continue;
        };
        // Locked: a harness lives and holds it.
        if directory.try_lock().is_err() {
            continue;
        }
        for call in fs::read_dir(&path).into_iter().flatten().flatten() {
            let call = call.path();
            if !call.is_dir() {
                continue;
            }
            let Ok(metadata) = fs::metadata(&call) else {
                continue;
            };
            let cgroup = Cgroup {
                path: call,
                id: CgroupId(metadata.ino()),
                claim: None,
            };
            cgroup.kill().ok();
            cgroup.wait_until_empty().ok();
            cgroup.remove().ok();
        }
        fs::remove_dir(&path).ok();
    }
}
