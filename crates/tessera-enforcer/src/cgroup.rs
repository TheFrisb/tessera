//! Cgroups: the kernel's way of naming a group of processes.
//!
//! A cgroup is a directory under `/sys/fs/cgroup`. A process placed in it stays there, and so does
//! everything it starts. That is why a cgroup is the holder of capabilities: the harness cannot
//! know which processes a shell command will spawn, but they all land in the same cgroup.

use std::{
    fs::{self, File},
    io,
    os::unix::fs::MetadataExt as _,
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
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

/// How long to wait for killed processes to disappear.
const KILL_TIMEOUT: Duration = Duration::from_secs(5);

/// A cgroup created by this process.
#[derive(Debug)]
pub struct Cgroup {
    path: PathBuf,
    id: CgroupId,
    /// The cgroup's directory, open and locked, if this is the cgroup of a run: see
    /// [`create_run`](Self::create_run).
    claim: Option<File>,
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
        Ok(Self {
            path,
            id,
            claim: None,
        })
    }

    /// Creates the cgroup of a run, `run_id` under `root`, which is created if missing, and
    /// first clears away what runs that died have left under `root`.
    ///
    /// A harness that is killed (`SIGKILL`, a crash) removes nothing: its call cgroups stay,
    /// and so may processes its tools left running, which nothing confines once the eBPF
    /// programs went with the harness. So a run keeps its cgroup's directory open and locked
    /// (`flock`) for as long as it lives. The kernel drops the lock when the process ends,
    /// however it ends. A run directory that can be locked belongs to nobody any more: its
    /// processes are killed and it is removed.
    ///
    /// Two harnesses that start in the same instant can meet between the making of a
    /// directory and its locking. Then one of them fails to start, with an error and nothing
    /// left behind. No call exists yet at that point, so nothing of a living run is killed.
    ///
    /// # Errors
    ///
    /// Fails if a directory cannot be created, for example because a run of that name exists,
    /// or if the new cgroup cannot be locked.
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

    /// The id the kernel side knows this cgroup by.
    pub const fn id(&self) -> CgroupId {
        self.id
    }

    /// The cgroup's directory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The file a process writes its id to in order to join the cgroup.
    pub fn procs_path(&self) -> PathBuf {
        self.path.join("cgroup.procs")
    }

    /// Kills every process in the cgroup, including ones being started at this moment.
    ///
    /// The kernel does this in one step (`cgroup.kill`), so a process cannot escape by forking
    /// faster than it is killed. The processes are gone a moment later, not on return.
    ///
    /// # Errors
    ///
    /// Fails if the control file cannot be written.
    pub fn kill(&self) -> Result<(), EnforcerError> {
        fs::write(self.path.join("cgroup.kill"), "1").map_err(|source| self.error(source))
    }

    /// Whether any live process is in the cgroup.
    ///
    /// # Errors
    ///
    /// Fails if the cgroup's state file cannot be read.
    pub fn is_populated(&self) -> Result<bool, EnforcerError> {
        let events = fs::read_to_string(self.path.join("cgroup.events"))
            .map_err(|source| self.error(source))?;
        Ok(events.lines().any(|line| line == "populated 1"))
    }

    /// Waits until no live process is left in the cgroup. This blocks.
    ///
    /// # Errors
    ///
    /// Fails if the cgroup's state cannot be read, or if processes are still there after five
    /// seconds.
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

/// Kills and removes the cgroups under `root` that belong to runs which no longer live: the
/// ones whose directory nobody holds locked. Best effort: what cannot be removed stays, and
/// the run that is starting is not stopped by another run's remains.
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
