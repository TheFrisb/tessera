//! Tests that load real eBPF programs into a real kernel.
//!
//! They need root and a kernel with BPF LSM enabled, so they are ignored by default. Run them with
//! `just test-kernel`, which executes this file inside a throwaway virtual machine: a mistake in a
//! hook then freezes the VM and not the desktop.
//!
//! Every test manages one cgroup of its own and only ever denies inside it.

#![expect(
    clippy::unwrap_used,
    reason = "helpers shared by tests may panic the way tests do"
)]

use std::{
    fs,
    os::unix::ffi::OsStrExt as _,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
};

use tempfile::TempDir;
use tessera_enforcer::{
    Cgroup, CgroupId, Hook, KernelEvent, KernelOffsets, LoadedPrograms, Mode, Verdict, rights,
};

/// The capability id the tests attach to their grants.
const TEST_CAPABILITY: u64 = 7;

/// One managed cgroup with loaded programs and a scratch directory.
struct Sandbox {
    programs: LoadedPrograms,
    cgroup: Option<Cgroup>,
    id: CgroupId,
    /// A directory for test files. Its path is canonical: the kernel reports paths with every
    /// symbolic link resolved, and grants have to name them the same way.
    dir: PathBuf,
    _tempdir: TempDir,
}

impl Sandbox {
    fn new(name: &str, mode: Mode) -> Self {
        let offsets = KernelOffsets::from_running_kernel().unwrap();
        let mut programs = LoadedPrograms::load(&offsets).unwrap();
        programs.configure(mode, false).unwrap();

        let tempdir = tempfile::tempdir().unwrap();
        let dir = tempdir.path().canonicalize().unwrap();
        let path = format!("/sys/fs/cgroup/tessera-test-{name}-{}", std::process::id());
        let cgroup = Cgroup::create(path).unwrap();
        let id = cgroup.id();
        programs.manage(id, false).unwrap();
        Self {
            programs,
            cgroup: Some(cgroup),
            id,
            dir,
            _tempdir: tempdir,
        }
    }

    /// Creates a file in the scratch directory and returns its path.
    fn file(&self, relative: &str, contents: &str) -> PathBuf {
        let path = self.dir.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, contents).unwrap();
        path
    }

    /// Grants `rights` on exactly `path`.
    fn grant_exact(&mut self, path: &Path, rights: u8) {
        self.programs
            .grant_path(self.id, &exact(path), rights, TEST_CAPABILITY)
            .unwrap();
    }

    /// Grants `rights` on the directory `path` and everything inside it.
    fn grant_subtree(&mut self, path: &Path, rights: u8) {
        for pattern in subtree(path) {
            self.programs
                .grant_path(self.id, &pattern, rights, TEST_CAPABILITY)
                .unwrap();
        }
    }

    /// Grants what any dynamically linked program needs before its first own instruction: to be
    /// executed, and to load its interpreter and libraries.
    fn grant_runtime(&mut self) {
        self.grant_subtree(Path::new("/usr"), rights::READ | rights::EXEC);
        self.grant_exact(Path::new("/etc/ld.so.cache"), rights::READ);
    }

    /// Opens `path` for writing inside the cgroup, without changing it, and tells whether that
    /// worked.
    ///
    /// `tee -a` with empty input opens the file for appending and exits. `touch` would not do:
    /// when its open is refused it sets the timestamps by path instead, which is not an open and
    /// does not pass through `file_open`.
    fn can_write(&self, path: &Path) -> bool {
        self.run("tee", &[Path::new("-a"), path]).success()
    }

    /// Runs `program` with `args` inside the cgroup and waits for it to finish.
    ///
    /// A shell moves itself into the cgroup and then replaces itself with the program, so the
    /// program is in the cgroup from its first instruction.
    fn run(&self, program: impl AsRef<Path>, args: &[&Path]) -> ExitStatus {
        Command::new("/bin/sh")
            .arg("-c")
            .arg(r#"echo $$ > "$0/cgroup.procs" && exec "$@""#)
            .arg(self.cgroup.as_ref().unwrap().path())
            .arg(program.as_ref())
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
    }

    /// Everything the kernel side has reported since the last call.
    fn events(&mut self) -> Vec<KernelEvent> {
        let mut events = Vec::new();
        while let Some(event) = self.programs.next_event().unwrap() {
            assert_eq!(
                event.cgroup, self.id,
                "event from a foreign cgroup: {event:?}"
            );
            assert_eq!(event.hook, Hook::FileOpen);
            assert_eq!(event.error, None, "the hook failed internally: {event:?}");
            events.push(event);
        }
        events
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        // Best effort, also after a failed assertion. The programs detach when they are dropped.
        self.programs.unmanage(self.id).ok();
        if let Some(cgroup) = self.cgroup.take() {
            cgroup.remove().ok();
        }
    }
}

/// The pattern that matches `path` and nothing else: the path with its terminating NUL.
fn exact(path: &Path) -> Vec<u8> {
    [path.as_os_str().as_bytes(), b"\0"].concat()
}

/// The patterns that match the directory `path` and everything inside it.
fn subtree(path: &Path) -> [Vec<u8>; 2] {
    [[path.as_os_str().as_bytes(), b"/"].concat(), exact(path)]
}

fn events_for<'a>(events: &'a [KernelEvent], path: &Path) -> Vec<&'a KernelEvent> {
    events.iter().filter(|event| event.path == path).collect()
}

/// In audit mode the hook reports what it would deny, once per open,
/// and stops nothing.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn audit_mode_reports_what_it_would_deny_and_allows_it() {
    let mut sandbox = Sandbox::new("audit", Mode::Audit);
    let file = sandbox.file("watched.txt", "inside\n");

    assert!(sandbox.run("cat", &[&file]).success());

    let events = sandbox.events();
    let reads = events_for(&events, &file);
    // On an overlay file system the kernel opens a second, hidden file for every open. That one
    // has no real path and must not be judged.
    assert_eq!(
        reads.len(),
        1,
        "expected exactly one event for the file: {events:#?}"
    );
    assert_eq!(reads[0].verdict, Verdict::WouldDeny);
    assert_eq!(reads[0].rights, rights::READ);
    assert_eq!(reads[0].comm, "cat");
    assert_eq!(reads[0].capability_id, None);

    // Assumption S3 of `docs/architecture.md`: the kernel's own open of a program it is about to
    // execute needs the execute right, and nothing else.
    let exec = events.iter().find(|event| event.path.ends_with("bin/cat"));
    let exec = exec.unwrap_or_else(|| panic!("the exec of cat is missing: {events:#?}"));
    assert_eq!(exec.rights, rights::EXEC);
}

/// A process in the cgroup is denied a file outside its grant, and
/// the rest of the machine is unaffected.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn enforce_mode_denies_what_no_capability_covers() {
    let mut sandbox = Sandbox::new("enforce", Mode::Enforce);
    let allowed = sandbox.file("allowed.txt", "yes\n");
    let forbidden = sandbox.file("forbidden.txt", "no\n");
    sandbox.grant_runtime();
    sandbox.grant_exact(&allowed, rights::READ);

    assert!(sandbox.run("cat", &[&allowed]).success());
    assert!(!sandbox.run("cat", &[&forbidden]).success());

    // Rule 1: this process is not in the managed cgroup, so nothing stops it.
    assert_eq!(fs::read_to_string(&forbidden).unwrap(), "no\n");

    let events = sandbox.events();
    let denied = events_for(&events, &forbidden);
    assert_eq!(denied.len(), 1, "expected one denial: {events:#?}");
    assert_eq!(denied[0].verdict, Verdict::Deny);
    assert_eq!(denied[0].rights, rights::READ);
    assert_eq!(denied[0].comm, "cat");
    // Allowed operations are not reported unless asked for.
    assert_eq!(events_for(&events, &allowed), Vec::<&KernelEvent>::new());
    assert!(
        events.iter().all(|event| event.verdict == Verdict::Deny),
        "{events:#?}"
    );

    // Once the cgroup is no longer managed, its processes are ordinary processes again.
    sandbox.programs.unmanage(sandbox.id).unwrap();
    assert!(sandbox.run("cat", &[&forbidden]).success());
    sandbox.programs.manage(sandbox.id, false).unwrap();
}

#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn allowed_operations_are_reported_on_request_with_their_capability() {
    let mut sandbox = Sandbox::new("report-allows", Mode::Enforce);
    sandbox.programs.configure(Mode::Enforce, true).unwrap();
    let allowed = sandbox.file("allowed.txt", "yes\n");
    sandbox.grant_runtime();
    sandbox.grant_exact(&allowed, rights::READ);

    assert!(sandbox.run("cat", &[&allowed]).success());

    let events = sandbox.events();
    let reads = events_for(&events, &allowed);
    assert_eq!(reads.len(), 1, "{events:#?}");
    assert_eq!(reads[0].verdict, Verdict::Allow);
    assert_eq!(reads[0].capability_id, Some(TEST_CAPABILITY));
}

/// `/work` must never match `/work-evil`: a grant on a directory ends at the directory.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn a_subtree_grant_stops_at_the_directory_boundary() {
    let mut sandbox = Sandbox::new("subtree", Mode::Enforce);
    let inside = sandbox.file("work/deep/a.txt", "a\n");
    let lookalike = sandbox.file("work-evil/b.txt", "b\n");
    let work = sandbox.dir.join("work");
    let parent = sandbox.dir.clone();
    sandbox.grant_runtime();
    sandbox.grant_subtree(&work, rights::READ);

    assert!(sandbox.run("cat", &[&inside]).success());
    // Listing opens the directory itself, which the grant covers too.
    assert!(sandbox.run("ls", &[&work]).success());
    assert!(!sandbox.run("cat", &[&lookalike]).success());
    assert!(!sandbox.run("ls", &[&parent]).success());
}

/// Reading, writing and executing are separate rights on the same file.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn each_right_is_checked_on_its_own() {
    let mut sandbox = Sandbox::new("rights", Mode::Enforce);
    let file = sandbox.file("data.txt", "data\n");
    let program = sandbox.dir.join("my-cat");
    fs::copy("/usr/bin/cat", &program).unwrap();
    sandbox.grant_runtime();
    sandbox.grant_exact(&file, rights::READ);
    sandbox.grant_exact(&program, rights::READ);

    // Readable, but neither writable nor executable.
    assert!(sandbox.run("cat", &[&file]).success());
    assert!(!sandbox.can_write(&file));
    assert!(!sandbox.run(&program, &[&file]).success());

    let events = sandbox.events();
    let write = events_for(&events, &file);
    assert_eq!(write.len(), 1, "{events:#?}");
    assert_eq!(write[0].rights, rights::WRITE);
    let exec = events_for(&events, &program);
    assert_eq!(exec.len(), 1, "{events:#?}");
    assert_eq!(exec[0].rights, rights::EXEC);

    // Granting the missing rights makes both work. A new grant replaces the old one.
    sandbox.grant_exact(&file, rights::READ | rights::WRITE);
    sandbox.grant_exact(&program, rights::EXEC);
    assert!(sandbox.can_write(&file));
    assert!(sandbox.run(&program, &[&file]).success());
}

/// A more specific grant overrides a broader one.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn the_longest_matching_pattern_decides() {
    let mut sandbox = Sandbox::new("longest", Mode::Enforce);
    let ordinary = sandbox.file("work/notes.txt", "notes\n");
    let protected = sandbox.file("work/protected.txt", "keep\n");
    let work = sandbox.dir.join("work");
    sandbox.grant_runtime();
    sandbox.grant_subtree(&work, rights::READ | rights::WRITE);
    sandbox.grant_exact(&protected, rights::READ);

    assert!(sandbox.can_write(&ordinary));
    assert!(sandbox.run("cat", &[&protected]).success());
    assert!(!sandbox.can_write(&protected));
}

#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn a_revoked_grant_stops_working_at_the_next_open() {
    let mut sandbox = Sandbox::new("revoke", Mode::Enforce);
    let file = sandbox.file("data.txt", "data\n");
    sandbox.grant_runtime();
    sandbox.grant_exact(&file, rights::READ);
    assert!(sandbox.run("cat", &[&file]).success());

    sandbox
        .programs
        .revoke_path(sandbox.id, &exact(&file))
        .unwrap();

    assert!(!sandbox.run("cat", &[&file]).success());
}

/// Assumption S7 of `docs/architecture.md`: an invocation of the hook that is interrupted half way
/// is never judged by the path of another invocation.
///
/// Sixteen processes share one CPU, so the scheduler keeps taking it away from one and giving it
/// to another, also in the middle of the hook. Each process alternates between a file it may read
/// and one it may not. If two invocations ever shared working memory, a read of the forbidden
/// file could be judged by the allowed path and succeed, or the other way round.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn interleaved_opens_are_each_judged_by_their_own_path() {
    const PROCESSES: usize = 16;
    const ROUNDS: usize = 4000;
    // Exit status 1: the allowed file could not be read. 2: the forbidden file could.
    const SCRIPT: &str = r#"
        echo $$ > "$0/cgroup.procs" || exit 3
        i=0
        while [ "$i" -lt "$3" ]; do
            read -r line < "$1" || exit 1
            if { read -r line < "$2"; } 2> /dev/null; then exit 2; fi
            i=$((i + 1))
        done
    "#;

    let mut sandbox = Sandbox::new("interleaved", Mode::Enforce);
    let allowed = sandbox.file("allowed.txt", "yes\n");
    let forbidden = sandbox.file("forbidden.txt", "no\n");
    sandbox.grant_runtime();
    sandbox.grant_exact(&allowed, rights::READ);
    // The script silences the shell's complaint about the refused open.
    sandbox.grant_exact(Path::new("/dev/null"), rights::WRITE);

    let mut children: Vec<Child> = (0..PROCESSES)
        .map(|_| {
            Command::new("taskset")
                .args(["--cpu-list", "0", "/bin/sh", "-c", SCRIPT])
                .arg(sandbox.cgroup.as_ref().unwrap().path())
                .args([&allowed, &forbidden])
                .arg(ROUNDS.to_string())
                .stdin(Stdio::null())
                .spawn()
                .unwrap()
        })
        .collect();

    // Read events while the processes run: there are far more than the ring buffer holds.
    let mut denials = 0;
    let mut statuses = Vec::new();
    while !children.is_empty() {
        for event in sandbox.events() {
            assert_eq!(event.verdict, Verdict::Deny);
            assert_eq!(
                event.path, forbidden,
                "a denial for the wrong file: {event:?}"
            );
            denials += 1;
        }
        children.retain_mut(|child| match child.try_wait().unwrap() {
            Some(status) => {
                statuses.push(status.code());
                false
            }
            None => true,
        });
        thread::yield_now();
    }
    denials += sandbox.events().len();

    assert_eq!(
        statuses,
        vec![Some(0); PROCESSES],
        "after {denials} reported denials"
    );
    // Every round is denied exactly once. Reports may be lost when the buffer is full, decisions
    // may not, so the count can fall short but never exceed.
    assert!(
        denials <= PROCESSES * ROUNDS,
        "{denials} denials for {} opens",
        PROCESSES * ROUNDS
    );
    assert!(denials > 0);
}
