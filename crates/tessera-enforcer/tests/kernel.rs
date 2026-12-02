//! Tests that load real eBPF programs into a real kernel.
//!
//! They need root and a kernel with BPF LSM enabled, so they are ignored by default. Run them with
//! `just test-kernel`, which executes this file inside a throwaway virtual machine: a mistake in a
//! hook then freezes the VM and not the desktop.

#![expect(
    clippy::unwrap_used,
    reason = "helpers shared by tests may panic the way tests do"
)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use tessera_enforcer::{Cgroup, Hook, KernelEvent, KernelOffsets, LoadedPrograms, rights};

/// Runs `program` with `args` inside `cgroup` and waits for it to finish.
///
/// A shell moves itself into the cgroup and then replaces itself with the program, so the program
/// is in the cgroup from its first instruction.
fn run_in_cgroup(cgroup: &Cgroup, program: &str, args: &[&Path]) {
    let status = Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"echo $$ > "$0/cgroup.procs" && exec "$@""#)
        .arg(cgroup.path())
        .arg(program)
        .args(args)
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "{program} failed: {status}");
}

fn drain(programs: &mut LoadedPrograms) -> Vec<KernelEvent> {
    let mut events = Vec::new();
    while let Some(event) = programs.next_event().unwrap() {
        events.push(event);
    }
    events
}

fn unique_cgroup_path(test: &str) -> PathBuf {
    PathBuf::from(format!(
        "/sys/fs/cgroup/tessera-test-{test}-{}",
        std::process::id()
    ))
}

/// A program attaches and reports the opens made from a test cgroup,
/// and only those.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn file_open_reports_opens_from_a_managed_cgroup_only() {
    let offsets = KernelOffsets::from_running_kernel().unwrap();
    let mut programs = LoadedPrograms::load(&offsets).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let watched = dir.path().join("watched.txt");
    let unwatched = dir.path().join("unwatched.txt");
    fs::write(&watched, "inside\n").unwrap();
    fs::write(&unwatched, "outside\n").unwrap();
    // The kernel reports paths with symbolic links resolved.
    let watched = watched.canonicalize().unwrap();
    let unwatched = unwatched.canonicalize().unwrap();

    let cgroup = Cgroup::create(unique_cgroup_path("file-open")).unwrap();
    let cgroup_id = cgroup.id();
    programs.manage(cgroup_id).unwrap();

    run_in_cgroup(&cgroup, "cat", &[&watched]);
    // This process is not in the managed cgroup, so this read must go unreported.
    assert_eq!(fs::read_to_string(&unwatched).unwrap(), "outside\n");

    let events = drain(&mut programs);
    programs.unmanage(cgroup_id).unwrap();
    cgroup.remove().unwrap();

    assert!(!events.is_empty(), "no events at all");
    for event in &events {
        assert_eq!(
            event.cgroup, cgroup_id,
            "event from a foreign cgroup: {event:?}"
        );
        assert_eq!(event.hook, Hook::FileOpen);
        assert_eq!(event.error, None, "path resolution failed: {event:?}");
        assert_ne!(event.path, unwatched, "an unmanaged process was reported");
    }

    let read = events.iter().find(|event| event.path == watched);
    let read = read.unwrap_or_else(|| panic!("the read of {watched:?} is missing: {events:#?}"));
    // On an overlay file system the kernel opens a second, hidden file for every open. That one
    // has no real path and must not be reported.
    let same_name = events
        .iter()
        .filter(|event| event.path.file_name() == watched.file_name());
    assert_eq!(
        same_name.count(),
        1,
        "one open was reported more than once: {events:#?}"
    );
    assert_eq!(read.rights, rights::READ);
    assert_eq!(read.comm, "cat");

    // Assumption S3 of `docs/architecture.md`: the kernel's own open of a program it is about to
    // execute is reported as needing the execute right, and nothing else.
    let exec = events.iter().find(|event| event.path.ends_with("bin/cat"));
    let exec = exec.unwrap_or_else(|| panic!("the exec of cat is missing: {events:#?}"));
    assert_eq!(exec.rights, rights::EXEC);
}

/// A process that writes is reported as needing the write right, and a managed cgroup that is
/// released again goes quiet.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn file_open_reports_writes_and_stops_after_unmanage() {
    let offsets = KernelOffsets::from_running_kernel().unwrap();
    let mut programs = LoadedPrograms::load(&offsets).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().canonicalize().unwrap().join("written.txt");

    let cgroup = Cgroup::create(unique_cgroup_path("write")).unwrap();
    let cgroup_id = cgroup.id();
    programs.manage(cgroup_id).unwrap();
    run_in_cgroup(&cgroup, "touch", &[&target]);
    let while_managed = drain(&mut programs);

    programs.unmanage(cgroup_id).unwrap();
    run_in_cgroup(&cgroup, "touch", &[&target]);
    let after_unmanage = drain(&mut programs);
    cgroup.remove().unwrap();

    let write = while_managed.iter().find(|event| event.path == target);
    let write = write.unwrap_or_else(|| panic!("the write is missing: {while_managed:#?}"));
    assert_eq!(write.cgroup, cgroup_id);
    assert_ne!(
        write.rights & rights::WRITE,
        0,
        "not reported as a write: {write:?}"
    );

    assert!(
        after_unmanage.is_empty(),
        "events after unmanage: {after_unmanage:#?}"
    );
}
