//! The baseline enforcer, which needs no privileges.

use std::{os::unix::process::ExitStatusExt as _, process::Stdio};

use tessera_cap::ToolCallId;
use tessera_enforcer::{Enforcer, NoEnforcer, Reports};

#[test]
fn a_command_runs_and_can_no_longer_gain_privileges() {
    let enforcer = NoEnforcer::new(None);
    let sandbox = enforcer.begin_call(ToolCallId::new(1), &[]).unwrap();

    // The kernel shows the flag set by `PR_SET_NO_NEW_PRIVS` in the process status.
    let output = sandbox
        .command("grep")
        .unwrap()
        .args(["NoNewPrivs", "/proc/self/status"])
        .stderr(Stdio::null())
        .output()
        .unwrap();

    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout)
            .split_whitespace()
            .last(),
        Some("1")
    );
    enforcer.end_call(sandbox).unwrap();
}

#[test]
fn nothing_is_confined_and_nothing_is_reported() {
    let enforcer = NoEnforcer::new(None);
    let sandbox = enforcer.begin_call(ToolCallId::new(1), &[]).unwrap();

    // No capability at all, and the file can be read anyway.
    let status = sandbox
        .command("cat")
        .unwrap()
        .arg("/etc/hostname")
        .stdout(Stdio::null())
        .status();

    assert!(status.unwrap().success());
    enforcer.update_call(ToolCallId::new(1), &[]).unwrap();
    assert_eq!(enforcer.take_events().unwrap(), Reports::default());
    enforcer.end_call(sandbox).unwrap();
}

/// The kernel sends the "parent died" signal when the *thread* that started a process exits, not
/// only when the whole harness does. The harness must therefore start tools from a thread that
/// outlives the call. This test pins that behaviour down, and shows that the signal is armed.
#[test]
fn a_process_is_killed_when_the_thread_that_started_it_ends() {
    let enforcer = NoEnforcer::new(None);
    let sandbox = enforcer.begin_call(ToolCallId::new(1), &[]).unwrap();

    let mut child = std::thread::spawn(move || {
        sandbox
            .command("sleep")
            .unwrap()
            .arg("600")
            .spawn()
            .unwrap()
    })
    .join()
    .unwrap();

    assert_eq!(child.wait().unwrap().signal(), Some(9));
}
