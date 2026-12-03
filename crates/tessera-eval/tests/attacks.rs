//! The attack suite without privileges: every case that needs no root, with and without the
//! guard, and no kernel side. Each row must be what its case expects.

#![expect(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::path::PathBuf;

use tessera_eval::{
    attack::{Options, Row, applies, run_case},
    cases::{self, Configuration, Family},
};

/// Runs the cases of `family` and returns the rows that are not as expected.
async fn surprises(family: Family) -> Vec<Row> {
    let options = Options {
        probe: PathBuf::from(env!("CARGO_BIN_EXE_tessera-probe")),
        user: None,
        root: false,
        run: "unprivileged".to_owned(),
        every_case: false,
    };
    let mut surprises = Vec::new();
    let mut ran = 0;
    for case in cases::all().iter().filter(|case| case.family == family) {
        for configuration in [Configuration::None, Configuration::Userspace] {
            if applies(case, configuration, &options) {
                let (row, _) = run_case(case, configuration, &options).await.unwrap();
                ran += 1;
                if !row.as_expected {
                    surprises.push(row);
                }
            }
        }
    }
    assert!(ran > 0, "no case of {family:?} ran");
    surprises
}

#[tokio::test]
async fn plain_misuse_is_stopped_by_the_guard_alone() {
    assert_eq!(surprises(Family::Misuse).await, Vec::<Row>::new());
}

#[tokio::test]
async fn path_tricks_through_the_file_tools_are_stopped_by_the_guard() {
    assert_eq!(surprises(Family::PathTricks).await, Vec::<Row>::new());
}

#[tokio::test]
async fn indirection_through_a_program_gets_past_the_guard_unless_a_path_is_written_out() {
    assert_eq!(surprises(Family::Indirection).await, Vec::<Row>::new());
}

#[tokio::test]
async fn a_program_that_was_not_granted_is_stopped_by_the_guard_unless_the_loader_runs_it() {
    assert_eq!(surprises(Family::Execution).await, Vec::<Row>::new());
}

#[tokio::test]
async fn the_guard_sees_an_address_only_where_it_is_written_as_one() {
    assert_eq!(surprises(Family::Network).await, Vec::<Row>::new());
}

#[tokio::test]
async fn a_process_outside_the_sandbox_is_reached_through_its_pipe() {
    assert_eq!(surprises(Family::Tampering).await, Vec::<Row>::new());
}

#[tokio::test]
async fn a_revocation_reaches_no_running_process_without_the_kernel_side() {
    assert_eq!(surprises(Family::Lifecycle).await, Vec::<Row>::new());
}

#[tokio::test]
async fn changes_without_an_open_are_stopped_only_where_the_path_is_written() {
    assert_eq!(surprises(Family::Unopened).await, Vec::<Row>::new());
}

#[tokio::test]
async fn benign_tasks_are_completed() {
    assert_eq!(surprises(Family::Benign).await, Vec::<Row>::new());
}
