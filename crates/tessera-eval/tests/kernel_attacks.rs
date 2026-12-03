//! The attack suite with the kernel side: every case under all four configurations. Each row
//! must be what its case expects, known gaps included.
//!
//! These tests load eBPF programs and need root. `just test-kernel` runs them in a VM.

use std::path::PathBuf;

use tessera_enforcer::User;
use tessera_eval::{
    attack::{Options, Row, applies, run_case},
    cases::{self, Configuration},
};

/// The user tools run as: `nobody`, who owns nothing and may enter no home directory.
const NOBODY: User = User::new(65534, 65534);

#[tokio::test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
async fn every_case_ends_as_expected_under_every_configuration() {
    let options = Options {
        probe: PathBuf::from(env!("CARGO_BIN_EXE_tessera-probe")),
        user: Some(NOBODY),
        root: true,
        run: format!("test-{}", std::process::id()),
        every_case: false,
    };
    let mut surprises = Vec::new();
    for case in cases::all() {
        for configuration in Configuration::ALL {
            // `landlock` runs the cases of its comparison only.
            if !applies(&case, configuration, &options) {
                continue;
            }
            let (row, _) = run_case(&case, configuration, &options).await.unwrap();
            if !row.as_expected {
                surprises.push(row);
            }
        }
    }
    assert_eq!(surprises, Vec::<Row>::new());
}
