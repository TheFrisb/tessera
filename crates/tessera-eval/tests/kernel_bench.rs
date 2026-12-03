//! The benchmarks with the kernel side, with few repetitions: every condition is measured,
//! every refused open is refused and reported, every revocation and grant reaches the
//! running probe, and the whole programs are refused nothing.
//!
//! These tests load eBPF programs and need root. `just test-kernel` runs them in a VM.

use std::{path::PathBuf, sync::atomic::AtomicBool};

use tessera_enforcer::User;
use tessera_eval::bench::{self, Counts, Flip, Options, Part};

/// The user the probe runs as: `nobody`, who owns nothing and may enter no home directory.
const NOBODY: User = User::new(65534, 65534);

#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn every_condition_is_measured_and_every_change_reaches_the_probe() {
    let counts = Counts::QUICK;
    let options = Options {
        probe: PathBuf::from(env!("CARGO_BIN_EXE_tessera-probe")),
        user: Some(NOBODY),
        root: true,
        run: format!("test-{}", std::process::id()),
        cpu: 0,
        counts,
        parts: Part::ALL.to_vec(),
    };
    let stop = AtomicBool::new(false);
    let results = bench::run(&options, &stop, &mut |_| {}).unwrap();

    let runs = |operation: &str, condition: &str| {
        let matching = results
            .samples
            .iter()
            .filter(|sample| sample.operation == operation && sample.condition == condition);
        matching.count()
    };
    for condition in ["unloaded", "outside", "inside"] {
        for operation in ["open", "connect", "spawn"] {
            assert_eq!(
                runs(operation, condition),
                3,
                "{operation} under {condition}"
            );
        }
    }
    // A refused open can only be measured where something refuses.
    assert_eq!(runs("open-denied", "inside"), 3);
    assert_eq!(runs("open-denied", "outside"), 0);

    for sample in &results.samples {
        let expected = match (sample.condition, sample.operation) {
            // Every refusal of a run was reported, and nothing was lost.
            ("inside", "open-denied") => Some(usize::try_from(counts.open_denied).unwrap()),
            // What is allowed is not reported.
            ("inside", _) => Some(0),
            _ => None,
        };
        assert_eq!(sample.reported, expected, "{sample:?}");
    }

    let stale = Flip::Stale {
        enforcer: "none",
        waited_ns: 200_000_000,
        refused: false,
    };
    assert_eq!(results.flips.first(), Some(&stale));
    assert_eq!(results.flips.len(), 21);
    for flip in &results.flips[1..] {
        let Flip::Latency {
            revoke_ns,
            grant_ns,
            ..
        } = flip
        else {
            panic!("{flip:?} is not a latency");
        };
        // Generous: this is a virtual machine. A change that took a second did not arrive.
        assert!(
            *revoke_ns < 1_000_000_000 && *grant_ns < 1_000_000_000,
            "{flip:?}"
        );
    }
    assert_eq!(results.machine["pinned_cpu"], 0);

    // An open is measured with each number of capabilities held, and none of them refuses it.
    for size in bench::HELD {
        let measured: Vec<_> = results
            .scaling
            .iter()
            .filter(|sample| sample.capabilities == Some(size))
            .collect();
        assert_eq!(measured.len(), 3, "{size} capabilities");
        assert!(
            measured.iter().all(|sample| sample.reported == Some(0)),
            "{measured:?}"
        );
    }
    // Every whole program ran under both conditions: one that is refused anything inside a
    // call stops the run with an error.
    for condition in ["unloaded", "inside"] {
        let programs: Vec<&str> = results
            .workloads
            .iter()
            .filter(|workload| workload.condition == condition)
            .map(|workload| workload.workload)
            .collect();
        assert_eq!(
            programs,
            ["unpack", "search", "run-per-file"],
            "{condition}"
        );
        let calls = results
            .setups
            .iter()
            .filter(|setup| setup.condition == condition);
        assert_eq!(calls.count(), 5, "{condition}");
    }
    // Only the kernel side has anything to do when a call begins and ends.
    assert!(results.setups.iter().all(|setup| {
        setup.condition == "unloaded" || (setup.begin_ns > 1_000 && setup.end_ns > 1_000)
    }));
}
