//! The benchmarks with the kernel side, with few repetitions: every condition is measured in
//! every round, every refused open is refused and reported, every revocation and grant reaches
//! the running probe, a change of other capabilities reaches nothing it should not, the whole
//! programs are refused nothing, and the kernel's own count of the programs' runs is taken.
//!
//! These tests load eBPF programs and need root. `just test-kernel` runs them in a VM.

use std::{path::PathBuf, sync::atomic::AtomicBool};

use tessera_enforcer::{LandlockEnforcer, User};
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
        kernel_stats: true,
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
    // Two rounds of two runs.
    for condition in ["unloaded", "outside", "inside"] {
        for operation in ["open", "connect", "send", "spawn"] {
            assert_eq!(
                runs(operation, condition),
                4,
                "{operation} under {condition}"
            );
        }
    }
    // A refused open can only be measured where something refuses.
    assert_eq!(runs("open-denied", "inside"), 4);
    assert_eq!(runs("open-denied", "outside"), 0);
    // Landlock is the comparison for an open, allowed and refused, and for nothing else.
    let landlock = LandlockEnforcer::is_offered();
    for (operation, measured) in [("open", 4), ("open-denied", 4), ("connect", 0)] {
        let expected = if landlock { measured } else { 0 };
        assert_eq!(runs(operation, "landlock"), expected, "{operation}");
    }
    // Each round goes through the conditions once, each at a place of its own.
    for round in [1, 2] {
        let mut places: Vec<(u32, &str)> = results
            .samples
            .iter()
            .filter(|sample| sample.round == round)
            .map(|sample| (sample.position, sample.condition))
            .collect();
        places.sort_unstable();
        places.dedup();
        let positions: Vec<u32> = places.iter().map(|(position, _)| *position).collect();
        let expected: &[u32] = if landlock { &[1, 2, 3, 4] } else { &[1, 2, 3] };
        assert_eq!(positions, expected, "{places:?}");
    }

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
    // Twenty changes for each number of capabilities held.
    assert_eq!(results.flips.len(), 1 + 20 * bench::HELD.len());
    for (index, flip) in results.flips[1..].iter().enumerate() {
        let Flip::Latency {
            capabilities,
            revoke_ns,
            grant_ns,
            ..
        } = flip
        else {
            panic!("{flip:?} is not a latency");
        };
        assert_eq!(*capabilities, bench::HELD[index / 20]);
        // Generous: this is a virtual machine. A change that took a second did not arrive.
        assert!(
            *revoke_ns < 1_000_000_000 && *grant_ns < 1_000_000_000,
            "{flip:?}"
        );
    }
    assert_eq!(results.machine["pinned_cpu"], 0);

    // An open is measured with each number of capabilities held and each length of path, and
    // none of the rules beside the path refuses it.
    let mut lengths: Vec<usize> = results
        .scaling
        .iter()
        .filter_map(|sample| sample.path_bytes)
        .collect();
    lengths.sort_unstable();
    lengths.dedup();
    assert_eq!(lengths.len(), 3, "{lengths:?}");
    assert_eq!(lengths[1..], bench::PATH_BYTES);
    for size in bench::HELD {
        for length in &lengths {
            let measured: Vec<_> = results
                .scaling
                .iter()
                .filter(|sample| {
                    sample.capabilities == Some(size) && sample.path_bytes == Some(*length)
                })
                .collect();
            assert_eq!(measured.len(), 4, "{size} capabilities, {length} bytes");
            assert!(
                measured.iter().all(|sample| sample.reported == Some(0)),
                "{measured:?}"
            );
        }
    }
    // The harness's work on a call is timed for each number of capabilities.
    for size in bench::HELD {
        let timed = results
            .calls
            .iter()
            .filter(|cost| cost.capabilities == size);
        assert_eq!(timed.count(), 2, "{size} capabilities");
    }
    assert!(results.calls.iter().all(|cost| cost.begin_ns > 1_000));
    // While another capability came and went, the probe kept what it had and gained nothing.
    assert_eq!(results.churn.len(), 2 * bench::CHURNED.len());
    for churn in &results.churn {
        assert_eq!(churn.changes, 100, "{churn:?}");
        assert!(churn.opens > 0 && churn.denied_tries > 0, "{churn:?}");
        assert_eq!(
            (churn.wrong_refusals, churn.wrong_allows),
            (0, 0),
            "{churn:?}"
        );
    }
    let changed: Vec<&str> = results.churn.iter().map(|churn| churn.change).collect();
    assert!(changed.contains(&"unrelated") && changed.contains(&"overlapping"));
    // The kernel counted its own program on the hook an open passes, at least once for every
    // open the probe made.
    let opens = results
        .kernel_stats
        .iter()
        .filter(|runs| runs.operation == "open" && runs.program == "file_open");
    let opens: Vec<_> = opens.collect();
    assert_eq!(opens.len(), 2, "{:?}", results.kernel_stats);
    for runs in opens {
        assert!(
            runs.run_count >= runs.operations && runs.run_time_ns > 0,
            "{runs:?}"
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
        let once = ["unpack", "search", "run-per-file", "compute"];
        assert_eq!(programs, [once, once].concat(), "{condition}");
        let calls = results
            .setups
            .iter()
            .filter(|setup| setup.condition == condition);
        assert_eq!(calls.count(), 6, "{condition}");
    }
    // The set-up of a call is measured under Landlock too, where there is Landlock.
    let under_landlock = |setup: &&bench::Setup| setup.condition == "landlock";
    let expected = if landlock { 6 } else { 0 };
    assert_eq!(
        results.setups.iter().filter(under_landlock).count(),
        expected
    );
    // Without a mechanism there is nothing to do when a call begins and ends.
    assert!(results.setups.iter().all(|setup| {
        setup.condition == "unloaded" || (setup.begin_ns > 1_000 && setup.end_ns > 1_000)
    }));
}
