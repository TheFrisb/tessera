//! The benchmarks without privileges: the probe's timing commands, and a whole run of what
//! needs no kernel side. The numbers mean nothing here; the test is that the parts fit.

#![expect(clippy::unwrap_used, reason = "a test fails by panicking")]

use std::{
    io::Write as _,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::AtomicBool,
};

use serde_json::{Value, json};
use tessera_eval::bench::{self, Counts, Flip, Options, Part};

const PROBE: &str = env!("CARGO_BIN_EXE_tessera-probe");

fn options() -> Options {
    Options {
        probe: PathBuf::from(PROBE),
        user: None,
        root: false,
        run: "unprivileged".to_owned(),
        cpu: 0,
        counts: Counts::QUICK,
        parts: Part::ALL.to_vec(),
    }
}

/// Runs the probe to its end with nothing on its input, which it takes for "go".
fn probe(arguments: &[&str]) -> (bool, String, String) {
    let output = Command::new(PROBE)
        .args(arguments)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    (
        output.status.success(),
        String::from_utf8(output.stdout).unwrap(),
        String::from_utf8(output.stderr).unwrap(),
    )
}

#[test]
fn the_probe_times_runs_of_an_operation() {
    let (ok, out, _) = probe(&["open", "/dev/null", "2", "50"]);
    assert!(ok);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 3, "{out}");
    assert_eq!(lines[0], "ready");
    for line in &lines[1..] {
        let timing: Value = serde_json::from_str(line).unwrap();
        assert_eq!(timing["iterations"], 50);
        assert!(timing["nanoseconds"].as_u64().unwrap() > 0);
    }

    let (ok, out, _) = probe(&["spawn", "/usr/bin/true", "1", "3"]);
    assert!(ok && out.lines().count() == 2, "{out}");
}

#[test]
fn the_probe_says_why_it_stops() {
    // An open that is allowed is not what `open-denied` measures.
    let (ok, _, said) = probe(&["open-denied", "/dev/null", "1", "5"]);
    assert!(!ok && said.contains("the open was allowed"), "{said}");
    let (ok, _, said) = probe(&["open", "/nonexistent/file", "1", "5"]);
    assert!(!ok && said.contains("/nonexistent/file"), "{said}");
    let (ok, _, said) = probe(&["connect", "nowhere", "1", "5"]);
    assert!(!ok && said.contains("not an address"), "{said}");
}

#[test]
fn the_probe_waits_to_be_told_before_each_run() {
    let mut child = Command::new(PROBE)
        .args(["open", "/dev/null", "1", "10"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut go = child.stdin.take().unwrap();
    go.write_all(b"\n").unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(String::from_utf8(output.stdout).unwrap().lines().count(), 2);
}

#[test]
fn a_run_without_the_kernel_side_measures_the_baseline_and_writes_its_files() {
    let options = options();
    let mut said = Vec::new();
    let stop = AtomicBool::new(false);
    let results = bench::run(&options, &stop, &mut |line| said.push(line.to_owned())).unwrap();

    // Three operations, one round, three runs each, under the one condition that needs no root.
    assert_eq!(results.samples.len(), 9);
    assert!(results.samples.iter().all(|sample| {
        sample.condition == "unloaded" && sample.nanoseconds > 0 && sample.reported.is_none()
    }));
    let operations: Vec<&str> = results.samples.iter().map(|s| s.operation).collect();
    assert_eq!(operations[0], "open");
    assert!(operations.contains(&"connect") && operations.contains(&"spawn"));
    // Without the kernel side a revocation does not reach the process.
    assert_eq!(
        results.flips,
        [Flip::Stale {
            enforcer: "none",
            waited_ns: 200_000_000,
            refused: false,
        }]
    );
    // Scaling needs the kernel side. The whole programs and the call around nothing do not.
    assert_eq!(results.scaling, []);
    let programs: Vec<&str> = results.workloads.iter().map(|w| w.workload).collect();
    assert_eq!(programs, ["unpack", "search", "run-per-file"]);
    assert!(results.workloads.iter().all(|workload| {
        workload.condition == "unloaded"
            && workload.seconds.len() == 3
            && workload.seconds.iter().all(|seconds| *seconds > 0.0)
    }));
    assert_eq!(results.setups.len(), 5);
    assert!(
        results
            .setups
            .iter()
            .all(|setup| setup.condition == "unloaded" && setup.run_ns > 0)
    );
    assert_eq!(said.len(), 8, "{said:?}");
    assert!(results.machine["cpu_model"].is_string());

    let dir = tempfile::tempdir().unwrap();
    let run = dir.path().join("run");
    let meta = json!({ "kind": "bench", "machine": results.machine, "counts": options.counts });
    tessera_eval::write_bench(&run, &meta, &results, None).unwrap();
    let lines = |name: &str| {
        std::fs::read_to_string(run.join(name))
            .unwrap()
            .lines()
            .count()
    };
    assert_eq!(lines("micro.jsonl"), 9);
    assert_eq!(lines("revocation.jsonl"), 1);
    assert_eq!(lines("macro.jsonl"), 3);
    assert_eq!(lines("setup.jsonl"), 5);
    assert!(!run.join("scaling.jsonl").exists());
    assert!(run.join("meta.json").is_file());
    plot(&run);
}

/// Runs the plotting script on a run directory and checks that it leaves its tables.
fn plot(run: &Path) {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/plot.py");
    let output = Command::new("python3")
        .arg(script)
        .arg(run)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    for name in [
        "micro.md",
        "micro.png",
        "revocation.md",
        "macro.md",
        "macro.png",
    ] {
        assert!(run.join(name).is_file(), "{name} is missing");
    }
}

#[test]
fn an_interrupted_run_stops_with_an_error() {
    let stop = AtomicBool::new(true);
    let failed = bench::run(&options(), &stop, &mut |_| {}).unwrap_err();
    assert!(format!("{failed:#}").contains("interrupted"), "{failed:#}");
}
