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
        kernel_stats: false,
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

    // A send needs somebody to send to; nobody has to read.
    let unread = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = unread.local_addr().unwrap().to_string();
    let (ok, out, said) = probe(&["send", &address, "1", "20"]);
    assert!(ok && out.lines().count() == 2, "{out} {said}");
}

#[test]
fn the_probe_counts_what_it_could_and_could_not_open_until_told_to_stop() {
    let dir = tempfile::tempdir().unwrap();
    let allowed = dir.path().join("allowed");
    std::fs::write(&allowed, "x").unwrap();
    // Nothing refuses here, so a file that must not open is a reason to stop at once.
    let (ok, _, said) = probe(&["steady", allowed.to_str().unwrap(), "/dev/null"]);
    assert!(!ok && said.contains("the open was allowed"), "{said}");

    // A file nobody may read stands in for one the kernel side refuses. Root may read
    // anything, so there is nothing to see as root.
    let denied = dir.path().join("denied");
    std::fs::write(&denied, "x").unwrap();
    std::fs::set_permissions(&denied, std::os::unix::fs::PermissionsExt::from_mode(0o000)).unwrap();
    if std::fs::File::open(&denied).is_ok() {
        return;
    }
    let mut child = Command::new(PROBE)
        .args([
            "steady",
            allowed.to_str().unwrap(),
            denied.to_str().unwrap(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stop = child.stdin.take().unwrap();
    let mut said = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    std::io::BufRead::read_line(&mut said, &mut line).unwrap();
    assert_eq!(line, "ready\n");
    stop.write_all(b"\n").unwrap();
    line.clear();
    std::io::BufRead::read_line(&mut said, &mut line).unwrap();
    assert!(child.wait().unwrap().success());
    let seen: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(seen["wrong_refusals"], 0, "{line}");
    assert_eq!(seen["wrong_allows"], 0, "{line}");
    assert_eq!(
        seen["denied_tries"].as_u64().unwrap(),
        seen["opens"].as_u64().unwrap() / 64,
        "{line}"
    );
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

    // Four operations, two rounds, two runs each, under the one condition that needs no root.
    assert_eq!(results.samples.len(), 16);
    assert!(results.samples.iter().all(|sample| {
        sample.condition == "unloaded"
            && sample.nanoseconds > 0
            && sample.reported.is_none()
            && sample.position == 1
    }));
    let operations: Vec<&str> = results.samples.iter().map(|s| s.operation).collect();
    assert_eq!(operations[0], "open");
    for operation in ["connect", "send", "spawn"] {
        assert!(operations.contains(&operation), "{operation}");
    }
    let rounds: Vec<u32> = results.samples.iter().map(|sample| sample.round).collect();
    assert_eq!(rounds, [[1; 8], [2; 8]].concat());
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
    assert_eq!(results.calls, []);
    assert_eq!(results.churn, []);
    assert_eq!(results.kernel_stats, []);
    let programs: Vec<&str> = results.workloads.iter().map(|w| w.workload).collect();
    let once = ["unpack", "search", "run-per-file", "compute"];
    assert_eq!(programs, [once, once].concat());
    assert!(results.workloads.iter().all(|workload| {
        workload.condition == "unloaded"
            && workload.seconds.len() == 3
            && workload.seconds.iter().all(|seconds| *seconds > 0.0)
    }));
    assert_eq!(results.setups.len(), 6);
    assert!(
        results
            .setups
            .iter()
            .all(|setup| setup.condition == "unloaded" && setup.run_ns > 0)
    );
    // A line for each operation and each program in each round, one for each round of calls,
    // and one for the revocation that reached nothing.
    assert_eq!(said.len(), 8 + 1 + 8 + 2, "{said:?}");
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
    assert_eq!(lines("micro.jsonl"), 16);
    assert_eq!(lines("revocation.jsonl"), 1);
    assert_eq!(lines("macro.jsonl"), 8);
    assert_eq!(lines("setup.jsonl"), 6);
    for absent in [
        "scaling.jsonl",
        "calls.jsonl",
        "churn.jsonl",
        "kernel-stats.jsonl",
    ] {
        assert!(!run.join(absent).exists(), "{absent}");
    }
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

/// A micro-benchmark of one operation, as `tessera bench` writes it: `rounds` is, per round,
/// the time of an operation under `unloaded` and under `inside`, each measured in two runs.
fn synthetic(dir: &Path, rounds: &[(u64, u64)]) -> String {
    let mut lines = String::new();
    for (index, (unloaded, inside)) in rounds.iter().enumerate() {
        for (position, (condition, each)) in [("unloaded", unloaded), ("inside", inside)]
            .into_iter()
            .enumerate()
        {
            for run in 1..=2_u64 {
                // The runs of a round lie close together: that is what makes them one
                // observation and not two.
                let line = json!({
                    "operation": "spawn", "condition": condition, "round": index + 1,
                    "position": position + 1, "run": run, "iterations": 100,
                    "nanoseconds": (each + run) * 100,
                });
                lines.push_str(&line.to_string());
                lines.push('\n');
            }
        }
    }
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("micro.jsonl"), lines).unwrap();
    std::fs::write(
        dir.join("meta.json"),
        json!({ "kind": "bench" }).to_string(),
    )
    .unwrap();
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/plot.py");
    let output = Command::new("python3")
        .arg(script)
        .arg(dir)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let table = std::fs::read_to_string(dir.join("micro.md")).unwrap();
    let row = table
        .lines()
        .find(|line| line.contains("`inside`") && line.starts_with("| start"));
    row.unwrap().to_owned()
}

#[test]
fn a_difference_that_changes_its_sign_between_rounds_is_not_reported_as_one() {
    let dir = tempfile::tempdir().unwrap();
    // The same twenty runs twice. First the kernel side costs 4 µs in every round, though
    // the rounds themselves differ by far more than that: the difference inside each round
    // is what counts, and the interval leaves zero out.
    let steady: Vec<(u64, u64)> = (0..10)
        .map(|round| (300_000 + round * 9_000, 304_000 + round * 9_000))
        .collect();
    let row = synthetic(&dir.path().join("steady"), &steady);
    assert!(row.contains("+4.00 µs"), "{row}");
    assert!(!row.contains("not distinguishable"), "{row}");
    assert!(row.ends_with("| 10 |"), "{row}");

    // Then it is ahead in one round and behind in the next. Taken as forty independent runs
    // that looked like a difference; taken by rounds it is none.
    let flipping: Vec<(u64, u64)> = (0..10)
        .map(|round| {
            if round % 2 == 0 {
                (300_000, 305_000)
            } else {
                (305_000, 301_000)
            }
        })
        .collect();
    let row = synthetic(&dir.path().join("flipping"), &flipping);
    assert!(row.contains("not distinguishable from zero"), "{row}");

    // Few rounds give a difference and no interval, and the table says so: three rounds
    // that agree prove little.
    let row = synthetic(&dir.path().join("once"), &[(300_000, 304_000)]);
    assert!(row.contains("one round: too few for an interval"), "{row}");
    let row = synthetic(&dir.path().join("thrice"), &steady[..3]);
    assert!(
        row.contains("+4.00 µs") && row.contains("3 rounds: too few for an interval"),
        "{row}"
    );
}

#[test]
fn an_interrupted_run_stops_with_an_error() {
    let stop = AtomicBool::new(true);
    let failed = bench::run(&options(), &stop, &mut |_| {}).unwrap_err();
    assert!(format!("{failed:#}").contains("interrupted"), "{failed:#}");
}
