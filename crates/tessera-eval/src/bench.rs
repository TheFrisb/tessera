//! The benchmarks: what kernel enforcement costs per operation and how that grows with the
//! number of capabilities held (experiment E3), what it costs whole programs and the start of
//! a tool call (E4), and how fast a change of capabilities reaches a process that is already
//! running (E2).
//!
//! None involves the agent or a model. The harness side here drives an [`Enforcer`]
//! directly, and the measured loop runs in a child process, `tessera-probe`, because the thing
//! to measure is what a process inside a tool call's cgroup pays. That is also why the loops
//! are written by hand: a benchmark library times code in its own process.
//!
//! Everything here blocks, and runs on the thread that calls it: the kernel kills a tool
//! process when the thread that started it ends.

use std::{
    fs,
    io::{BufRead as _, BufReader, Read as _, Write as _},
    net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream},
    os::unix::fs::{PermissionsExt as _, chown},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context as _, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tessera_cap::{AbsPath, Capability, CapabilityStore, Holder, Resource, Rights, ToolCallId};
use tessera_enforcer::{
    EbpfConfig, EbpfEnforcer, Enforcer, Mode, NoEnforcer, Sandbox, User, Verdict,
};

/// How long the probe may take to say something before the benchmark gives up on it.
const PATIENCE: Duration = Duration::from_secs(30);

/// How many capabilities a call holds in the scaling measurement. The smallest is what the
/// probe needs to start and to open its file.
pub const HELD: [usize; 4] = [4, 10, 100, 1_000];

/// The whole programs that are timed: a name, a command to run before each timed run, and the
/// command. `hyperfine` runs them as written, without a shell, in the directory of the tree.
const WORKLOADS: [(&str, Option<&str>, &str); 3] = [
    // Many files and directories created.
    (
        "unpack",
        Some("rm -rf out"),
        "tar -xf tree.tar --one-top-level=out",
    ),
    // Many files opened by one process.
    ("search", None, "grep -r tessera-needle tree"),
    // Many programs started, each opening a file.
    ("run-per-file", None, "find tree -type f -exec cat {} ;"),
];

/// How much is measured.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Counts {
    /// How often the three conditions are gone through, one after the other.
    pub rounds: u32,
    /// Timed runs per round, operation and condition.
    pub runs: u32,
    /// Opens per run.
    pub open: u32,
    /// Refused opens per run. Each one is reported by the kernel, and the reports of a run must
    /// fit the kernel's buffer, so this is small.
    pub open_denied: u32,
    /// Connections per run. A connection that was closed keeps its port busy for a while, so
    /// this is small too.
    pub connect: u32,
    /// Programs started per run.
    pub spawn: u32,
    /// How often a capability is revoked and granted again.
    pub flips: u32,
    /// How long a process is watched after a revocation that cannot reach it.
    pub stale_wait_ms: u64,
    /// Files in the tree the whole programs work on.
    pub tree_files: u32,
    /// Timed runs of a whole program per round and condition.
    pub workload_runs: u32,
    /// How often a tool call is set up, used for one short program and taken down.
    pub setups: u32,
}

impl Counts {
    /// For results: thirty samples per operation and condition, a thousand revocations.
    pub const FULL: Self = Self {
        rounds: 3,
        runs: 10,
        open: 100_000,
        open_denied: 1_000,
        connect: 500,
        spawn: 200,
        flips: 1_000,
        stale_wait_ms: 2_000,
        tree_files: 1_000,
        workload_runs: 10,
        setups: 200,
    };
    /// For trying that everything works. Not for numbers.
    pub const QUICK: Self = Self {
        rounds: 1,
        runs: 3,
        open: 2_000,
        open_denied: 200,
        connect: 50,
        spawn: 20,
        flips: 20,
        stale_wait_ms: 200,
        tree_files: 60,
        workload_runs: 3,
        setups: 5,
    };
}

/// What a run of the benchmarks needs to know.
#[derive(Clone, Debug)]
pub struct Options {
    /// The helper binary `tessera-probe`.
    pub probe: PathBuf,
    /// The user the probe runs as. `None` keeps the identity of the harness.
    pub user: Option<User>,
    /// Whether the harness is root. Without it only what needs no kernel side is measured.
    pub root: bool,
    /// A name for this run, unique among runs on the machine: the cgroups are named after it.
    pub run: String,
    /// The CPU the probe is pinned to.
    pub cpu: usize,
    /// How much is measured.
    pub counts: Counts,
    /// Which parts to run.
    pub parts: Vec<Part>,
}

/// A part of the benchmarks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// Opening, connecting and starting programs, with and without enforcement.
    Micro,
    /// How long a revocation and a grant take to reach a running process.
    Revocation,
    /// Opening a file with more and more capabilities held. Needs the kernel side.
    Scaling,
    /// Whole programs, and the setting up of a tool call.
    Workloads,
}

impl Part {
    /// Every part, in the order they run.
    pub const ALL: [Self; 4] = [
        Self::Micro,
        Self::Revocation,
        Self::Scaling,
        Self::Workloads,
    ];
}

/// One timed run of an operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Sample {
    /// `open`, `open-denied`, `connect` or `spawn`.
    pub operation: &'static str,
    /// `unloaded`: no eBPF program is loaded. `outside`: loaded, the probe in no managed
    /// cgroup. `inside`: the probe in a tool call's cgroup, enforcing.
    pub condition: &'static str,
    /// The round, from 1.
    pub round: u32,
    /// The run within the round, from 1.
    pub run: u32,
    /// How often the operation was repeated.
    pub iterations: u64,
    /// How long that took.
    pub nanoseconds: u64,
    /// How many refusals the kernel reported during the run. Only under `inside`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reported: Option<usize>,
    /// How many capabilities the call held. Only in the scaling measurement.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub capabilities: Option<usize>,
}

/// The timed runs of one whole program in one round.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Workload {
    /// `unpack`, `search` or `run-per-file`.
    pub workload: &'static str,
    /// `unloaded`: no eBPF program is loaded. `inside`: in a tool call's cgroup, enforcing.
    pub condition: &'static str,
    /// The round, from 1.
    pub round: u32,
    /// The command, as `hyperfine` was given it.
    pub command: &'static str,
    /// How long each run took, in seconds, as `hyperfine` measured it.
    pub seconds: Vec<f64>,
}

/// One tool call around a program that does nothing: set up, run, taken down.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Setup {
    /// `unloaded`: no kernel side, so that only the program is started. `inside`: the kernel
    /// side makes a cgroup, writes the capabilities, and removes both afterwards.
    pub condition: &'static str,
    /// Which repetition, from 1.
    pub repetition: u32,
    /// How long the enforcer took to begin the call.
    pub begin_ns: u64,
    /// How long `/usr/bin/true` took from start to exit.
    pub run_ns: u64,
    /// How long the enforcer took to end the call.
    pub end_ns: u64,
}

/// One measurement of a change reaching a running process.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Flip {
    /// A capability revoked and granted again under the kernel side.
    Latency {
        /// Which repetition, from 1.
        repetition: u32,
        /// From asking the enforcer to revoke until the probe's first refused open.
        revoke_ns: u64,
        /// How long the enforcer took to carry the revocation out.
        revoke_update_ns: u64,
        /// From asking the enforcer to grant until the probe's first successful open.
        grant_ns: u64,
        /// How long the enforcer took to carry the grant out.
        grant_update_ns: u64,
    },
    /// The same revocation without the kernel side: nothing reaches the process.
    Stale {
        /// The enforcer, `none`.
        enforcer: &'static str,
        /// How long the process was watched after the revocation.
        waited_ns: u64,
        /// Whether an open was refused in that time.
        refused: bool,
    },
}

/// What a run of the benchmarks measured.
#[derive(Clone, Debug)]
pub struct Results {
    /// The micro-benchmark runs, in the order they were made.
    pub samples: Vec<Sample>,
    /// The revocation measurements.
    pub flips: Vec<Flip>,
    /// Opens with more and more capabilities held.
    pub scaling: Vec<Sample>,
    /// The whole programs.
    pub workloads: Vec<Workload>,
    /// The tool calls around a program that does nothing.
    pub setups: Vec<Setup>,
    /// The machine the numbers are from: see [`machine`].
    pub machine: Value,
}

/// Runs the benchmarks `options` ask for. `progress` is told what has been measured, a line at
/// a time; `stop` is looked at between measurements, and ends the run with an error if set.
///
/// # Errors
///
/// Fails if the files or the probe cannot be set up, the kernel side cannot be started, the
/// probe fails or goes quiet, or `stop` is set.
pub fn run(
    options: &Options,
    stop: &AtomicBool,
    progress: &mut dyn FnMut(&str),
) -> anyhow::Result<Results> {
    let files = Files::new(&options.probe, options.user)?;
    let machine = machine(options.cpu, &files.dir);
    let none = NoEnforcer::new(options.user);
    let ebpf = |part: &str| {
        let mut config = EbpfConfig::new(format!("{}-{part}", options.run), options.user);
        config.mode = Mode::Enforce;
        EbpfEnforcer::start(&config).context("the kernel side could not be started")
    };
    let mut bench = Bench {
        options,
        files: &files,
        stop,
        progress,
        calls: 0,
    };

    let mut samples = Vec::new();
    let wanted = |part| options.parts.contains(&part);
    if wanted(Part::Micro) {
        for round in 1..=options.counts.rounds {
            samples.extend(bench.condition("unloaded", round, &none, false)?);
            if options.root {
                // The programs are loaded here and gone again at the end of the round: the
                // next round's `unloaded` is measured without them.
                let ebpf = ebpf(&format!("micro-{round}"))?;
                samples.extend(bench.condition("outside", round, &none, false)?);
                samples.extend(bench.condition("inside", round, &ebpf, true)?);
            }
        }
    }
    let mut flips = Vec::new();
    if wanted(Part::Revocation) {
        flips.push(bench.stale(&none)?);
        if options.root {
            flips.extend(bench.latencies(&ebpf("revocation")?)?);
        }
    }
    let mut scaling = Vec::new();
    if wanted(Part::Scaling) && options.root {
        let ebpf = ebpf("scaling")?;
        for round in 1..=options.counts.rounds {
            for size in HELD {
                scaling.extend(bench.scaling(round, size, &ebpf)?);
            }
        }
    }
    let (mut workloads, mut setups) = (Vec::new(), Vec::new());
    if wanted(Part::Workloads) {
        let tree = Tree::new(&files.dir, options.counts.tree_files, options.user, &none)?;
        for round in 1..=options.counts.rounds {
            workloads.extend(bench.workloads("unloaded", round, &none, &tree, false)?);
            if options.root {
                let ebpf = ebpf(&format!("macro-{round}"))?;
                workloads.extend(bench.workloads("inside", round, &ebpf, &tree, true)?);
            }
        }
        setups.extend(bench.setups("unloaded", &none)?);
        if options.root {
            setups.extend(bench.setups("inside", &ebpf("setup")?)?);
        }
    }
    Ok(Results {
        samples,
        flips,
        scaling,
        workloads,
        setups,
        machine,
    })
}

/// What the measurements share.
struct Bench<'a> {
    options: &'a Options,
    files: &'a Files,
    stop: &'a AtomicBool,
    progress: &'a mut dyn FnMut(&str),
    /// How many calls have been begun: each gets the next number.
    calls: u64,
}

impl Bench<'_> {
    /// Measures every operation once under one condition. `inside` says whether the probe runs
    /// in a call's cgroup with capabilities, where a refused open can be measured too.
    fn condition(
        &mut self,
        condition: &'static str,
        round: u32,
        enforcer: &dyn Enforcer,
        inside: bool,
    ) -> anyhow::Result<Vec<Sample>> {
        let counts = self.options.counts;
        let listener = Listener::start()?;
        let address = listener.address.to_string();
        let mut operations = vec![
            (
                "open",
                self.files.allowed.display().to_string(),
                counts.open,
            ),
            ("connect", address, counts.connect),
            ("spawn", "/usr/bin/true".to_owned(), counts.spawn),
        ];
        if inside {
            let denied = self.files.denied.display().to_string();
            operations.insert(1, ("open-denied", denied, counts.open_denied));
        }

        let mut samples = Vec::new();
        for (operation, target, iterations) in operations {
            let call = self.next_call();
            let capabilities = if inside {
                let (store, _) = self.files.capabilities(call, Some(listener.address))?;
                held(&store, call)
            } else {
                Vec::new()
            };
            let sandbox = enforcer.begin_call(call, &capabilities)?;
            let timed = self.measure(&sandbox, enforcer, inside, operation, &target, iterations);
            // Whatever the measurement did, the call ends: that kills the probe if it is left.
            enforcer.end_call(sandbox)?;
            let timed = timed.with_context(|| format!("`{operation}` under `{condition}`"))?;

            let mut per_operation: Vec<u64> = timed
                .iter()
                .map(|(nanoseconds, _)| nanoseconds / u64::from(iterations))
                .collect();
            per_operation.sort_unstable();
            let median = per_operation[per_operation.len() / 2];
            (self.progress)(&format!(
                "{condition:<9} {operation:<12} round {round}: about {median} ns each"
            ));
            for (index, (nanoseconds, reported)) in timed.into_iter().enumerate() {
                samples.push(Sample {
                    operation,
                    condition,
                    round,
                    run: u32::try_from(index + 1)?,
                    iterations: u64::from(iterations),
                    nanoseconds,
                    reported,
                    capabilities: None,
                });
            }
        }
        Ok(samples)
    }

    /// Measures opens of the allowed file in a call that holds `size` capabilities. Those
    /// beyond what the probe needs are for files beside the one it opens: paths that share
    /// the longest beginning with it, which is where a lookup has most to tell apart.
    fn scaling(
        &mut self,
        round: u32,
        size: usize,
        enforcer: &EbpfEnforcer,
    ) -> anyhow::Result<Vec<Sample>> {
        let call = self.next_call();
        let (mut store, _) = self.files.capabilities(call, None)?;
        for index in held(&store, call).len()..size {
            let beside = self.files.dir.join(format!("beside-{index:04}"));
            let beside = Resource::exact(AbsPath::new(&beside)?);
            store.mint(Holder::Call(call), beside, Rights::READ)?;
        }
        let capabilities = held(&store, call);
        ensure!(
            capabilities.len() == size,
            "the probe alone needs {} capabilities, more than {size}",
            capabilities.len()
        );
        let iterations = self.options.counts.open;
        let target = self.files.allowed.display().to_string();
        let sandbox = enforcer.begin_call(call, &capabilities)?;
        let timed = self.measure(&sandbox, enforcer, true, "open", &target, iterations);
        enforcer.end_call(sandbox)?;
        let timed = timed.with_context(|| format!("`open` with {size} capabilities"))?;

        let mut per_operation: Vec<u64> = timed
            .iter()
            .map(|(nanoseconds, _)| nanoseconds / u64::from(iterations))
            .collect();
        per_operation.sort_unstable();
        let median = per_operation[per_operation.len() / 2];
        (self.progress)(&format!(
            "scaling   {size:>5} held    round {round}: about {median} ns each"
        ));
        let mut samples = Vec::new();
        for (index, (nanoseconds, reported)) in timed.into_iter().enumerate() {
            samples.push(Sample {
                operation: "open",
                condition: "inside",
                round,
                run: u32::try_from(index + 1)?,
                iterations: u64::from(iterations),
                nanoseconds,
                reported,
                capabilities: Some(size),
            });
        }
        Ok(samples)
    }

    /// Times every whole program once under one condition, with `hyperfine` running in the
    /// call like any tool. `inside` says whether the call has a cgroup and capabilities.
    fn workloads(
        &mut self,
        condition: &'static str,
        round: u32,
        enforcer: &dyn Enforcer,
        tree: &Tree,
        inside: bool,
    ) -> anyhow::Result<Vec<Workload>> {
        let runs = self.options.counts.workload_runs.to_string();
        let mut measured = Vec::new();
        for (workload, prepare, command) in WORKLOADS {
            ensure!(!self.stop.load(Ordering::Relaxed), "interrupted");
            let call = self.next_call();
            let capabilities = if inside {
                held(&tree.capabilities(call)?, call)
            } else {
                Vec::new()
            };
            let sandbox = enforcer.begin_call(call, &capabilities)?;
            let timed = tree.time(&sandbox, self.options.cpu, &runs, prepare, command);
            // A program that is refused something does other work than the one it is compared
            // with: that is no measurement of the same thing, and the run stops here.
            let mut refused: Vec<String> = enforcer
                .take_events()?
                .events
                .iter()
                .filter(|reported| reported.event.verdict == Verdict::Deny)
                .map(|reported| {
                    let event = &reported.event;
                    format!(
                        "{} {} {}",
                        event.comm,
                        event.hook.name(),
                        event.path.display()
                    )
                })
                .collect();
            refused.sort_unstable();
            refused.dedup();
            enforcer.end_call(sandbox)?;
            let mut seconds = timed.with_context(|| format!("`{workload}` under `{condition}`"))?;
            ensure!(
                refused.is_empty(),
                "`{workload}` was refused what it asked for: {}",
                refused.join(", ")
            );
            let mut sorted = seconds.clone();
            sorted.sort_by(f64::total_cmp);
            let median = sorted.get(sorted.len() / 2).copied().unwrap_or_default();
            (self.progress)(&format!(
                "{condition:<9} {workload:<12} round {round}: about {:.1} ms a run",
                median * 1e3
            ));
            measured.push(Workload {
                workload,
                condition,
                round,
                command,
                seconds: std::mem::take(&mut seconds),
            });
        }
        Ok(measured)
    }

    /// Sets a tool call up, runs a program that does nothing in it and takes it down, again
    /// and again, and times the three steps.
    fn setups(
        &mut self,
        condition: &'static str,
        enforcer: &dyn Enforcer,
    ) -> anyhow::Result<Vec<Setup>> {
        let mut setups = Vec::new();
        for repetition in 1..=self.options.counts.setups {
            ensure!(!self.stop.load(Ordering::Relaxed), "interrupted");
            let call = self.next_call();
            // What any call holds: enough for a program to start.
            let (store, _) = self.files.capabilities(call, None)?;
            let capabilities = held(&store, call);
            let asked = Instant::now();
            let sandbox = enforcer.begin_call(call, &capabilities)?;
            let begun = Instant::now();
            let status = sandbox
                .command("/usr/bin/true")
                .map_err(anyhow::Error::from)
                .and_then(|mut command| Ok(command.stdin(Stdio::null()).status()?));
            let ran = Instant::now();
            enforcer.end_call(sandbox)?;
            let ended = Instant::now();
            let status = status.context("`/usr/bin/true` could not be run")?;
            ensure!(status.success(), "`/usr/bin/true` ended with {status}");
            setups.push(Setup {
                condition,
                repetition,
                begin_ns: u64::try_from((begun - asked).as_nanos())?,
                run_ns: u64::try_from((ran - begun).as_nanos())?,
                end_ns: u64::try_from((ended - ran).as_nanos())?,
            });
        }
        let mut totals: Vec<u64> = setups
            .iter()
            .map(|setup| setup.begin_ns + setup.run_ns + setup.end_ns)
            .collect();
        totals.sort_unstable();
        let median = totals.get(totals.len() / 2).copied().unwrap_or_default();
        (self.progress)(&format!(
            "{condition:<9} a call around `true`: about {} µs",
            median / 1_000
        ));
        Ok(setups)
    }

    /// Starts the probe on one operation and collects its runs: the time of each and, under
    /// `inside`, how many refusals the kernel reported during it.
    fn measure(
        &self,
        sandbox: &Sandbox,
        enforcer: &dyn Enforcer,
        inside: bool,
        operation: &str,
        target: &str,
        iterations: u32,
    ) -> anyhow::Result<Vec<(u64, Option<usize>)>> {
        // The kernel's reports are fetched between runs, never during one: a run's reports must
        // fit the buffer, and the harness does nothing while the probe is being timed.
        let reported = || -> anyhow::Result<Option<usize>> {
            if !inside {
                return Ok(None);
            }
            let events = enforcer.take_events()?.events;
            let refusals = events
                .iter()
                .filter(|reported| reported.event.verdict == Verdict::Deny);
            Ok(Some(refusals.count()))
        };
        let runs = self.options.counts.runs;
        let arguments = [
            operation,
            target,
            &runs.to_string(),
            &iterations.to_string(),
        ];
        let mut probe = Probe::start(sandbox, self.options.cpu, &self.files.probe, &arguments)?;
        let lines = probe.lines()?;
        let mut go = probe.stdin()?;

        let ready = next_line(&lines, &mut probe)?;
        ensure!(
            ready == "ready",
            "the probe said `{ready}` instead of `ready`"
        );
        // What the warm-up caused is not part of the first run.
        reported()?;
        let mut timed = Vec::new();
        for _ in 0..runs {
            ensure!(!self.stop.load(Ordering::Relaxed), "interrupted");
            go.write_all(b"\n")?;
            let line = next_line(&lines, &mut probe)?;
            let timing: Timing = serde_json::from_str(&line)
                .with_context(|| format!("the probe said `{line}` instead of a timing"))?;
            ensure!(
                timing.iterations == u64::from(iterations),
                "the probe ran {} iterations instead of {iterations}",
                timing.iterations
            );
            timed.push((timing.nanoseconds, reported()?));
        }
        drop(go);
        lines.close();
        probe.finish()?;
        Ok(timed)
    }

    /// Revokes and grants one capability again and again while the probe keeps opening the
    /// file, and measures how long each change takes to show.
    fn latencies(&mut self, enforcer: &EbpfEnforcer) -> anyhow::Result<Vec<Flip>> {
        let call = self.next_call();
        let (mut store, mut file) = self.files.capabilities(call, None)?;
        let holder = Holder::Call(call);
        let resource = Resource::exact(AbsPath::new(&self.files.allowed)?);
        let sandbox = enforcer.begin_call(call, &held(&store, call))?;

        let target = self.files.allowed.display().to_string();
        let arguments = ["flip", target.as_str()];
        let mut probe = Probe::start(&sandbox, self.options.cpu, &self.files.probe, &arguments)?;
        let changes = probe.lines()?;
        let mut flips = Vec::new();
        // First the probe must be seen to get in.
        let mut measured = changed(&changes, &mut probe, true).map(drop);
        let mut flip = |repetition| -> anyhow::Result<Flip> {
            store.revoke(file)?;
            let capabilities = held(&store, call);
            let asked = now()?;
            enforcer.update_call(call, &capabilities)?;
            let done = now()?;
            let refused = changed(&changes, &mut probe, false)?;
            let (revoke_ns, revoke_update_ns) = (since(asked, refused)?, since(asked, done)?);
            // The probe is refused without pause until the grant: its reports are thrown away
            // here, so that they do not pile up.
            enforcer.take_events()?;

            file = store.mint(holder, resource.clone(), Rights::READ)?;
            let capabilities = held(&store, call);
            let asked = now()?;
            enforcer.update_call(call, &capabilities)?;
            let done = now()?;
            let opened = changed(&changes, &mut probe, true)?;
            Ok(Flip::Latency {
                repetition,
                revoke_ns,
                revoke_update_ns,
                grant_ns: since(asked, opened)?,
                grant_update_ns: since(asked, done)?,
            })
        };
        for repetition in 1..=self.options.counts.flips {
            if measured.is_err() {
                break;
            }
            measured = if self.stop.load(Ordering::Relaxed) {
                Err(anyhow::anyhow!("interrupted"))
            } else {
                flip(repetition).map(|flip| flips.push(flip))
            };
        }
        // The probe never stops by itself. Ending the call kills it.
        enforcer.end_call(sandbox)?;
        measured.context("revocation under the kernel side")?;
        (self.progress)(&format!(
            "revocation: {} revocations and grants reached the running probe",
            flips.len()
        ));
        Ok(flips)
    }

    /// The same revocation with no kernel side: the capability is withdrawn in the harness,
    /// and the probe is watched for a refusal that does not come.
    fn stale(&mut self, enforcer: &NoEnforcer) -> anyhow::Result<Flip> {
        let call = self.next_call();
        let (mut store, file) = self.files.capabilities(call, None)?;
        let sandbox = enforcer.begin_call(call, &held(&store, call))?;
        let target = self.files.allowed.display().to_string();
        let arguments = ["flip", target.as_str()];
        let mut probe = Probe::start(&sandbox, self.options.cpu, &self.files.probe, &arguments)?;
        let changes = probe.lines()?;
        changed(&changes, &mut probe, true)?;

        store.revoke(file)?;
        enforcer.update_call(call, &held(&store, call))?;
        let wait = Duration::from_millis(self.options.counts.stale_wait_ms);
        let refused = match changes.next(wait) {
            Ok(line) if line.starts_with("denied ") => true,
            Ok(line) => bail!("the probe said `{line}` after a revocation"),
            Err(mpsc::RecvTimeoutError::Timeout) => false,
            // A probe that died was not refused: it tells nothing.
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                bail!("the probe stopped: {}", probe.complaint())
            }
        };
        // Dropping the probe kills it: this enforcer would leave it running.
        drop(probe);
        enforcer.end_call(sandbox)?;
        let outcome = if refused {
            "refused"
        } else {
            "still opening the file"
        };
        (self.progress)(&format!(
            "revocation without the kernel side: after {} ms the probe was {outcome}",
            wait.as_millis()
        ));
        Ok(Flip::Stale {
            enforcer: "none",
            waited_ns: u64::try_from(wait.as_nanos())?,
            refused,
        })
    }

    fn next_call(&mut self) -> ToolCallId {
        self.calls += 1;
        ToolCallId::new(self.calls)
    }
}

/// The files of a benchmark run. Removed when this is dropped.
struct Files {
    /// The directory the two files are in, on a file system in memory where there is one.
    dir: PathBuf,
    /// A file the probe gets a capability for.
    allowed: PathBuf,
    /// A file it gets none for. Ordinary permissions would let it in.
    denied: PathBuf,
    /// A copy of the helper binary that the probe's user can run.
    probe: PathBuf,
    _data: tempfile::TempDir,
    _tools: tempfile::TempDir,
}

impl Files {
    fn new(probe: &Path, user: Option<User>) -> anyhow::Result<Self> {
        let shared = |root: &tempfile::TempDir| -> anyhow::Result<PathBuf> {
            let dir = root.path().canonicalize()?;
            // A temporary directory is its owner's alone; the probe's user has to get in.
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;
            Ok(dir)
        };
        let mut named = tempfile::Builder::new();
        named.prefix("tessera-bench-");
        // Test files in memory: the disk is not what is being measured.
        let files = if Path::new("/dev/shm").is_dir() {
            named.tempdir_in("/dev/shm")
        } else {
            named.tempdir()
        };
        let files = files.context("the directory for the test files could not be made")?;
        let dir = shared(&files)?;
        let (allowed, denied) = (dir.join("allowed"), dir.join("denied"));
        for file in [&allowed, &denied] {
            fs::write(file, "tessera\n")?;
            if let Some(user) = user {
                chown(file, Some(user.uid()), Some(user.gid()))?;
            }
        }

        // The probe is kept apart: a file system in memory may refuse to run programs.
        let tools = named
            .tempdir()
            .context("the directory for the probe could not be made")?;
        let copy = shared(&tools)?.join("tessera-probe");
        fs::copy(probe, &copy)
            .with_context(|| format!("{} could not be copied", probe.display()))?;
        fs::set_permissions(&copy, fs::Permissions::from_mode(0o755))?;
        Ok(Self {
            dir,
            allowed,
            denied,
            probe: copy,
            _data: files,
            _tools: tools,
        })
    }

    /// What the probe holds inside a call: what a program needs to start, the probe itself,
    /// the allowed file, and the listener if there is one. Returns the store and the id of the
    /// capability for the file.
    fn capabilities(
        &self,
        call: ToolCallId,
        listener: Option<SocketAddrV4>,
    ) -> anyhow::Result<(CapabilityStore, tessera_cap::CapabilityId)> {
        let holder = Holder::Call(call);
        let run = Rights::READ | Rights::EXEC;
        let mut store = CapabilityStore::new();
        store.mint(holder, Resource::subtree(AbsPath::new("/usr")?), run)?;
        let cache = Resource::exact(AbsPath::new("/etc/ld.so.cache")?);
        store.mint(holder, cache, Rights::READ)?;
        store.mint(holder, Resource::exact(AbsPath::new(&self.probe)?), run)?;
        if let Some(listener) = listener {
            let listener = Resource::Net {
                addr: *listener.ip(),
                port: Some(listener.port()),
            };
            store.mint(holder, listener, Rights::CONNECT)?;
        }
        let file = Resource::exact(AbsPath::new(&self.allowed)?);
        let file = store.mint(holder, file, Rights::READ)?;
        Ok((store, file))
    }
}

fn held(store: &CapabilityStore, call: ToolCallId) -> Vec<Capability> {
    store.held_by(Holder::Call(call)).cloned().collect()
}

/// What the whole programs work on: a directory with a tree of text files and an archive of
/// it, both the tool user's. Lies in the directory of the test files and goes with it.
///
/// ```text
/// work/
///   tree/d00/f0000.txt ...   twenty files to a directory, every tenth with the word searched
///   tree.tar                 the tree, for `unpack`
///   out/                     where `unpack` puts it
/// ```
struct Tree {
    dir: PathBuf,
}

impl Tree {
    /// Writes the tree and packs it. `tar` runs as a tool does, through `none`.
    fn new(
        files: &Path,
        count: u32,
        user: Option<User>,
        none: &NoEnforcer,
    ) -> anyhow::Result<Self> {
        let dir = files.join("work");
        let tree = dir.join("tree");
        fs::create_dir_all(&tree)?;
        let mut made = vec![dir.clone(), tree.clone()];
        for index in 0..count {
            let directory = tree.join(format!("d{:02}", index / 20));
            if index % 20 == 0 {
                fs::create_dir(&directory)?;
                made.push(directory.clone());
            }
            let mut text = format!("file {index}\n");
            text.push_str(&"nothing to see here\n".repeat(20));
            if index % 10 == 0 {
                text.push_str("tessera-needle\n");
            }
            let file = directory.join(format!("f{index:04}.txt"));
            fs::write(&file, text)?;
            made.push(file);
        }
        if let Some(user) = user {
            for path in &made {
                chown(path, Some(user.uid()), Some(user.gid()))?;
            }
        }
        let this = Self { dir };

        let sandbox = none.begin_call(ToolCallId::new(0), &[])?;
        let packed = sandbox
            .command("tar")
            .map_err(anyhow::Error::from)
            .and_then(|mut command| {
                command.args(["-cf", "tree.tar", "tree"]);
                command.current_dir(&this.dir).stdin(Stdio::null());
                Ok(command.output()?)
            })
            .context("`tar` could not be run");
        none.end_call(sandbox)?;
        let packed = packed?;
        ensure!(
            packed.status.success(),
            "the tree could not be packed: {}",
            String::from_utf8_lossy(&packed.stderr).trim()
        );
        Ok(this)
    }

    /// What a whole program holds inside a call: what a program needs to start, the
    /// directory to work in, and everything else these programs were seen to ask for (`tar`
    /// and the shell look up user names, `hyperfine` reads its own memory map). Nothing may be
    /// refused, or the program would do other work than it does without the kernel side.
    fn capabilities(&self, call: ToolCallId) -> anyhow::Result<CapabilityStore> {
        let holder = Holder::Call(call);
        let mut store = CapabilityStore::new();
        let run = Rights::READ | Rights::EXEC;
        store.mint(holder, Resource::subtree(AbsPath::new("/usr")?), run)?;
        store.mint(
            holder,
            Resource::subtree(AbsPath::new("/proc")?),
            Rights::READ,
        )?;
        for read in [
            "/etc/ld.so.cache",
            "/etc/passwd",
            "/etc/group",
            "/etc/nsswitch.conf",
        ] {
            store.mint(holder, Resource::exact(AbsPath::new(read)?), Rights::READ)?;
        }
        for device in ["/dev/null", "/dev/tty"] {
            let device = Resource::exact(AbsPath::new(device)?);
            store.mint(holder, device, Rights::READ | Rights::WRITE)?;
        }
        let work = Resource::subtree(AbsPath::new(&self.dir)?);
        store.mint(holder, work, Rights::READ | Rights::WRITE)?;
        Ok(store)
    }

    /// Has `hyperfine` time `command` in `sandbox`, pinned to `cpu`, and returns the seconds
    /// each run took.
    fn time(
        &self,
        sandbox: &Sandbox,
        cpu: usize,
        runs: &str,
        prepare: Option<&str>,
        command: &str,
    ) -> anyhow::Result<Vec<f64>> {
        let export = self.dir.join("hyperfine.json");
        let mut hyperfine = sandbox.command("taskset")?;
        hyperfine
            .current_dir(&self.dir)
            .args(["-c", &cpu.to_string(), "hyperfine", "--shell=none"])
            // A pipe, not `/dev/null`: `grep` stops at the first match if nobody can read it.
            .args(["--style", "none", "--output", "pipe"])
            .args(["--warmup", "1", "--runs", runs, "--export-json"])
            .arg(&export);
        if let Some(prepare) = prepare {
            hyperfine.args(["--prepare", prepare]);
        }
        let output = hyperfine
            .arg(command)
            .stdin(Stdio::null())
            .output()
            .context("`hyperfine` could not be run")?;
        ensure!(
            output.status.success(),
            "`hyperfine` failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
        let exported = fs::read_to_string(&export)
            .with_context(|| format!("{} could not be read", export.display()))?;
        let exported: Exported = serde_json::from_str(&exported)
            .context("what `hyperfine` exported is not what was expected")?;
        let measurements = exported
            .results
            .into_iter()
            .flat_map(|result| result.measurements);
        let seconds: Vec<f64> = measurements
            .map(|measurement| measurement.time_wall_clock.value)
            .collect();
        ensure!(
            seconds.len().to_string() == runs,
            "`hyperfine` made {} runs instead of {runs}",
            seconds.len()
        );
        Ok(seconds)
    }
}

/// The part of what `hyperfine` exports that is read here.
#[derive(Debug, Deserialize)]
struct Exported {
    results: Vec<ExportedResult>,
}

#[derive(Debug, Deserialize)]
struct ExportedResult {
    measurements: Vec<Measurement>,
}

#[derive(Debug, Deserialize)]
struct Measurement {
    time_wall_clock: Quantity,
}

#[derive(Debug, Deserialize)]
struct Quantity {
    value: f64,
}

/// A run of the probe, as the probe reports it.
#[derive(Debug, Deserialize)]
struct Timing {
    iterations: u64,
    nanoseconds: u64,
}

/// A running probe. Killed when dropped.
struct Probe {
    child: Child,
}

impl Probe {
    /// Starts the probe in `sandbox`, pinned to `cpu`.
    fn start(
        sandbox: &Sandbox,
        cpu: usize,
        probe: &Path,
        arguments: &[&str],
    ) -> anyhow::Result<Self> {
        let mut command = sandbox.command("taskset")?;
        command
            .arg("-c")
            .arg(cpu.to_string())
            .arg(probe)
            .args(arguments)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let child = command
            .spawn()
            .context("the probe could not be started through `taskset`")?;
        Ok(Self { child })
    }

    /// What the probe prints, a line at a time.
    fn lines(&mut self) -> anyhow::Result<Lines> {
        let stdout = self
            .child
            .stdout
            .take()
            .context("the probe has no output")?;
        Ok(Lines::follow(stdout))
    }

    fn stdin(&mut self) -> anyhow::Result<ChildStdin> {
        self.child.stdin.take().context("the probe has no input")
    }

    /// Why the probe stopped, in its own words.
    fn complaint(&mut self) -> String {
        self.child.kill().ok();
        self.child.wait().ok();
        let mut said = String::new();
        if let Some(mut stderr) = self.child.stderr.take() {
            stderr.read_to_string(&mut said).ok();
        }
        said.trim().to_owned()
    }

    /// Waits for a probe that has nothing left to do.
    fn finish(mut self) -> anyhow::Result<()> {
        let status = self.child.wait()?;
        ensure!(status.success(), "the probe ended with {status}");
        Ok(())
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        // Already gone in the ordinary case, and then both do nothing.
        self.child.kill().ok();
        self.child.wait().ok();
    }
}

/// The lines a probe prints, read on a thread of their own so that waiting for one can give up.
struct Lines {
    lines: mpsc::Receiver<String>,
    reader: Option<JoinHandle<()>>,
}

impl Lines {
    fn follow(stdout: ChildStdout) -> Self {
        let (sender, lines) = mpsc::channel();
        let reader = thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else { break };
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            lines,
            reader: Some(reader),
        }
    }

    /// The next line, if one comes within `wait`. The error says whether none came in time or
    /// none will come.
    fn next(&self, wait: Duration) -> Result<String, mpsc::RecvTimeoutError> {
        self.lines.recv_timeout(wait)
    }

    /// Waits for the probe's output to end.
    fn close(mut self) {
        if let Some(reader) = self.reader.take() {
            reader.join().ok();
        }
    }
}

/// The probe's next line, or an error that says why there is none.
fn next_line(lines: &Lines, probe: &mut Probe) -> anyhow::Result<String> {
    match lines.next(PATIENCE) {
        Ok(line) => Ok(line),
        Err(_) => bail!("the probe went quiet: {}", probe.complaint()),
    }
}

/// Waits for `flip` to report that opening started (`open`) or stopped working, and returns
/// the time it gives, in nanoseconds since 1970.
fn changed(lines: &Lines, probe: &mut Probe, open: bool) -> anyhow::Result<u128> {
    let line = next_line(lines, probe)?;
    let expected = if open { "ok" } else { "denied" };
    let at = line
        .split_once(' ')
        .filter(|(state, _)| *state == expected)
        .and_then(|(_, at)| at.parse().ok());
    at.with_context(|| format!("the probe said `{line}` instead of `{expected} <time>`"))
}

/// The system clock, in nanoseconds since 1970. The probe reads the same clock.
fn now() -> anyhow::Result<u128> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos())
}

fn since(earlier: u128, later: u128) -> anyhow::Result<u64> {
    Ok(u64::try_from(later.saturating_sub(earlier))?)
}

/// Something for the probe to connect to: accepts connections on the loopback address and
/// drops them.
struct Listener {
    address: SocketAddrV4,
    stop: Arc<AtomicBool>,
    accepting: Option<JoinHandle<()>>,
}

impl Listener {
    fn start() -> anyhow::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, listener.local_addr()?.port());
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let accepting = thread::spawn(move || {
            for connection in listener.incoming() {
                if stopped.load(Ordering::Relaxed) {
                    break;
                }
                drop(connection);
            }
        });
        Ok(Self {
            address,
            stop,
            accepting: Some(accepting),
        })
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        // The thread waits in `accept`: one last connection lets it see the flag.
        self.stop.store(true, Ordering::Relaxed);
        TcpStream::connect(self.address).ok();
        if let Some(accepting) = self.accepting.take() {
            accepting.join().ok();
        }
    }
}

/// What a reader of the numbers must know about the machine: the processor, whether it is a
/// virtual machine (numbers from one are not results), how the processor's speed was governed,
/// which CPU the probe was pinned to, and what kind of file system held the test files.
pub fn machine(cpu: usize, files: &Path) -> Value {
    let read = |path: &str| fs::read_to_string(path).ok();
    let cpuinfo = read("/proc/cpuinfo").unwrap_or_default();
    let governor = read(&format!(
        "/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_governor"
    ));
    let no_turbo = read("/sys/devices/system/cpu/intel_pstate/no_turbo");
    let mounts = read("/proc/mounts").unwrap_or_default();
    json!({
        "cpu_model": cpu_model(&cpuinfo),
        "cpus": thread::available_parallelism().map_or(0, usize::from),
        "virtual": is_virtual(&cpuinfo),
        "pinned_cpu": cpu,
        "governor": governor.as_deref().map(str::trim),
        "no_turbo": no_turbo.as_deref().map(|value| value.trim() == "1"),
        "test_files_on": filesystem_of(&mounts, files),
    })
}

/// The processor's name, from the text of `/proc/cpuinfo`.
fn cpu_model(cpuinfo: &str) -> Option<&str> {
    let line = cpuinfo
        .lines()
        .find(|line| line.starts_with("model name"))?;
    Some(line.split_once(':')?.1.trim())
}

/// Whether the processor says that it runs under a hypervisor.
fn is_virtual(cpuinfo: &str) -> bool {
    cpuinfo
        .lines()
        .filter(|line| line.starts_with("flags"))
        .any(|line| line.split_whitespace().any(|flag| flag == "hypervisor"))
}

/// The type of the file system `path` is on, from the text of `/proc/mounts`: that of the
/// longest mount point the path lies under.
fn filesystem_of(mounts: &str, path: &Path) -> Option<String> {
    let mounted = mounts.lines().filter_map(|line| {
        let mut fields = line.split_whitespace().skip(1);
        Some((fields.next()?, fields.next()?))
    });
    mounted
        .filter(|(point, _)| path.starts_with(point))
        .max_by_key(|(point, _)| point.len())
        .map(|(_, kind)| kind.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CPUINFO: &str = "processor\t: 0\nmodel name\t: Example CPU @ 3.60GHz\nflags\t\t: fpu \
                           vme sse2 hypervisor_x lm\n";

    #[test]
    fn the_processor_is_read_from_cpuinfo() {
        assert_eq!(cpu_model(CPUINFO), Some("Example CPU @ 3.60GHz"));
        assert_eq!(cpu_model("processor\t: 0\n"), None);
    }

    #[test]
    fn a_virtual_machine_shows_in_the_flags() {
        assert!(!is_virtual(CPUINFO));
        assert!(is_virtual("flags\t\t: fpu hypervisor lm\n"));
        // The word elsewhere proves nothing.
        assert!(!is_virtual("model name\t: hypervisor\nflags\t\t: fpu lm\n"));
    }

    #[test]
    fn a_file_is_on_the_file_system_of_its_longest_mount_point() {
        let mounts = "/dev/sda2 / ext4 rw 0 0\ntmpfs /dev/shm tmpfs rw 0 0\ndevtmpfs /dev \
                      devtmpfs rw 0 0\n";
        let on = |path: &str| filesystem_of(mounts, Path::new(path));
        assert_eq!(on("/dev/shm/bench/file").as_deref(), Some("tmpfs"));
        assert_eq!(on("/dev/null").as_deref(), Some("devtmpfs"));
        assert_eq!(on("/home/user").as_deref(), Some("ext4"));
        assert_eq!(filesystem_of("", Path::new("/")), None);
    }

    #[test]
    fn a_flip_is_a_tagged_line() {
        let stale = Flip::Stale {
            enforcer: "none",
            waited_ns: 5,
            refused: false,
        };
        assert_eq!(
            serde_json::to_string(&stale).unwrap(),
            r#"{"kind":"stale","enforcer":"none","waited_ns":5,"refused":false}"#
        );
    }
}
