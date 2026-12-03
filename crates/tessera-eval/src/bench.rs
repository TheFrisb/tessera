//! The benchmarks: what kernel enforcement costs per operation and how that grows with the
//! number of capabilities held and the length of a path (experiment E3), what it costs whole
//! programs and the start of a tool call (E4), and how fast a change of capabilities reaches a
//! process that is already running, and whether it reaches only what it should (E2).
//!
//! None involves the agent or a model. The harness side here drives an [`Enforcer`]
//! directly, and the measured loop runs in a child process, `tessera-probe`, because the thing
//! to measure is what a process inside a tool call's cgroup pays. That is also why the loops
//! are written by hand: a benchmark library times code in its own process.
//!
//! **Rounds.** Whatever is compared between conditions is measured in rounds. A round goes
//! through the conditions once, in an order drawn anew for each round, and the kernel side is
//! loaded afresh for each condition that needs it. The statistics are made over rounds, not
//! over the runs inside one: runs of one round share a process, a load of the programs and
//! whatever the machine was doing at the time, so they are not independent, and the difference
//! between two conditions can change its sign from one round to the next.
//!
//! **The baseline's cgroup.** Under `unloaded` and `outside` the probe runs in a cgroup of its
//! own beside the ones the kernel side makes ([`CgroupEnforcer`]), so that `inside` differs
//! from `outside` by the lookup and by nothing else.
//!
//! Everything here blocks, and runs on the thread that calls it: the kernel kills a tool
//! process when the thread that started it ends.

use std::{
    fs,
    io::{BufRead as _, BufReader, Read as _, Write as _},
    net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream, UdpSocket},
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
    CgroupEnforcer, EbpfConfig, EbpfEnforcer, Enforcer, LandlockEnforcer, LsmProgram, Mode,
    NoEnforcer, Sandbox, User, Verdict, lsm_programs,
};

use crate::machine::is_virtual;

/// How long the probe may take to say something before the benchmark gives up on it.
const PATIENCE: Duration = Duration::from_secs(30);

/// How many capabilities a call holds in the scaling measurements. The smallest is what the
/// probe needs to start and to open its file.
pub const HELD: [usize; 4] = [4, 10, 100, 1_000];

/// How long the path of the opened file is in the scaling measurement, in bytes, beside the
/// path the test file has anyway. A rule holds at most 248.
pub const PATH_BYTES: [usize; 2] = [120, 240];

/// How many capabilities the call holds while others are granted and revoked around a
/// running probe.
pub const CHURNED: [usize; 2] = [4, 100];

/// Where the kernel's switch for counting the run time of BPF programs is.
const KERNEL_STATS: &str = "/proc/sys/kernel/bpf_stats_enabled";

/// The whole programs that are timed: a name, a command to run before each timed run, and the
/// command. `hyperfine` runs them as written, without a shell, in the directory of the tree.
/// The first three do little but make system calls, each of which the kernel side sees: they
/// are the upper end of what enforcement can cost a program. The last one computes, and is the
/// lower end.
const WORKLOADS: [(&str, Option<&str>, &str); 4] = [
    // Many files and directories created. Numeric owners: asked for names, `tar` looks them
    // up, and on a machine with systemd that is a connection to a Unix socket under
    // `/run/systemd/userdb`, which a call is refused. The program would then do other work
    // inside a call than outside, and other work on one machine than on the next.
    (
        "unpack",
        Some("rm -rf out"),
        "tar -xf tree.tar --one-top-level=out --numeric-owner",
    ),
    // Many files opened by one process.
    ("search", None, "grep -r tessera-needle tree"),
    // Many programs started, each opening a file. On one part of the tree: a start costs a
    // thousand times what an open does.
    ("run-per-file", None, "find tree/p00 -type f -exec cat {} ;"),
    // One program that opens what an interpreter opens to start and then only computes.
    (
        "compute",
        None,
        "python3 -c \"print(sum(i * i for i in range(3000000)))\"",
    ),
];

/// How many files of the tree lie under one of its parts (`tree/p00`, `tree/p01`, ...).
const PART_FILES: u32 = 1_000;

/// How much is measured.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Counts {
    /// How often the conditions are gone through, each time in a new order.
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
    /// Sends on a connected socket per run.
    pub send: u32,
    /// Programs started per run.
    pub spawn: u32,
    /// How often a capability is revoked and granted again, for each number of capabilities
    /// held.
    pub flips: u32,
    /// How long a process is watched after a revocation that cannot reach it.
    pub stale_wait_ms: u64,
    /// Files in the tree the whole programs work on.
    pub tree_files: u32,
    /// Timed runs of a whole program per round and condition.
    pub workload_runs: u32,
    /// How often per round and condition a tool call is set up, used for one short program
    /// and taken down.
    pub setups: u32,
    /// How often a call is begun, changed and ended for each number of capabilities held.
    pub calls: u32,
    /// How often another capability is granted and revoked while a probe keeps using its own.
    pub churn: u32,
}

impl Counts {
    /// For results: ten rounds of three runs, a thousand revocations, ten thousand changes.
    pub const FULL: Self = Self {
        rounds: 10,
        runs: 3,
        open: 100_000,
        open_denied: 1_000,
        connect: 500,
        send: 100_000,
        spawn: 200,
        flips: 1_000,
        stale_wait_ms: 2_000,
        tree_files: 20_000,
        workload_runs: 3,
        setups: 20,
        calls: 30,
        churn: 10_000,
    };
    /// For trying that everything works. Not for numbers.
    pub const QUICK: Self = Self {
        rounds: 2,
        runs: 2,
        open: 2_000,
        open_denied: 200,
        connect: 50,
        send: 2_000,
        spawn: 20,
        flips: 20,
        stale_wait_ms: 200,
        tree_files: 60,
        workload_runs: 3,
        setups: 3,
        calls: 2,
        churn: 50,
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
    /// Whether the kernel counts how often and how long each BPF program runs while the
    /// micro-benchmarks are made (`kernel.bpf_stats_enabled`). The counting costs time on
    /// every run of a program, so a run with it is a cross-check, not a result.
    pub kernel_stats: bool,
}

/// A part of the benchmarks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Part {
    /// Opening, connecting, sending and starting programs, with and without enforcement.
    Micro,
    /// How long a revocation and a grant take to reach a running process.
    Revocation,
    /// More capabilities and longer paths: what an open costs, what the harness's own work on
    /// a call costs, and whether a change reaches only what it should. Needs the kernel side.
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

/// What is compared: where the measured process runs and what is loaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Condition {
    /// No eBPF program is loaded.
    Unloaded,
    /// The programs are loaded, and the process is in a cgroup they were not told about.
    Outside,
    /// The process is in a tool call's cgroup, in enforce mode.
    Inside,
    /// No eBPF program is loaded. The process is in a cgroup of its own and confined by
    /// Landlock rules made from the capabilities it would hold under `inside`. The
    /// comparison: only opens and the setting up of a call are measured under it.
    Landlock,
}

impl Condition {
    const fn name(self) -> &'static str {
        match self {
            Self::Unloaded => "unloaded",
            Self::Outside => "outside",
            Self::Inside => "inside",
            Self::Landlock => "landlock",
        }
    }
}

/// One timed run of an operation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Sample {
    /// `open`, `open-denied`, `connect`, `send` or `spawn`.
    pub operation: &'static str,
    /// `unloaded`: no eBPF program is loaded. `outside`: loaded, the probe in a cgroup the
    /// programs were not told about. `inside`: the probe in a tool call's cgroup, enforcing.
    /// `landlock`: none loaded, the probe confined by Landlock rules from the same
    /// capabilities.
    pub condition: &'static str,
    /// The round, from 1.
    pub round: u32,
    /// Which place the condition had in the round's order, from 1.
    pub position: u32,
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
    /// How long the path of the opened file was, in bytes. Only in the scaling measurement.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_bytes: Option<usize>,
}

/// The timed runs of one whole program in one round.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Workload {
    /// `unpack`, `search`, `run-per-file` or `compute`.
    pub workload: &'static str,
    /// `unloaded`: no eBPF program is loaded. `inside`: in a tool call's cgroup, enforcing.
    pub condition: &'static str,
    /// The round, from 1.
    pub round: u32,
    /// Which place the condition had in the round's order, from 1.
    pub position: u32,
    /// The command, as `hyperfine` was given it.
    pub command: &'static str,
    /// How long each run took, in seconds, as `hyperfine` measured it.
    pub seconds: Vec<f64>,
}

/// One tool call around a program that does nothing: set up, run, taken down.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Setup {
    /// `unloaded`: no kernel side, so that only the program is started. `inside`: the kernel
    /// side makes a cgroup, writes the capabilities, and removes both afterwards. `landlock`:
    /// a cgroup is made, the capabilities become Landlock rules, and the program applies
    /// them to itself before it runs.
    pub condition: &'static str,
    /// The round, from 1.
    pub round: u32,
    /// Which place the condition had in the round's order, from 1.
    pub position: u32,
    /// Which repetition within the round, from 1.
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
        /// How many capabilities the call held.
        capabilities: usize,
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

/// The harness's own work on one call that holds a number of capabilities: no process runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CallCost {
    /// How many capabilities the call held.
    pub capabilities: usize,
    /// Which repetition, from 1.
    pub repetition: u32,
    /// How long beginning the call took: a cgroup, and every rule written to the kernel.
    pub begin_ns: u64,
    /// How long it took to carry out the revocation of one capability.
    pub revoke_ns: u64,
    /// How long it took to carry out the grant of one capability.
    pub grant_ns: u64,
    /// How long ending the call took.
    pub end_ns: u64,
}

/// What a probe saw of its own two files while another capability of its call was granted and
/// revoked again and again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Churn {
    /// What was granted and revoked. `unrelated`: a capability for a file beside the probe's.
    /// `overlapping`: one for the whole directory, with the right to execute alone, which
    /// changes the rule the probe's own file is judged by every time.
    pub change: &'static str,
    /// How many capabilities the call held beside the one that came and went.
    pub capabilities: usize,
    /// How many times the capabilities of the call were changed: grants and revocations.
    pub changes: u32,
    /// How often the probe opened the file it holds the read right for.
    pub opens: u64,
    /// How many of those opens were refused. Every one is a fault.
    pub wrong_refusals: u64,
    /// How often the probe tried the file it holds no read right for.
    pub denied_tries: u64,
    /// How many of those tries were let through. Every one is a fault.
    pub wrong_allows: u64,
}

/// What the kernel counted for one BPF program on an LSM hook while one operation was measured
/// under `inside`. Only with [`Options::kernel_stats`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ProgramRuns {
    /// The operation that was being measured.
    pub operation: &'static str,
    /// The round, from 1.
    pub round: u32,
    /// The program, by the name the kernel has for it (at most 15 bytes).
    pub program: String,
    /// How often the probe did the operation in that time, the warm-up included.
    pub operations: u64,
    /// How often the program ran in that time, for any process on the machine.
    pub run_count: u64,
    /// How long it ran in all, by the kernel's clock.
    pub run_time_ns: u64,
}

/// What a run of the benchmarks measured.
#[derive(Clone, Debug)]
pub struct Results {
    /// The micro-benchmark runs, in the order they were made.
    pub samples: Vec<Sample>,
    /// The revocation measurements.
    pub flips: Vec<Flip>,
    /// Opens with more capabilities held and longer paths.
    pub scaling: Vec<Sample>,
    /// The harness's work on a call, by the number of capabilities.
    pub calls: Vec<CallCost>,
    /// What a probe saw while other capabilities came and went.
    pub churn: Vec<Churn>,
    /// The whole programs.
    pub workloads: Vec<Workload>,
    /// The tool calls around a program that does nothing.
    pub setups: Vec<Setup>,
    /// The kernel's own count of the programs' runs, if it was asked for.
    pub kernel_stats: Vec<ProgramRuns>,
    /// The machine the numbers are from: see [`machine`].
    pub machine: Value,
    /// What the orders of the rounds were drawn from. Every sample says which place its
    /// condition had; this is for whoever wants the same orders again.
    pub seed: u64,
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
    let config = |part: &str| {
        let mut config = EbpfConfig::new(format!("{}-{part}", options.run), options.user);
        config.mode = Mode::Enforce;
        config
    };
    let ebpf = |part: &str| {
        EbpfEnforcer::start(&config(part)).context("the kernel side could not be started")
    };
    let landlock = |part: &str| {
        let config = config(part);
        LandlockEnforcer::start(&config.cgroup_root, &config.run_id, options.user)
            .context("Landlock could not be started")
    };
    // The comparison is made where the kernel side is measured, as root, and only on a
    // kernel that has Landlock.
    let with_landlock = options.root && LandlockEnforcer::is_offered();
    // Where the probe runs when it is not in a tool call: a cgroup like a call's, which no
    // program was told about. Without root there are no cgroups to make.
    let plain: Box<dyn Enforcer> = if options.root {
        let config = config("plain");
        let started = CgroupEnforcer::start(&config.cgroup_root, &config.run_id, options.user);
        Box::new(started.context("the baseline's cgroup could not be made")?)
    } else {
        Box::new(none)
    };
    let seed = u64::try_from(now()? & u128::from(u64::MAX))?;
    let mut order = Order::new(seed);
    let counting = if options.kernel_stats && options.root {
        Some(KernelStats::enable()?)
    } else {
        None
    };
    let mut bench = Bench {
        options,
        files: &files,
        stop,
        progress,
        calls: 0,
        kernel_stats: Vec::new(),
    };
    let rounds = options.counts.rounds;
    let mut compared = vec![Condition::Unloaded];
    if options.root {
        compared.extend([Condition::Outside, Condition::Inside]);
    }
    if with_landlock {
        compared.push(Condition::Landlock);
    }

    let mut samples = Vec::new();
    let wanted = |part| options.parts.contains(&part);
    if wanted(Part::Micro) {
        for round in 1..=rounds {
            for (place, condition) in order.shuffled(&compared).into_iter().enumerate() {
                let at = Place::new(condition, round, place)?;
                // The programs are loaded for one condition and gone again after it: what
                // comes next in the round starts from the same state every time.
                let measured = match condition {
                    Condition::Unloaded => bench.condition(at, plain.as_ref()),
                    Condition::Outside => {
                        let _loaded = ebpf(&format!("micro-{round}-outside"))?;
                        bench.condition(at, plain.as_ref())
                    }
                    Condition::Inside => {
                        bench.condition(at, &ebpf(&format!("micro-{round}-inside"))?)
                    }
                    Condition::Landlock => {
                        bench.condition(at, &landlock(&format!("micro-{round}-landlock"))?)
                    }
                };
                samples.extend(measured?);
            }
        }
    }
    drop(counting);
    let mut flips = Vec::new();
    if wanted(Part::Revocation) {
        flips.push(bench.stale(&none)?);
        if options.root {
            let ebpf = ebpf("revocation")?;
            for size in HELD {
                flips.extend(bench.latencies(&ebpf, size)?);
            }
        }
    }
    let (mut scaling, mut calls, mut churn) = (Vec::new(), Vec::new(), Vec::new());
    if wanted(Part::Scaling) && options.root {
        let ebpf = ebpf("scaling")?;
        for round in 1..=rounds {
            for target in &files.targets {
                for size in HELD {
                    scaling.extend(bench.scaling(round, size, target, &ebpf)?);
                }
            }
        }
        calls = bench.call_costs(&ebpf)?;
        for size in CHURNED {
            for overlapping in [false, true] {
                churn.push(bench.churn(&ebpf, size, overlapping)?);
            }
        }
    }
    let (mut workloads, mut setups) = (Vec::new(), Vec::new());
    if wanted(Part::Workloads) {
        let tree = Tree::new(&files.dir, options.counts.tree_files, options.user, &none)?;
        let compared: &[Condition] = if options.root {
            &[Condition::Unloaded, Condition::Inside]
        } else {
            &[Condition::Unloaded]
        };
        for round in 1..=rounds {
            for (place, condition) in order.shuffled(compared).into_iter().enumerate() {
                let at = Place::new(condition, round, place)?;
                let measured = if condition == Condition::Inside {
                    bench.workloads(at, &ebpf(&format!("macro-{round}"))?, &tree)
                } else {
                    bench.workloads(at, plain.as_ref(), &tree)
                };
                workloads.extend(measured?);
            }
        }
        let mut compared = compared.to_vec();
        if with_landlock {
            compared.push(Condition::Landlock);
        }
        for round in 1..=rounds {
            for (place, condition) in order.shuffled(&compared).into_iter().enumerate() {
                let at = Place::new(condition, round, place)?;
                // Here the baseline is no call at all: what is measured is everything the
                // kernel side adds around a program, its cgroup included.
                let measured = match condition {
                    Condition::Inside => bench.setups(at, &ebpf(&format!("setup-{round}"))?),
                    Condition::Landlock => {
                        bench.setups(at, &landlock(&format!("setup-{round}-landlock"))?)
                    }
                    Condition::Unloaded | Condition::Outside => bench.setups(at, &none),
                };
                setups.extend(measured?);
            }
        }
    }
    Ok(Results {
        samples,
        flips,
        scaling,
        calls,
        churn,
        workloads,
        setups,
        kernel_stats: bench.kernel_stats,
        machine,
        seed,
    })
}

/// A condition at its place in a round.
#[derive(Clone, Copy, Debug)]
struct Place {
    condition: Condition,
    round: u32,
    /// From 1.
    position: u32,
}

impl Place {
    fn new(condition: Condition, round: u32, place: usize) -> anyhow::Result<Self> {
        Ok(Self {
            condition,
            round,
            position: u32::try_from(place + 1)?,
        })
    }
}

/// The source of the orders the conditions are measured in. A fixed order would let anything
/// that drifts during a round (heat, the page cache, a background job) count for or against
/// the same condition every time.
///
/// The numbers come from the `SplitMix64` generator: a few lines, no dependency, and far better
/// than is needed to shuffle three things.
#[derive(Debug)]
struct Order {
    state: u64,
}

impl Order {
    const fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    const fn next(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut mixed = self.state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    /// `items` in a new order (Fisher and Yates).
    fn shuffled<T: Copy>(&mut self, items: &[T]) -> Vec<T> {
        let mut shuffled = items.to_vec();
        for last in (1..shuffled.len()).rev() {
            // The remainder of a 64-bit number by a number this small is close enough to even.
            let pick = usize::try_from(self.next() % (last as u64 + 1)).unwrap_or(0);
            shuffled.swap(last, pick);
        }
        shuffled
    }
}

/// The kernel's count of the run time of BPF programs, switched on. Dropping this puts the
/// switch back where it was.
#[derive(Debug)]
struct KernelStats {
    before: String,
}

impl KernelStats {
    fn enable() -> anyhow::Result<Self> {
        let before = fs::read_to_string(KERNEL_STATS)
            .with_context(|| format!("{KERNEL_STATS} could not be read"))?;
        fs::write(KERNEL_STATS, "1")
            .with_context(|| format!("{KERNEL_STATS} could not be written"))?;
        Ok(Self { before })
    }
}

impl Drop for KernelStats {
    fn drop(&mut self) {
        // Nothing to be done about a failure here; the next reboot resets it.
        fs::write(KERNEL_STATS, self.before.trim()).ok();
    }
}

/// What the measurements share.
struct Bench<'a> {
    options: &'a Options,
    files: &'a Files,
    stop: &'a AtomicBool,
    progress: &'a mut dyn FnMut(&str),
    /// How many calls have been begun: each gets the next number.
    calls: u64,
    /// What the kernel counted, if it was asked to.
    kernel_stats: Vec<ProgramRuns>,
}

impl Bench<'_> {
    /// Measures every operation once under one condition. Under `inside` the probe runs in a
    /// call's cgroup with capabilities, where a refused open can be measured too. Under
    /// `landlock` it holds the same capabilities as Landlock rules, and only opens are
    /// measured: the comparison is about what a check on an open costs.
    fn condition(&mut self, at: Place, enforcer: &dyn Enforcer) -> anyhow::Result<Vec<Sample>> {
        let counts = self.options.counts;
        let inside = at.condition == Condition::Inside;
        let landlock = at.condition == Condition::Landlock;
        let condition = at.condition.name();
        let listener = Listener::start()?;
        let mut operations = vec![
            (
                "open",
                self.files.allowed.display().to_string(),
                counts.open,
            ),
            ("connect", listener.address.to_string(), counts.connect),
            ("send", listener.datagrams.to_string(), counts.send),
            ("spawn", "/usr/bin/true".to_owned(), counts.spawn),
        ];
        if inside || landlock {
            let denied = self.files.denied.display().to_string();
            operations.insert(1, ("open-denied", denied, counts.open_denied));
        }
        if landlock {
            operations.truncate(2);
        }

        let mut samples = Vec::new();
        for (operation, target, iterations) in operations {
            let call = self.next_call();
            let capabilities = if inside || landlock {
                let endpoints = [listener.address, listener.datagrams];
                let (store, _) = self
                    .files
                    .capabilities(call, &self.files.allowed, &endpoints)?;
                held(&store, call)
            } else {
                Vec::new()
            };
            let sandbox = enforcer.begin_call(call, &capabilities)?;
            let counted = self.counted(inside)?;
            let timed = self.measure(&sandbox, enforcer, inside, operation, &target, iterations);
            let ran = self.counted(inside);
            // Whatever the measurement did, the call ends: that kills the probe if it is left.
            enforcer.end_call(sandbox)?;
            let timed = timed.with_context(|| format!("`{operation}` under `{condition}`"))?;
            if let (Some(before), Some(after)) = (counted, ran?) {
                // What the probe did in between: its runs and its warm-up.
                let warm_up = (iterations / 10).max(10);
                let operations = u64::from(counts.runs * iterations + warm_up);
                self.kernel_stats.extend(program_runs(
                    operation, at.round, operations, &before, &after,
                ));
            }

            let median =
                median(timed.iter().map(|(nanoseconds, _)| *nanoseconds)) / u64::from(iterations);
            (self.progress)(&format!(
                "{condition:<9} {operation:<12} round {}: about {median} ns each",
                at.round
            ));
            for (index, (nanoseconds, reported)) in timed.into_iter().enumerate() {
                samples.push(Sample {
                    operation,
                    condition,
                    round: at.round,
                    position: at.position,
                    run: u32::try_from(index + 1)?,
                    iterations: u64::from(iterations),
                    nanoseconds,
                    reported,
                    capabilities: None,
                    path_bytes: None,
                });
            }
        }
        Ok(samples)
    }

    /// What the kernel has counted for the programs on LSM hooks so far, if this run asked
    /// for the count and `inside` says the programs of this harness are the ones being used.
    fn counted(&self, inside: bool) -> anyhow::Result<Option<Vec<LsmProgram>>> {
        if inside && self.options.kernel_stats {
            Ok(Some(lsm_programs()?))
        } else {
            Ok(None)
        }
    }

    /// Measures opens of `target` in a call that holds `size` capabilities. Those beyond what
    /// the probe needs are chosen to give the lookup the most to do: see
    /// [`Files::crowded`].
    fn scaling(
        &mut self,
        round: u32,
        size: usize,
        target: &Path,
        enforcer: &EbpfEnforcer,
    ) -> anyhow::Result<Vec<Sample>> {
        let call = self.next_call();
        let (store, _) = self.files.crowded(call, target, size)?;
        let capabilities = held(&store, call);
        let iterations = self.options.counts.open;
        let path_bytes = target.as_os_str().len();
        let sandbox = enforcer.begin_call(call, &capabilities)?;
        let name = target.display().to_string();
        let timed = self.measure(&sandbox, enforcer, true, "open", &name, iterations);
        enforcer.end_call(sandbox)?;
        let timed = timed.with_context(|| {
            format!("`open` of a path of {path_bytes} bytes with {size} capabilities")
        })?;

        let median =
            median(timed.iter().map(|(nanoseconds, _)| *nanoseconds)) / u64::from(iterations);
        (self.progress)(&format!(
            "scaling   {size:>5} held, {path_bytes:>3} bytes  round {round}: about {median} ns each"
        ));
        let mut samples = Vec::new();
        for (index, (nanoseconds, reported)) in timed.into_iter().enumerate() {
            samples.push(Sample {
                operation: "open",
                condition: "inside",
                round,
                position: 1,
                run: u32::try_from(index + 1)?,
                iterations: u64::from(iterations),
                nanoseconds,
                reported,
                capabilities: Some(size),
                path_bytes: Some(path_bytes),
            });
        }
        Ok(samples)
    }

    /// Times the harness's own work on a call, for each number of capabilities: beginning it,
    /// revoking one capability, granting it again, ending it. No process runs. The sizes take
    /// turns, so that none has the machine's quiet minute to itself.
    fn call_costs(&mut self, enforcer: &EbpfEnforcer) -> anyhow::Result<Vec<CallCost>> {
        let mut costs = Vec::new();
        for repetition in 1..=self.options.counts.calls {
            for size in HELD {
                ensure!(!self.stop.load(Ordering::Relaxed), "interrupted");
                let call = self.next_call();
                let (mut store, file) = self.files.crowded(call, &self.files.allowed, size)?;
                let capabilities = held(&store, call);
                let asked = Instant::now();
                let sandbox = enforcer.begin_call(call, &capabilities)?;
                let begin_ns = nanoseconds(asked)?;

                store.revoke(file)?;
                let capabilities = held(&store, call);
                let asked = Instant::now();
                let revoked = enforcer.update_call(call, &capabilities);
                let revoke_ns = nanoseconds(asked)?;

                let resource = Resource::exact(AbsPath::new(&self.files.allowed)?);
                store.mint(Holder::Call(call), resource, Rights::READ)?;
                let capabilities = held(&store, call);
                let asked = Instant::now();
                let granted = enforcer.update_call(call, &capabilities);
                let grant_ns = nanoseconds(asked)?;

                let asked = Instant::now();
                enforcer.end_call(sandbox)?;
                let end_ns = nanoseconds(asked)?;
                revoked?;
                granted?;
                costs.push(CallCost {
                    capabilities: size,
                    repetition,
                    begin_ns,
                    revoke_ns,
                    grant_ns,
                    end_ns,
                });
            }
        }
        for size in HELD {
            let of_size = costs.iter().filter(|cost| cost.capabilities == size);
            let begin = median(of_size.clone().map(|cost| cost.begin_ns));
            let revoke = median(of_size.map(|cost| cost.revoke_ns));
            (self.progress)(&format!(
                "a call    {size:>5} held: about {} µs to begin, {} µs to revoke one",
                begin / 1_000,
                revoke / 1_000
            ));
        }
        Ok(costs)
    }

    /// Grants and revokes one capability of a call again and again while a probe in that call
    /// keeps opening a file it may read and a file it may not, and returns what the probe saw.
    ///
    /// A change of capabilities is several writes to the kernel's map, one entry at a time,
    /// and a process can be judged between two of them. The claim is that it is then judged by
    /// no less than both the old and the new set allow, and by no more. `overlapping` picks
    /// the change that tests it: a capability for the whole directory with the right to
    /// execute alone (no rule of the call has it there), which rewrites the entry for the
    /// probe's own file, and every other entry below the directory, each time it comes and
    /// goes.
    fn churn(
        &mut self,
        enforcer: &EbpfEnforcer,
        size: usize,
        overlapping: bool,
    ) -> anyhow::Result<Churn> {
        let call = self.next_call();
        let (mut store, _) = self.files.crowded(call, &self.files.allowed, size)?;
        let holder = Holder::Call(call);
        let (change, coming, rights) = if overlapping {
            let directory = Resource::subtree(AbsPath::new(&self.files.dir)?);
            ("overlapping", directory, Rights::EXEC)
        } else {
            let beside = Resource::exact(AbsPath::new(self.files.dir.join("churned"))?);
            ("unrelated", beside, Rights::READ | Rights::WRITE)
        };
        let sandbox = enforcer.begin_call(call, &held(&store, call))?;
        let allowed = self.files.allowed.display().to_string();
        let denied = self.files.denied.display().to_string();
        let arguments = ["steady", allowed.as_str(), denied.as_str()];
        let mut probe = Probe::start(&sandbox, self.options.cpu, &self.files.probe, &arguments)?;
        let lines = probe.lines()?;
        let mut stop = probe.stdin()?;

        let mut changes = 0;
        let mut watched = (|| -> anyhow::Result<String> {
            let ready = next_line(&lines, &mut probe)?;
            ensure!(
                ready == "ready",
                "the probe said `{ready}` instead of `ready`"
            );
            for _ in 0..self.options.counts.churn {
                ensure!(!self.stop.load(Ordering::Relaxed), "interrupted");
                let granted = store.mint(holder, coming.clone(), rights)?;
                enforcer.update_call(call, &held(&store, call))?;
                store.revoke(granted)?;
                enforcer.update_call(call, &held(&store, call))?;
                changes += 2;
                // The refusals of the file the probe may not read are reported: thrown away
                // here, so that they do not pile up.
                enforcer.take_events()?;
            }
            stop.write_all(b"\n")?;
            next_line(&lines, &mut probe)
        })();
        if watched.is_ok() {
            lines.close();
            watched = probe.finish().and(watched);
        }
        enforcer.end_call(sandbox)?;
        let line = watched.with_context(|| format!("`{change}` changes with {size} held"))?;
        let seen: Seen = serde_json::from_str(&line)
            .with_context(|| format!("the probe said `{line}` instead of what it counted"))?;
        (self.progress)(&format!(
            "churn     {size:>5} held, {change}: {changes} changes, {} opens, {} wrongly refused, \
             {} wrongly allowed",
            seen.opens, seen.wrong_refusals, seen.wrong_allows
        ));
        Ok(Churn {
            change,
            capabilities: size,
            changes,
            opens: seen.opens,
            wrong_refusals: seen.wrong_refusals,
            denied_tries: seen.denied_tries,
            wrong_allows: seen.wrong_allows,
        })
    }

    /// Times every whole program once under one condition, with `hyperfine` running in the
    /// call like any tool. Under `inside` the call has capabilities.
    fn workloads(
        &mut self,
        at: Place,
        enforcer: &dyn Enforcer,
        tree: &Tree,
    ) -> anyhow::Result<Vec<Workload>> {
        let condition = at.condition.name();
        let runs = self.options.counts.workload_runs.to_string();
        let mut measured = Vec::new();
        for (workload, prepare, command) in WORKLOADS {
            ensure!(!self.stop.load(Ordering::Relaxed), "interrupted");
            let call = self.next_call();
            let capabilities = if at.condition == Condition::Inside {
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
            let seconds = timed.with_context(|| format!("`{workload}` under `{condition}`"))?;
            ensure!(
                refused.is_empty(),
                "`{workload}` was refused what it asked for: {}",
                refused.join(", ")
            );
            let mut sorted = seconds.clone();
            sorted.sort_by(f64::total_cmp);
            let middle = sorted.get(sorted.len() / 2).copied().unwrap_or_default();
            (self.progress)(&format!(
                "{condition:<9} {workload:<12} round {}: about {:.1} ms a run",
                at.round,
                middle * 1e3
            ));
            measured.push(Workload {
                workload,
                condition,
                round: at.round,
                position: at.position,
                command,
                seconds,
            });
        }
        Ok(measured)
    }

    /// Sets a tool call up, runs a program that does nothing in it and takes it down, a few
    /// times, and times the three steps.
    fn setups(&mut self, at: Place, enforcer: &dyn Enforcer) -> anyhow::Result<Vec<Setup>> {
        let condition = at.condition.name();
        let mut setups = Vec::new();
        for repetition in 1..=self.options.counts.setups {
            ensure!(!self.stop.load(Ordering::Relaxed), "interrupted");
            let call = self.next_call();
            // What any call holds: enough for a program to start.
            let (store, _) = self.files.capabilities(call, &self.files.allowed, &[])?;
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
                round: at.round,
                position: at.position,
                repetition,
                begin_ns: u64::try_from((begun - asked).as_nanos())?,
                run_ns: u64::try_from((ran - begun).as_nanos())?,
                end_ns: u64::try_from((ended - ran).as_nanos())?,
            });
        }
        let whole = setups
            .iter()
            .map(|setup| setup.begin_ns + setup.run_ns + setup.end_ns);
        (self.progress)(&format!(
            "{condition:<9} a call around `true`, round {}: about {} µs",
            at.round,
            median(whole) / 1_000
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
    /// file, and measures how long each change takes to show. The call holds `size`
    /// capabilities: every change makes the harness work through all of them.
    fn latencies(&mut self, enforcer: &EbpfEnforcer, size: usize) -> anyhow::Result<Vec<Flip>> {
        let call = self.next_call();
        let (mut store, mut file) = self.files.crowded(call, &self.files.allowed, size)?;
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
                capabilities: size,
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
        measured.with_context(|| format!("revocation with {size} capabilities held"))?;
        (self.progress)(&format!(
            "revocation {size:>4} held: {} revocations and grants reached the running probe",
            flips.len()
        ));
        Ok(flips)
    }

    /// The same revocation with no kernel side: the capability is withdrawn in the harness,
    /// and the probe is watched for a refusal that does not come.
    fn stale(&mut self, enforcer: &NoEnforcer) -> anyhow::Result<Flip> {
        let call = self.next_call();
        let (mut store, file) = self.files.capabilities(call, &self.files.allowed, &[])?;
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

/// The middle one of `values`, or zero if there are none.
fn median(values: impl Iterator<Item = u64>) -> u64 {
    let mut sorted: Vec<u64> = values.collect();
    sorted.sort_unstable();
    sorted.get(sorted.len() / 2).copied().unwrap_or_default()
}

/// The time since `asked`, in nanoseconds.
fn nanoseconds(asked: Instant) -> anyhow::Result<u64> {
    Ok(u64::try_from(asked.elapsed().as_nanos())?)
}

/// What the kernel counted between two listings of the programs on LSM hooks, per program
/// that ran in between. A program is known by its id, which a new load changes.
fn program_runs(
    operation: &'static str,
    round: u32,
    operations: u64,
    before: &[LsmProgram],
    after: &[LsmProgram],
) -> Vec<ProgramRuns> {
    let mut runs = Vec::new();
    for program in after {
        let earlier = before.iter().find(|earlier| earlier.id == program.id);
        let (count, time) =
            earlier.map_or((0, 0), |earlier| (earlier.run_count, earlier.run_time_ns));
        let run_count = program.run_count.saturating_sub(count);
        if run_count > 0 {
            runs.push(ProgramRuns {
                operation,
                round,
                program: program.name.clone(),
                operations,
                run_count,
                run_time_ns: program.run_time_ns.saturating_sub(time),
            });
        }
    }
    runs
}

/// What `tessera-probe steady` counted.
#[derive(Debug, Deserialize)]
struct Seen {
    opens: u64,
    wrong_refusals: u64,
    denied_tries: u64,
    wrong_allows: u64,
}

/// The files of a benchmark run. Removed when this is dropped.
struct Files {
    /// The directory the files are in, on a file system in memory where there is one.
    dir: PathBuf,
    /// A file the probe gets a capability for.
    allowed: PathBuf,
    /// A file it gets none for. Ordinary permissions would let it in.
    denied: PathBuf,
    /// The files that are opened in the scaling measurement: `allowed`, and one deeper down
    /// for each length of [`PATH_BYTES`].
    targets: Vec<PathBuf>,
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
        let mut targets = vec![allowed.clone()];
        for bytes in PATH_BYTES {
            targets.push(deep_file(&dir, bytes)?);
        }
        for file in targets.iter().chain([&denied]) {
            fs::write(
                file, "tessera
",
            )?;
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
            targets,
            probe: copy,
            _data: files,
            _tools: tools,
        })
    }

    /// What the probe holds inside a call: what a program needs to start, the probe itself,
    /// `file` to read, and the `endpoints` to connect to. Returns the store and the id of the
    /// capability for the file.
    fn capabilities(
        &self,
        call: ToolCallId,
        file: &Path,
        endpoints: &[SocketAddrV4],
    ) -> anyhow::Result<(CapabilityStore, tessera_cap::CapabilityId)> {
        let holder = Holder::Call(call);
        let run = Rights::READ | Rights::EXEC;
        let mut store = CapabilityStore::new();
        store.mint(holder, Resource::subtree(AbsPath::new("/usr")?), run)?;
        let cache = Resource::exact(AbsPath::new("/etc/ld.so.cache")?);
        store.mint(holder, cache, Rights::READ)?;
        store.mint(holder, Resource::exact(AbsPath::new(&self.probe)?), run)?;
        for endpoint in endpoints {
            let endpoint = Resource::Net {
                addr: *endpoint.ip(),
                port: Some(endpoint.port()),
            };
            store.mint(holder, endpoint, Rights::CONNECT)?;
        }
        let file = Resource::exact(AbsPath::new(file)?);
        let file = store.mint(holder, file, Rights::READ)?;
        Ok((store, file))
    }

    /// The same for a call that holds `size` capabilities in all, where the ones beyond what
    /// the probe needs are there to give the lookup of `target` work.
    ///
    /// The kernel keeps the rules of all calls in one tree, ordered by the bytes of their
    /// paths, and a lookup walks down it along the path that is opened. A rule for a file in
    /// another directory hangs off that walk at one place and costs nothing however many of
    /// its kind there are. So the extra rules are of the two kinds a lookup cannot step
    /// around. First the directories above `target`, each as a rule of its own: every one of
    /// them matches, and the walk passes through all of them. Then rules that agree with
    /// `target` up to some byte and differ after it, the byte moving along the whole path:
    /// each adds a fork on the walk itself.
    ///
    /// The rules for the directories carry the write right alone. Rights add up along a path,
    /// so one of them with the read right would keep `target` readable after its own
    /// capability is revoked, and would let the probe read the file it must not.
    fn crowded(
        &self,
        call: ToolCallId,
        target: &Path,
        size: usize,
    ) -> anyhow::Result<(CapabilityStore, tessera_cap::CapabilityId)> {
        let (mut store, file) = self.capabilities(call, target, &[])?;
        let holder = Holder::Call(call);
        let needed = held(&store, call).len();
        ensure!(
            needed <= size,
            "the probe alone needs {needed} capabilities, more than {size}"
        );
        let mut room = size - needed;
        for above in target.ancestors().skip(1) {
            if room == 0 || !above.starts_with(&self.dir) {
                break;
            }
            let above = Resource::subtree(AbsPath::new(above)?);
            store.mint(holder, above, Rights::WRITE)?;
            room -= 1;
        }
        let path = target
            .to_str()
            .context("the path of a test file is not text")?;
        // Forks only below the directory of the test files: above it other people's rules
        // would have to be imitated.
        let first = self.dir.as_os_str().len() + 1;
        let places = path.len().saturating_sub(first).max(1);
        for index in 0..room {
            let cut = first + index * 7 % places;
            let fork = format!("{}~{index:04}", &path[..cut]);
            let fork = Resource::exact(AbsPath::new(&fork)?);
            store.mint(holder, fork, Rights::READ)?;
        }
        ensure!(
            held(&store, call).len() == size,
            "{} capabilities were made instead of {size}",
            held(&store, call).len()
        );
        Ok((store, file))
    }
}

/// Makes directories below `dir`, one inside the other, so that a file named `allowed` in the
/// last one has a path of exactly `bytes` bytes, and returns that path. The file is not made.
fn deep_file(dir: &Path, bytes: usize) -> anyhow::Result<PathBuf> {
    const FILE: &str = "/allowed";
    let mut path = dir.to_owned();
    loop {
        let left = bytes.saturating_sub(path.as_os_str().len() + FILE.len());
        // A directory needs a slash and at least one more byte.
        if left < 2 {
            break;
        }
        let name = (left - 1).min(16);
        // Never leave a single byte over: no directory fits into it.
        let name = if left - 1 - name == 1 { name - 1 } else { name };
        path.push("d".repeat(name));
    }
    fs::create_dir_all(&path)?;
    for made in path.ancestors().take_while(|made| *made != dir) {
        fs::set_permissions(made, fs::Permissions::from_mode(0o755))?;
    }
    let file = path.join("allowed");
    ensure!(
        file.as_os_str().len() == bytes,
        "{} is too long for a test file with a path of {bytes} bytes",
        dir.display()
    );
    Ok(file)
}

fn held(store: &CapabilityStore, call: ToolCallId) -> Vec<Capability> {
    store.held_by(Holder::Call(call)).cloned().collect()
}

/// What the whole programs work on: a directory with a tree of text files and an archive of
/// it, both the tool user's. Lies in the directory of the test files and goes with it.
///
/// ```text
/// work/
///   tree/p00/d00/f00000.txt ...   a thousand files to a part, twenty to a directory, every
///                                 tenth with the word searched
///   tree.tar                      the tree, for `unpack`
///   out/                          where `unpack` puts it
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
            let part = tree.join(format!("p{:02}", index / PART_FILES));
            if index % PART_FILES == 0 {
                fs::create_dir(&part)?;
                made.push(part.clone());
            }
            let directory = part.join(format!("d{:02}", index % PART_FILES / 20));
            if index % 20 == 0 {
                fs::create_dir(&directory)?;
                made.push(directory.clone());
            }
            let mut text = format!(
                "file {index}
"
            );
            text.push_str(
                &"nothing to see here
"
                .repeat(20),
            );
            if index % 10 == 0 {
                text.push_str(
                    "tessera-needle
",
                );
            }
            let file = directory.join(format!("f{index:05}.txt"));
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
    /// and the shell look up user names, `hyperfine` and Python read under `/proc`). Nothing
    /// may be refused, or the program would do other work than it does without the kernel side.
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

/// Something for the probe to connect and to send to: accepts connections on the loopback
/// address and drops them, and holds a socket for datagrams that nobody reads. A datagram that
/// finds the socket's buffer full is dropped by the kernel, and the sender is none the wiser.
struct Listener {
    address: SocketAddrV4,
    /// Where datagrams go.
    datagrams: SocketAddrV4,
    _unread: UdpSocket,
    stop: Arc<AtomicBool>,
    accepting: Option<JoinHandle<()>>,
}

impl Listener {
    fn start() -> anyhow::Result<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, listener.local_addr()?.port());
        let unread = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        let datagrams = SocketAddrV4::new(Ipv4Addr::LOCALHOST, unread.local_addr()?.port());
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
            datagrams,
            _unread: unread,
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
    fn an_order_is_a_permutation_that_its_seed_decides() {
        let conditions = [Condition::Unloaded, Condition::Outside, Condition::Inside];
        let mut order = Order::new(7);
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..200 {
            let shuffled = order.shuffled(&conditions);
            assert_eq!(shuffled.len(), 3);
            for condition in conditions {
                assert!(shuffled.contains(&condition), "{shuffled:?}");
            }
            seen.insert(shuffled.iter().map(|c| c.name()).collect::<Vec<_>>());
        }
        // Every one of the six orders turns up, so no condition keeps a place to itself.
        assert_eq!(seen.len(), 6, "{seen:?}");

        let again = |seed| {
            let mut order = Order::new(seed);
            (0..10)
                .map(|_| order.shuffled(&[1, 2, 3, 4, 5]))
                .collect::<Vec<_>>()
        };
        assert_eq!(again(42), again(42));
        assert_ne!(again(42), again(43));
    }

    #[test]
    fn a_deep_file_has_a_path_of_exactly_the_bytes_asked_for() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().canonicalize().unwrap();
        for bytes in dir.as_os_str().len() + 12..=dir.as_os_str().len() + 60 {
            let file = deep_file(&dir, bytes).unwrap();
            assert_eq!(file.as_os_str().len(), bytes);
            assert!(file.parent().unwrap().is_dir());
            assert!(file.starts_with(&dir));
        }
        // A path shorter than the directory itself cannot be made.
        assert!(deep_file(&dir, 4).is_err());
    }

    #[test]
    fn a_crowded_call_holds_the_number_asked_for_along_the_path() {
        let files = Files::new(Path::new("/usr/bin/true"), None).unwrap();
        let call = ToolCallId::new(1);
        for target in &files.targets {
            for size in HELD {
                let (store, file) = files.crowded(call, target, size).unwrap();
                let capabilities = held(&store, call);
                assert_eq!(capabilities.len(), size);
                // The capability for the file itself is among them, and the others are for
                // other paths: no two rules are the same.
                assert!(capabilities.iter().any(|capability| capability.id == file));
                let mut resources: Vec<String> = capabilities
                    .iter()
                    .map(|capability| format!("{:?}", capability.resource))
                    .collect();
                resources.sort_unstable();
                resources.dedup();
                assert_eq!(resources.len(), size);
            }
        }
        // The longest path still fits a rule.
        let longest = files.targets.last().unwrap().as_os_str().len();
        assert_eq!(longest, 240);
        // Fewer capabilities than the probe needs is a mistake of the caller.
        assert!(files.crowded(call, &files.allowed, 2).is_err());
    }

    #[test]
    fn the_kernel_count_of_a_program_is_what_it_gained() {
        let program = |id, name: &str, run_count, run_time_ns| LsmProgram {
            id,
            name: name.to_owned(),
            run_count,
            run_time_ns,
        };
        let before = [
            program(1, "file_open", 100, 5_000),
            program(2, "idle", 7, 70),
        ];
        // The third program was loaded in between: all it has counts.
        let after = [
            program(1, "file_open", 350, 30_000),
            program(2, "idle", 7, 70),
            program(3, "late", 4, 40),
        ];
        let runs = program_runs("open", 2, 200, &before, &after);
        let seen: Vec<_> = runs
            .iter()
            .map(|run| (run.program.as_str(), run.run_count, run.run_time_ns))
            .collect();
        assert_eq!(seen, [("file_open", 250, 25_000), ("late", 4, 40)]);
        assert!(
            runs.iter()
                .all(|run| run.operations == 200 && run.round == 2)
        );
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
