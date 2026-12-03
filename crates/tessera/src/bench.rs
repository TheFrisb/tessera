//! `tessera bench`: the micro-benchmarks and the revocation measurement of the evaluation.
//!
//! Prints a line per measurement and leaves the raw numbers in a run directory. Tables and
//! figures are made from that directory by `scripts/plot.py`, not here.

use std::{
    fs,
    io::Write,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};

use anyhow::{Context as _, ensure};
use jiff::Timestamp;
use serde_json::json;
use tessera_agent::RunId;
use tessera_enforcer::User;
use tessera_eval::bench::{self, Counts, Options, Part};

use crate::{
    attack::probe,
    cli::{self, BenchArguments},
    setup::tool_user,
    stop::Stop,
};

/// Runs the benchmarks and writes what happens to `out`.
pub(crate) fn bench(arguments: &BenchArguments, mut out: impl Write) -> anyhow::Result<()> {
    let user = tool_user(arguments.tool_user, arguments.root_tools)?;
    let cpus = thread::available_parallelism().map_or(1, usize::from);
    // The last CPU by default: the first ones are where everything else tends to run.
    let cpu = arguments.cpu.unwrap_or(cpus - 1);
    ensure!(cpu < cpus, "there is no CPU {cpu}: this machine has {cpus}");
    let id = RunId::new();
    let parts = match arguments.only {
        None if arguments.kernel_stats => vec![Part::Micro],
        None => Part::ALL.to_vec(),
        Some(cli::Part::Micro) => vec![Part::Micro],
        Some(cli::Part::Revocation) => vec![Part::Revocation],
        Some(cli::Part::Scaling) => vec![Part::Scaling],
        Some(cli::Part::Macro) => vec![Part::Workloads],
    };
    let options = Options {
        probe: probe(arguments.probe.clone())?,
        user,
        root: User::harness_is_root(),
        run: id.to_string(),
        cpu,
        counts: if arguments.quick {
            Counts::QUICK
        } else {
            Counts::FULL
        },
        parts,
        kernel_stats: arguments.kernel_stats,
    };
    if !options.root {
        writeln!(
            out,
            "note      not root: only what needs no kernel side is measured"
        )?;
    }
    if arguments.quick {
        writeln!(out, "note      quick: too few repetitions for results")?;
    }
    if arguments.kernel_stats {
        ensure!(
            options.root,
            "--kernel-stats needs root: the kernel's count is switched on and read"
        );
        writeln!(
            out,
            "note      the kernel counts the programs' run time: a cross-check, not a result"
        )?;
    }

    let stop = watch_for_interrupt();
    let started = Timestamp::now();
    let results = bench::run(&options, &stop, &mut |line| {
        // A line that cannot be printed is no reason to throw the measurement away.
        writeln!(out, "{line}").ok();
    })?;
    if results.machine["virtual"] == true {
        writeln!(
            out,
            "note      this is a virtual machine: the numbers show that it works, no more"
        )?;
    }

    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let meta = json!({
        "kind": "bench",
        "run": id.as_str(),
        "started": started.to_string(),
        "ended": Timestamp::now().to_string(),
        "version": env!("CARGO_PKG_VERSION"),
        "commit": env!("TESSERA_COMMIT"),
        "profile": if cfg!(debug_assertions) { "debug" } else { "release" },
        "kernel": kernel.trim(),
        "root": options.root,
        "tool_user": user.map(|user| json!({"uid": user.uid(), "gid": user.gid()})),
        "quick": arguments.quick,
        "kernel_stats": arguments.kernel_stats,
        "seed": results.seed,
        "counts": options.counts,
        "machine": results.machine,
        "environment": tessera_eval::environment(),
    });
    let dir = arguments.runs_dir.join(id.as_str());
    tessera_eval::write_bench(&dir, &meta, &results, user)
        .with_context(|| format!("the results could not be written to {}", dir.display()))?;
    writeln!(out, "log       {}", dir.display())?;
    Ok(())
}

/// Returns a flag that is set when the harness is asked to end. The benchmarks look at it between
/// measurements and stop the ordinary way, so that the enforcer removes its cgroups.
fn watch_for_interrupt() -> Arc<AtomicBool> {
    let stop = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&stop);
    // No tool process is ever started from this thread.
    thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        let asked = runtime.map(|runtime| {
            runtime.block_on(async {
                Stop::new()?.asked().await;
                anyhow::Ok(())
            })
        });
        if matches!(asked, Ok(Ok(()))) {
            flag.store(true, Ordering::Relaxed);
        }
    });
    stop
}
