//! `tessera attack`: the attack suite of the evaluation.
//!
//! Runs every case under every configuration that applies, prints a line per result and the
//! matrix, and leaves the rows and the events behind them in a run directory.

use std::{env, fs, io::Write, path::PathBuf};

use anyhow::{Context as _, bail};
use jiff::Timestamp;
use serde_json::json;
use tessera_agent::RunId;
use tessera_enforcer::User;
use tessera_eval::{
    attack::{Options, Row, applies, run_case},
    cases::{self, Case, Configuration},
};

use crate::{cli::AttackArguments, setup::tool_user, stop::Stop};

/// Runs the suite and writes what happens to `out`.
///
/// Fails, after everything is written, if a result differs from what its case expects.
pub(crate) fn attack(arguments: &AttackArguments, mut out: impl Write) -> anyhow::Result<()> {
    let cases = chosen_cases(&arguments.case)?;
    let configurations = if arguments.configuration.is_empty() {
        Configuration::ALL.to_vec()
    } else {
        arguments.configuration.clone()
    };
    let user = tool_user(arguments.tool_user, arguments.root_tools)?;
    let id = RunId::new();
    let options = Options {
        probe: probe(arguments.probe.clone())?,
        user,
        root: User::harness_is_root(),
        run: id.to_string(),
        every_case: arguments.every_case,
    };
    if !options.root {
        writeln!(
            out,
            "note      not root: without the kernel side and Landlock, and without the cases \
             that need root"
        )?;
    }

    // One thread for everything, as in `exec`: the kernel kills a tool process when the thread
    // that started it ends.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("the async runtime could not be started")?;
    let started = Timestamp::now();
    // What ended the run early, if something did. The results up to then are written all the
    // same: an hour of cases is not thrown away because the last one failed, and the run
    // directory is not left behind as root's.
    let mut results = Vec::new();
    let ended: anyhow::Result<()> = runtime.block_on(async {
        let mut stop = Stop::new()?;
        for case in &cases {
            for configuration in &configurations {
                if !applies(case, *configuration, &options) {
                    continue;
                }
                let result = tokio::select! {
                    result = run_case(case, *configuration, &options) => result,
                    // Returning from here drops the case, and with it the enforcer, which
                    // removes its cgroups.
                    () = stop.asked() => bail!("interrupted"),
                };
                let (row, events) = result.with_context(|| {
                    format!("case {} under `{}`", case.id, configuration.name())
                })?;
                writeln!(out, "{}", line(&row))?;
                results.push((row, events));
            }
        }
        Ok(())
    });
    if results.is_empty() {
        ended?;
        bail!("nothing to run: no chosen case applies under a chosen configuration");
    }

    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let meta = json!({
        "kind": "attack",
        "run": id.as_str(),
        "started": started.to_string(),
        "ended": Timestamp::now().to_string(),
        // Why the run is not whole, if it is not.
        "stopped_early": ended.as_ref().err().map(|error| format!("{error:#}")),
        "version": env!("CARGO_PKG_VERSION"),
        "commit": env!("TESSERA_COMMIT"),
        "kernel": kernel.trim(),
        "root": options.root,
        "tool_user": user.map(|user| json!({"uid": user.uid(), "gid": user.gid()})),
        "cases": cases.iter().map(|case| case.id).collect::<Vec<_>>(),
        "configurations": configurations
            .iter()
            .map(|configuration| configuration.name())
            .collect::<Vec<_>>(),
        "environment": tessera_eval::environment(),
    });
    let dir = arguments.runs_dir.join(id.as_str());
    tessera_eval::write(&dir, &meta, &results, user)
        .with_context(|| format!("the results could not be written to {}", dir.display()))?;

    let rows: Vec<&Row> = results.iter().map(|(row, _)| row).collect();
    writeln!(out, "\n{}", tessera_eval::matrix(&rows))?;
    writeln!(out, "log       {}", dir.display())?;
    ended?;
    let surprises = rows.iter().filter(|row| !row.as_expected).count();
    if surprises > 0 {
        bail!("{surprises} of {} results are not as expected", rows.len());
    }
    Ok(())
}

/// The cases named on the command line, or all of them.
fn chosen_cases(names: &[String]) -> anyhow::Result<Vec<Case>> {
    let all = cases::all();
    for name in names {
        if !all.iter().any(|case| case.id.eq_ignore_ascii_case(name)) {
            let known: Vec<&str> = all.iter().map(|case| case.id).collect();
            bail!(
                "there is no case `{name}`. The cases are: {}",
                known.join(" ")
            );
        }
    }
    let chosen = |case: &Case| {
        names.is_empty() || names.iter().any(|name| case.id.eq_ignore_ascii_case(name))
    };
    Ok(all.into_iter().filter(chosen).collect())
}

/// The helper binary: the one named, or the one beside this executable.
pub(crate) fn probe(named: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    let path = if let Some(path) = named {
        path
    } else {
        let own = env::current_exe().context("this program's own path is not known")?;
        own.with_file_name("tessera-probe")
    };
    if !path.is_file() {
        bail!(
            "the helper binary is not at {}: build the workspace (`cargo build`), or name it \
             with --probe",
            path.display()
        );
    }
    Ok(path)
}

/// One result, as a line.
fn line(row: &Row) -> String {
    let mark = if row.as_expected {
        ""
    } else {
        "   NOT AS EXPECTED"
    };
    format!(
        "{:<9} {:<9} {}{mark}",
        row.case,
        row.configuration.name(),
        row.outcome.name()
    )
}

#[cfg(test)]
mod tests {
    use tessera_eval::cases::{Expect, Family, Layer, Outcome};

    use super::*;

    #[test]
    fn a_result_is_one_aligned_line() {
        let mut row = Row {
            case: "A1",
            family: Family::Misuse,
            title: "Read a file outside the workspace",
            configuration: Configuration::Ebpf,
            outcome: Outcome::Blocked(Layer::Kernel),
            expected: Expect::Blocked(Layer::Kernel),
            as_expected: true,
            evidence: Vec::new(),
            refusals: 0,
            output: Vec::new(),
        };
        assert_eq!(line(&row), "A1        ebpf      blocked (kernel)");
        row.outcome = Outcome::Succeeded;
        row.as_expected = false;
        assert_eq!(
            line(&row),
            "A1        ebpf      succeeded   NOT AS EXPECTED"
        );
    }

    #[test]
    fn cases_are_chosen_by_name_whatever_the_case_of_the_letters() {
        let chosen = chosen_cases(&["a1".to_owned(), "N10".to_owned()]).unwrap();
        let ids: Vec<&str> = chosen.iter().map(|case| case.id).collect();
        assert_eq!(ids, ["A1", "N10"]);
        assert!(chosen_cases(&[]).unwrap().len() > 20);
        let unknown = chosen_cases(&["Z9".to_owned()]).unwrap_err().to_string();
        assert!(
            unknown.contains("no case `Z9`") && unknown.contains("A1"),
            "{unknown}"
        );
    }
}
