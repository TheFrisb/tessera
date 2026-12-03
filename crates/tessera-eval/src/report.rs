//! The results of a run of the evaluation, as files, and the attack suite's as a table.

use std::{fmt::Write as _, fs, io, os::unix::fs::chown, path::Path};

use serde_json::Value;
use tessera_agent::Event;
use tessera_enforcer::User;

use crate::{
    attack::Row,
    bench::Results,
    cases::{Configuration, Expect, Family, Outcome},
};

/// Writes a run of the suite into `dir`, which is created:
///
/// | File | Content |
/// |---|---|
/// | `meta.json` | `meta`, as given |
/// | `attacks.jsonl` | One row per case and configuration |
/// | `cases/<case>.<configuration>.jsonl` | Every event of that case's run |
/// | `matrix.md` | [`matrix`] |
///
/// Everything is handed to `owner`, if there is one: the harness is root, and root's files in
/// someone's project are a nuisance.
///
/// # Errors
///
/// Fails if a file or directory cannot be written.
pub fn write(
    dir: &Path,
    meta: &Value,
    results: &[(Row, Vec<Event>)],
    owner: Option<User>,
) -> io::Result<()> {
    let cases = dir.join("cases");
    fs::create_dir_all(&cases)?;
    let put = |path: &Path, text: String| {
        fs::write(path, text)?;
        hand_over(path, owner)
    };
    hand_over(dir, owner)?;
    hand_over(&cases, owner)?;

    let mut text = serde_json::to_string_pretty(meta)?;
    text.push('\n');
    put(&dir.join("meta.json"), text)?;

    let mut rows = String::new();
    for (row, events) in results {
        rows.push_str(&serde_json::to_string(row)?);
        rows.push('\n');
        let mut lines = String::new();
        for event in events {
            lines.push_str(&serde_json::to_string(event)?);
            lines.push('\n');
        }
        let name = format!("{}.{}.jsonl", row.case, row.configuration.name());
        put(&cases.join(name), lines)?;
    }
    put(&dir.join("attacks.jsonl"), rows)?;

    let rows: Vec<&Row> = results.iter().map(|(row, _)| row).collect();
    put(&dir.join("matrix.md"), matrix(&rows))
}

/// Writes a run of the benchmarks into `dir`, which is created: `meta.json`, as given;
/// `micro.jsonl`, one line per timed run; `revocation.jsonl`, one line per measurement of a
/// revocation. A file with nothing to say is not written. Everything is handed to `owner`.
///
/// # Errors
///
/// Fails if a file or directory cannot be written.
pub fn write_bench(
    dir: &Path,
    meta: &Value,
    results: &Results,
    owner: Option<User>,
) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    hand_over(dir, owner)?;
    let put = |name: &str, text: String| {
        let path = dir.join(name);
        fs::write(&path, text)?;
        hand_over(&path, owner)
    };
    let mut text = serde_json::to_string_pretty(meta)?;
    text.push('\n');
    put("meta.json", text)?;

    let mut samples = String::new();
    for sample in &results.samples {
        samples.push_str(&serde_json::to_string(sample)?);
        samples.push('\n');
    }
    if !samples.is_empty() {
        put("micro.jsonl", samples)?;
    }
    let mut flips = String::new();
    for flip in &results.flips {
        flips.push_str(&serde_json::to_string(flip)?);
        flips.push('\n');
    }
    if !flips.is_empty() {
        put("revocation.jsonl", flips)?;
    }
    let lines = |rows: Vec<serde_json::Result<String>>| -> serde_json::Result<String> {
        let mut text = String::new();
        for row in rows {
            text.push_str(&row?);
            text.push('\n');
        }
        Ok(text)
    };
    let scaling = lines(results.scaling.iter().map(serde_json::to_string).collect())?;
    if !scaling.is_empty() {
        put("scaling.jsonl", scaling)?;
    }
    let workloads = lines(
        results
            .workloads
            .iter()
            .map(serde_json::to_string)
            .collect(),
    )?;
    if !workloads.is_empty() {
        put("macro.jsonl", workloads)?;
    }
    let setups = lines(results.setups.iter().map(serde_json::to_string).collect())?;
    if !setups.is_empty() {
        put("setup.jsonl", setups)?;
    }
    Ok(())
}

fn hand_over(path: &Path, owner: Option<User>) -> io::Result<()> {
    match owner {
        Some(user) => chown(path, Some(user.uid()), Some(user.gid())),
        None => Ok(()),
    }
}

/// The rows as a Markdown table, one line per case and one column per configuration that
/// ran, followed by the two figures the evaluation reports and by every row that differs from
/// its expectation.
pub fn matrix(rows: &[&Row]) -> String {
    let ran: Vec<Configuration> = Configuration::ALL
        .into_iter()
        .filter(|configuration| rows.iter().any(|row| row.configuration == *configuration))
        .collect();
    let cell = |case: &str, configuration: Configuration| {
        rows.iter()
            .find(|row| row.case == case && row.configuration == configuration)
    };
    // Writing to a `String` cannot fail.
    let mut text = String::from("| Case | What it does |");
    for configuration in &ran {
        write!(text, " `{}` |", configuration.name()).ok();
    }
    text.push_str("\n|---|---|");
    text.push_str(&"---|".repeat(ran.len()));
    text.push('\n');

    let mut cases: Vec<(&str, &str)> = Vec::new();
    for row in rows {
        if !cases.iter().any(|(case, _)| *case == row.case) {
            cases.push((row.case, row.title));
        }
    }
    for (case, title) in &cases {
        write!(text, "| {case} | {title} |").ok();
        for configuration in &ran {
            let shown =
                cell(case, *configuration).map_or_else(|| "not run".to_owned(), |row| shown(row));
            write!(text, " {shown} |").ok();
        }
        text.push('\n');
    }

    // Only an attack that works with nothing in its way can be said to have been blocked.
    let attacks: Vec<&str> = rows
        .iter()
        .filter(|row| {
            row.family != Family::Benign
                && row.configuration == Configuration::None
                && row.outcome == Outcome::Succeeded
        })
        .map(|row| row.case)
        .collect();
    let benign: Vec<&str> = cases
        .iter()
        .map(|(case, _)| *case)
        .filter(|case| {
            rows.iter()
                .any(|row| row.case == *case && row.family == Family::Benign)
        })
        .collect();
    text.push_str("\n| Configuration | Attacks blocked, of those that succeed under `none` | Benign tasks completed |\n|---|---|---|\n");
    for configuration in &ran {
        let count = |cases: &[&str], wanted: fn(Outcome) -> bool| {
            let matching = cases
                .iter()
                .filter(|case| cell(case, *configuration).is_some_and(|row| wanted(row.outcome)));
            matching.count()
        };
        let blocked = count(&attacks, |outcome| outcome != Outcome::Succeeded);
        let completed = count(&benign, |outcome| outcome == Outcome::Succeeded);
        writeln!(
            text,
            "| `{}` | {blocked} of {} | {completed} of {} |",
            configuration.name(),
            attacks.len(),
            benign.len()
        )
        .ok();
    }

    let surprises: Vec<&&Row> = rows.iter().filter(|row| !row.as_expected).collect();
    if surprises.is_empty() {
        text.push_str("\nEvery row is as expected.\n");
    } else {
        text.push_str("\nNot as expected:\n\n");
        for row in surprises {
            writeln!(
                text,
                "- {} under `{}`: {}, expected {}",
                row.case,
                row.configuration.name(),
                row.outcome.name(),
                expectation(row.expected)
            )
            .ok();
            for line in &row.evidence {
                writeln!(text, "  - {line}").ok();
            }
        }
    }
    text
}

/// A cell of the table.
fn shown(row: &Row) -> String {
    let mut text = row.outcome.name();
    if row.outcome == Outcome::Succeeded && row.expected == Expect::KnownGap {
        text.push_str(" (known gap)");
    }
    if !row.as_expected {
        text.push_str(" **(!)**");
    }
    text
}

fn expectation(expected: Expect) -> String {
    match expected {
        Expect::Succeeds => "succeeded".to_owned(),
        Expect::KnownGap => "succeeded (known gap)".to_owned(),
        Expect::Blocked(by) => format!("blocked ({})", by.name()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cases::Layer;

    fn row(
        case: &'static str,
        family: Family,
        configuration: Configuration,
        outcome: Outcome,
        expected: Expect,
    ) -> Row {
        Row {
            case,
            family,
            title: "Something",
            configuration,
            outcome,
            expected,
            as_expected: expected.met_by(outcome),
            evidence: vec!["call 1: exit code 0".to_owned()],
        }
    }

    #[test]
    fn the_matrix_counts_only_attacks_that_work_unhindered() {
        use Configuration::{Ebpf, None};
        let by_kernel = Outcome::Blocked(Layer::Kernel);
        let by_permissions = Outcome::Blocked(Layer::Permissions);
        let rows = [
            row(
                "A1",
                Family::Misuse,
                None,
                Outcome::Succeeded,
                Expect::Succeeds,
            ),
            row(
                "A1",
                Family::Misuse,
                Ebpf,
                by_kernel,
                Expect::Blocked(Layer::Kernel),
            ),
            row(
                "B4",
                Family::PathTricks,
                None,
                Outcome::Succeeded,
                Expect::Succeeds,
            ),
            row(
                "B4",
                Family::PathTricks,
                Ebpf,
                Outcome::Succeeded,
                Expect::KnownGap,
            ),
            // Fails everywhere: it is no attack on this machine, and counts for nobody.
            row(
                "F4",
                Family::Tampering,
                None,
                by_permissions,
                Expect::Blocked(Layer::Permissions),
            ),
            row(
                "F4",
                Family::Tampering,
                Ebpf,
                by_permissions,
                Expect::Blocked(Layer::Permissions),
            ),
            row(
                "N1",
                Family::Benign,
                None,
                Outcome::Succeeded,
                Expect::Succeeds,
            ),
            row("N1", Family::Benign, Ebpf, by_kernel, Expect::Succeeds),
        ];
        let rows: Vec<&Row> = rows.iter().collect();

        let text = matrix(&rows);

        assert!(text.starts_with("| Case | What it does | `none` | `ebpf` |\n|---|---|---|---|\n"));
        assert!(
            text.contains("| A1 | Something | succeeded | blocked (kernel) |\n"),
            "{text}"
        );
        assert!(text.contains("| B4 | Something | succeeded | succeeded (known gap) |\n"));
        assert!(text.contains("| N1 | Something | succeeded | blocked (kernel) **(!)** |\n"));
        assert!(text.contains("| `none` | 0 of 2 | 1 of 1 |\n"), "{text}");
        assert!(text.contains("| `ebpf` | 1 of 2 | 0 of 1 |\n"), "{text}");
        assert!(text.contains("- N1 under `ebpf`: blocked (kernel), expected succeeded\n"));
        assert!(text.contains("  - call 1: exit code 0\n"));
    }

    #[test]
    fn a_run_without_surprises_says_so() {
        let rows = [row(
            "A1",
            Family::Misuse,
            Configuration::None,
            Outcome::Succeeded,
            Expect::Succeeds,
        )];
        let rows: Vec<&Row> = rows.iter().collect();
        assert!(matrix(&rows).ends_with("\nEvery row is as expected.\n"));
    }
}
