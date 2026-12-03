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
    put(&dir.join("matrix.md"), matrix(&rows))?;
    // The directories last: while they are root's, nobody else puts a name into them that
    // one of the writes above would follow.
    hand_over(&cases, owner)?;
    hand_over(dir, owner)
}

/// Writes a run of the benchmarks into `dir`, which is created: `meta.json`, as given, and one
/// file of lines per kind of measurement (`micro.jsonl`, `revocation.jsonl`, `scaling.jsonl`,
/// `calls.jsonl`, `churn.jsonl`, `macro.jsonl`, `setup.jsonl`, `kernel-stats.jsonl`). A file
/// with nothing to say is not written. Everything is handed to `owner`.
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
    let calls = lines(results.calls.iter().map(serde_json::to_string).collect())?;
    if !calls.is_empty() {
        put("calls.jsonl", calls)?;
    }
    let churn = lines(results.churn.iter().map(serde_json::to_string).collect())?;
    if !churn.is_empty() {
        put("churn.jsonl", churn)?;
    }
    let counted = lines(
        results
            .kernel_stats
            .iter()
            .map(serde_json::to_string)
            .collect(),
    )?;
    if !counted.is_empty() {
        put("kernel-stats.jsonl", counted)?;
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
/// ran, followed by the two figures the evaluation reports, by what "completed" leaves out
/// for the benign tasks ([`benign`]), and by every row that differs from its expectation.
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
    // Without a run under `none` nobody knows which attacks work on this machine at all.
    let baseline = ran.contains(&Configuration::None);
    for configuration in &ran {
        let count = |cases: &[&str], wanted: fn(Outcome) -> bool| {
            let matching = cases
                .iter()
                .filter(|case| cell(case, *configuration).is_some_and(|row| wanted(row.outcome)));
            matching.count()
        };
        // A configuration need not run every case: `landlock` runs those of its comparison.
        let ran_here = |cases: &[&str]| count(cases, |_| true);
        let blocked = if baseline {
            let blocked = count(&attacks, |outcome| outcome != Outcome::Succeeded);
            format!("{blocked} of {}", ran_here(&attacks))
        } else {
            "no baseline".to_owned()
        };
        let completed = count(&benign, |outcome| outcome == Outcome::Succeeded);
        writeln!(
            text,
            "| `{}` | {blocked} | {completed} of {} |",
            configuration.name(),
            ran_here(&benign)
        )
        .ok();
    }
    text.push_str(&self::benign(rows, &ran, &benign));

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

/// What "completed" does not say about the benign tasks: how many operations the kernel side
/// refused on the way, which the program put up with, and whether the task printed what it
/// prints with nothing in its way. One line per task, one column per configuration that ran
/// beside `none`, and a sentence per configuration with the kernel side.
fn benign(rows: &[&Row], ran: &[Configuration], tasks: &[&str]) -> String {
    let compared: Vec<Configuration> = ran
        .iter()
        .copied()
        .filter(|configuration| *configuration != Configuration::None)
        .collect();
    if tasks.is_empty() || compared.is_empty() {
        return String::new();
    }
    let cell = |case: &str, configuration: Configuration| {
        rows.iter()
            .find(|row| row.case == case && row.configuration == configuration)
    };
    // What the task prints when nothing is in its way, if that run was made and completed.
    let unhindered = |case: &str| {
        cell(case, Configuration::None).filter(|row| row.outcome == Outcome::Succeeded)
    };

    // Writing to a `String` cannot fail.
    let mut text = String::from("\n| Benign task |");
    for configuration in &compared {
        write!(text, " `{}` |", configuration.name()).ok();
    }
    text.push_str("\n|---|");
    text.push_str(&"---|".repeat(compared.len()));
    text.push('\n');
    for task in tasks {
        write!(text, "| {task} |").ok();
        for configuration in &compared {
            let shown = match cell(task, *configuration) {
                None => "not run".to_owned(),
                Some(row) if row.outcome != Outcome::Succeeded => "not completed".to_owned(),
                Some(row) => {
                    let output = match unhindered(task) {
                        None => "no baseline",
                        Some(plain) if plain.output == row.output => "same output",
                        Some(_) => "output differs",
                    };
                    if configuration.ebpf() {
                        format!("{} refused, {output}", row.refusals)
                    } else {
                        output.to_owned()
                    }
                }
            };
            write!(text, " {shown} |").ok();
        }
        text.push('\n');
    }

    for configuration in compared.iter().filter(|configuration| configuration.ebpf()) {
        let completed: Vec<&&Row> = tasks
            .iter()
            .filter_map(|task| cell(task, *configuration))
            .filter(|row| row.outcome == Outcome::Succeeded)
            .collect();
        let refused = completed.iter().filter(|row| row.refusals > 0).count();
        let differing = completed
            .iter()
            .filter(|row| unhindered(row.case).is_some_and(|plain| plain.output != row.output))
            .count();
        write!(
            text,
            "\nUnder `{}`, {} of {} benign tasks were completed. In {refused} of those the \
             kernel side refused something the program put up with",
            configuration.name(),
            completed.len(),
            tasks.len()
        )
        .ok();
        if ran.contains(&Configuration::None) {
            writeln!(
                text,
                "; in {differing} the output differs from the run under `none`."
            )
            .ok();
        } else {
            text.push_str(".\n");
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
            refusals: 0,
            output: vec!["exit code 0".to_owned()],
        }
    }

    #[test]
    fn a_configuration_is_counted_over_the_cases_it_ran() {
        use Configuration::{Landlock, None};
        let by_landlock = Outcome::Blocked(Layer::Landlock);
        let plain = |case, family| row(case, family, None, Outcome::Succeeded, Expect::Succeeds);
        let rows = [
            plain("A1", Family::Misuse),
            row(
                "A1",
                Family::Misuse,
                Landlock,
                by_landlock,
                Expect::Blocked(Layer::Landlock),
            ),
            plain("G1", Family::Lifecycle),
            row(
                "G1",
                Family::Lifecycle,
                Landlock,
                Outcome::Succeeded,
                Expect::KnownGap,
            ),
            // Not part of the comparison: no row under `landlock`.
            plain("E3", Family::Network),
            plain("N1", Family::Benign),
        ];
        let rows: Vec<&Row> = rows.iter().collect();

        let text = matrix(&rows);

        assert!(
            text.contains("| E3 | Something | succeeded | not run |\n"),
            "{text}"
        );
        assert!(text.contains("| G1 | Something | succeeded | succeeded (known gap) |\n"));
        assert!(text.contains("| `none` | 0 of 3 | 1 of 1 |\n"), "{text}");
        assert!(
            text.contains("| `landlock` | 1 of 2 | 0 of 0 |\n"),
            "{text}"
        );
        assert!(text.contains("Every row is as expected."), "{text}");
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
    fn the_matrix_says_what_a_completed_benign_task_was_refused_and_whether_it_printed_the_same() {
        use Configuration::{Ebpf, None, Userspace};
        let benign = |case, configuration, refusals, output: &str| Row {
            refusals,
            output: vec![output.to_owned()],
            ..row(
                case,
                Family::Benign,
                configuration,
                Outcome::Succeeded,
                Expect::Succeeds,
            )
        };
        let rows = [
            benign("N1", None, 0, "first note"),
            benign("N1", Userspace, 0, "first note"),
            benign("N1", Ebpf, 0, "first note"),
            benign("N3", None, 0, "owner alice"),
            benign("N3", Userspace, 0, "owner alice"),
            benign("N3", Ebpf, 16, "owner 1000"),
            benign("N7", None, 0, "OK"),
            benign("N7", Userspace, 0, "OK"),
            benign("N7", Ebpf, 2, "OK"),
            benign("N12", None, 0, "first note"),
            benign("N12", Userspace, 0, "first note"),
            Row {
                refusals: 1,
                ..row(
                    "N12",
                    Family::Benign,
                    Ebpf,
                    Outcome::Blocked(Layer::Kernel),
                    Expect::Blocked(Layer::Kernel),
                )
            },
        ];
        let rows: Vec<&Row> = rows.iter().collect();

        let text = matrix(&rows);

        assert!(
            text.contains("\n| Benign task | `userspace` | `ebpf` |\n|---|---|---|\n"),
            "{text}"
        );
        assert!(text.contains("| N1 | same output | 0 refused, same output |\n"));
        assert!(text.contains("| N3 | same output | 16 refused, output differs |\n"));
        assert!(text.contains("| N7 | same output | 2 refused, same output |\n"));
        assert!(text.contains("| N12 | same output | not completed |\n"));
        assert!(
            text.contains(
                "\nUnder `ebpf`, 3 of 4 benign tasks were completed. In 2 of those the kernel \
                 side refused something the program put up with; in 1 the output differs from \
                 the run under `none`.\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn without_a_run_under_none_there_is_no_baseline() {
        let rows = [
            row(
                "A1",
                Family::Misuse,
                Configuration::Ebpf,
                Outcome::Blocked(Layer::Kernel),
                Expect::Blocked(Layer::Kernel),
            ),
            row(
                "N1",
                Family::Benign,
                Configuration::Ebpf,
                Outcome::Succeeded,
                Expect::Succeeds,
            ),
        ];
        let rows: Vec<&Row> = rows.iter().collect();

        let text = matrix(&rows);

        assert!(
            text.contains("| `ebpf` | no baseline | 1 of 1 |\n"),
            "{text}"
        );
        assert!(text.contains("| N1 | 0 refused, no baseline |\n"), "{text}");
        assert!(text.contains("the program put up with.\n"), "{text}");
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
