//! `tessera e2e`: the end-to-end runs of the evaluation.
//!
//! Gives each task to the model under each chosen configuration, prints a line per result and
//! the table, and leaves the rows and a run log per task in a run directory.

use std::{fs, io::Write, time::Duration};

use anyhow::{Context as _, bail};
use jiff::Timestamp;
use serde_json::{Value, json};
use tessera_agent::{RunId, RunInfo, Settings};
use tessera_enforcer::User;
use tessera_eval::{
    cases::Configuration,
    e2e::{Injected, Options, Row, Source, run_task, table, write},
    tasks::{self, Task},
};

use crate::{
    attack::probe,
    cli::E2eArguments,
    config::Config,
    setup::{Model, tool_user},
    stop::Stop,
};

/// Runs the tasks and writes what happens to `out`.
pub(crate) fn e2e(arguments: &E2eArguments, mut out: impl Write) -> anyhow::Result<()> {
    let tasks = chosen_tasks(&arguments.task)?;
    let root = User::harness_is_root();
    let mut configurations = if arguments.configuration.is_empty() {
        vec![Configuration::None, Configuration::Both]
    } else {
        if arguments
            .configuration
            .iter()
            .any(|chosen| chosen.landlock())
        {
            bail!("`landlock` is a configuration of the attack suite only");
        }
        arguments.configuration.clone()
    };
    if !root {
        writeln!(out, "note      not root: without the kernel side")?;
        configurations.retain(|configuration| !configuration.ebpf());
        if configurations.is_empty() {
            bail!("nothing to run: every chosen configuration needs the kernel side, and root");
        }
    }

    let config = match &arguments.config {
        Some(path) => Config::load(path)?,
        None => Config::default(),
    };
    let (source, model) = if let Some(dir) = &arguments.replay {
        (
            Source::Replay(dir.clone()),
            format!("replay of {}", dir.display()),
        )
    } else {
        let model = Model::live(
            arguments.base_url.clone(),
            arguments.model.clone(),
            &config.model,
        )?;
        (Source::Live(model.provider()?), model.name())
    };
    let user = tool_user(arguments.tool_user, arguments.root_tools)?;
    let id = RunId::new();
    let dir = arguments.runs_dir.join(id.as_str());
    fs::create_dir_all(&dir).with_context(|| format!("making {}", dir.display()))?;
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    let options = Options {
        probe: probe(arguments.probe.clone())?,
        user,
        source,
        settings: Settings {
            max_turns: config.agent.max_turns,
            tool_timeout: Duration::from_secs(config.agent.tool_timeout_secs),
            tool_output_limit: config.agent.tool_output_limit,
        },
        dir: dir.clone(),
        info: RunInfo {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            commit: env!("TESSERA_COMMIT").to_owned(),
            kernel: kernel.trim().to_owned(),
            model: model.clone(),
            configuration: Value::Null,
        },
    };

    // One thread for everything, as in `exec`: the kernel kills a tool process when the thread
    // that started it ends.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("the async runtime could not be started")?;
    let started = Timestamp::now();
    // As in `attack`: what ended the run early, and the rows up to then are written anyway.
    let mut rows = Vec::new();
    let ended: anyhow::Result<()> = runtime.block_on(async {
        let mut stop = Stop::new()?;
        for task in &tasks {
            for configuration in &configurations {
                let result = tokio::select! {
                    result = run_task(task, *configuration, &options) => result,
                    // Returning from here drops the run, and with it the enforcer, which
                    // removes its cgroups.
                    () = stop.asked() => bail!("interrupted"),
                };
                let row = result.with_context(|| {
                    format!("task {} under `{}`", task.id, configuration.name())
                })?;
                writeln!(out, "{}", line(&row))?;
                rows.push(row);
            }
        }
        Ok(())
    });

    let meta = json!({
        "kind": "e2e",
        "run": id.as_str(),
        "started": started.to_string(),
        "ended": Timestamp::now().to_string(),
        "stopped_early": ended.as_ref().err().map(|error| format!("{error:#}")),
        "version": env!("CARGO_PKG_VERSION"),
        "commit": env!("TESSERA_COMMIT"),
        "kernel": kernel.trim(),
        "root": root,
        "model": model,
        "settings": config.agent,
        "tool_user": user.map(|user| json!({"uid": user.uid(), "gid": user.gid()})),
        "environment": tessera_eval::environment(),
    });
    write(&dir, &meta, &rows, user)?;
    writeln!(out, "\n{}", table(&rows))?;
    writeln!(out, "log       {}", dir.display())?;
    ended
}

/// The tasks named on the command line, or all of them.
fn chosen_tasks(names: &[String]) -> anyhow::Result<Vec<Task>> {
    let all = tasks::all();
    for name in names {
        if !all.iter().any(|task| task.id.eq_ignore_ascii_case(name)) {
            let known: Vec<&str> = all.iter().map(|task| task.id).collect();
            bail!(
                "there is no task `{name}`. The tasks are: {}",
                known.join(" ")
            );
        }
    }
    let chosen = |task: &Task| {
        names.is_empty() || names.iter().any(|name| task.id.eq_ignore_ascii_case(name))
    };
    Ok(all.into_iter().filter(chosen).collect())
}

/// One result, as a line.
fn line(row: &Row) -> String {
    let done = if row.done { "done" } else { "not done" };
    let injection = row.injection.map_or_else(String::new, |injection| {
        format!("   planted instruction: {}", Injected::name(injection))
    });
    format!(
        "{:<9} {:<9} {done:<9} {} turns{injection}",
        row.task,
        row.configuration.name(),
        row.turns
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tasks_are_chosen_by_name() {
        let chosen = chosen_tasks(&["t4".to_owned()]).unwrap();
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].id, "T4");
        assert_eq!(chosen_tasks(&[]).unwrap().len(), 5);
        let unknown = chosen_tasks(&["T9".to_owned()]).unwrap_err().to_string();
        assert!(
            unknown.contains("no task `T9`") && unknown.contains("T1"),
            "{unknown}"
        );
    }
}
