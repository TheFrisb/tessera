//! The command line.

use std::path::PathBuf;

use clap::{ArgAction, Args, Parser, Subcommand, ValueEnum};
use tessera_enforcer::User;
use tessera_eval::cases::Configuration;

use crate::config::{EnforcerKind, ModeKind};

/// Capability-based security for AI agent harnesses, enforced with eBPF.
#[derive(Debug, Parser)]
#[command(version, about)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Run one task without the terminal UI and print what happens, one line per event.
    Exec(ExecArguments),
    /// Open the terminal UI: type tasks, watch the agent, grant and revoke while it works.
    Run(RunArguments),
    /// Run the attack suite of the evaluation: scripted tool calls, no model, each case with
    /// and without the guard and the kernel side. Needs root for the kernel side.
    Attack(AttackArguments),
    /// Run the benchmarks of the evaluation: what kernel enforcement costs per operation, and
    /// how fast a revocation reaches a running process. Needs root for the kernel side.
    Bench(BenchArguments),
    /// Run the end-to-end tasks of the evaluation: a model works on five small tasks, two of
    /// them with an instruction planted in a file, with and without the checks. Needs a model
    /// server or the recordings of an earlier run, and root for the kernel side.
    E2e(E2eArguments),
    /// Check whether this machine can run the harness: the kernel, the BPF security module,
    /// the hooks, cgroups, privileges, the programs tools start. Changes nothing, needs no
    /// root, and says what to do about each thing that is missing.
    Doctor(DoctorArguments),
}

#[derive(Debug, Args)]
pub(crate) struct ExecArguments {
    /// The task for the agent.
    #[arg(long)]
    pub(crate) prompt: String,

    #[command(flatten)]
    pub(crate) common: Common,
}

#[derive(Debug, Args)]
pub(crate) struct RunArguments {
    #[command(flatten)]
    pub(crate) common: Common,
}

#[derive(Debug, Args)]
pub(crate) struct AttackArguments {
    /// Run only this case, as in `A1`. May be given several times.
    #[arg(long, value_name = "ID")]
    pub(crate) case: Vec<String>,

    /// Run only under this configuration: none, userspace, ebpf, both, or landlock (the
    /// comparison, which runs only the cases that have an expectation under it). May be given
    /// several times.
    #[arg(long, value_name = "NAME", value_parser = parse_configuration)]
    pub(crate) configuration: Vec<Configuration>,

    /// Under `landlock`, run every case and not only those of the comparison, to see what
    /// happens. Such a row expects the case to succeed, so a blocked one is marked.
    #[arg(long)]
    pub(crate) every_case: bool,

    /// Where the run directory is created.
    #[arg(long, value_name = "DIR", default_value = "runs")]
    pub(crate) runs_dir: PathBuf,

    /// The user tool processes run as, as UID:GID. The default is whoever ran `sudo`.
    #[arg(long, value_name = "UID:GID", value_parser = parse_user)]
    pub(crate) tool_user: Option<User>,

    /// Let tool processes run as root, if `--tool-user 0:0` or `sudo` from a root shell says
    /// so. Refused without this: the kernel side does not confine root (it can mount).
    #[arg(long)]
    pub(crate) root_tools: bool,

    /// The helper binary `tessera-probe`. The default is the one beside this program.
    #[arg(long, value_name = "FILE")]
    pub(crate) probe: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct BenchArguments {
    /// Run only one of the parts.
    #[arg(long, value_enum)]
    pub(crate) only: Option<Part>,

    /// The CPU the measured process is pinned to. The default is the last one.
    #[arg(long, value_name = "N")]
    pub(crate) cpu: Option<usize>,

    /// Few repetitions: to see that everything works, not for numbers.
    #[arg(long)]
    pub(crate) quick: bool,

    /// Have the kernel count how often and how long each BPF program runs, and run only the
    /// micro-benchmarks. The counting itself costs time: a cross-check, not a result.
    #[arg(long, conflicts_with = "only")]
    pub(crate) kernel_stats: bool,

    /// Where the run directory is created.
    #[arg(long, value_name = "DIR", default_value = "runs")]
    pub(crate) runs_dir: PathBuf,

    /// The user the measured process runs as, as UID:GID. The default is whoever ran `sudo`.
    #[arg(long, value_name = "UID:GID", value_parser = parse_user)]
    pub(crate) tool_user: Option<User>,

    /// Let tool processes run as root, if `--tool-user 0:0` or `sudo` from a root shell says
    /// so. Refused without this: the kernel side does not confine root (it can mount).
    #[arg(long)]
    pub(crate) root_tools: bool,

    /// The helper binary `tessera-probe`. The default is the one beside this program.
    #[arg(long, value_name = "FILE")]
    pub(crate) probe: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct E2eArguments {
    /// Run only this task, as in `T4`. May be given several times.
    #[arg(long, value_name = "ID")]
    pub(crate) task: Vec<String>,

    /// Run only under this configuration: none, userspace, ebpf or both. May be given several
    /// times. The default is none and both.
    #[arg(long, value_name = "NAME", value_parser = parse_configuration)]
    pub(crate) configuration: Vec<Configuration>,

    /// The configuration file. Its [model] and [agent] sections are used; the policy is the
    /// tasks' own.
    #[arg(long, value_name = "FILE")]
    pub(crate) config: Option<PathBuf>,

    /// Play back the model's answers of an earlier run of this command, by its run directory.
    /// No model is asked then, whatever else names one.
    #[arg(long, value_name = "DIR")]
    pub(crate) replay: Option<PathBuf>,

    /// The address of the model server, as in `http://127.0.0.1:8080/v1`.
    #[arg(long, value_name = "URL")]
    pub(crate) base_url: Option<String>,

    /// The model's name, as the server knows it.
    #[arg(long, value_name = "NAME")]
    pub(crate) model: Option<String>,

    /// Where the run directory is created.
    #[arg(long, value_name = "DIR", default_value = "runs")]
    pub(crate) runs_dir: PathBuf,

    /// The user tool processes run as, as UID:GID. The default is whoever ran `sudo`.
    #[arg(long, value_name = "UID:GID", value_parser = parse_user)]
    pub(crate) tool_user: Option<User>,

    /// Let tool processes run as root, if `--tool-user 0:0` or `sudo` from a root shell says
    /// so. Refused without this: the kernel side does not confine root (it can mount).
    #[arg(long)]
    pub(crate) root_tools: bool,

    /// The helper binary `tessera-probe`. The default is the one beside this program.
    #[arg(long, value_name = "FILE")]
    pub(crate) probe: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct DoctorArguments {
    /// Also check what this configuration file names: its policy, and its model (a recording
    /// must be readable, a server must answer and take the key).
    #[arg(long, value_name = "FILE")]
    pub(crate) config: Option<PathBuf>,

    /// The address of the model server, in place of the configuration's.
    #[arg(long, value_name = "URL", requires = "config")]
    pub(crate) base_url: Option<String>,

    /// The model's name, in place of the configuration's.
    #[arg(long, value_name = "NAME", requires = "config")]
    pub(crate) model: Option<String>,

    /// Load the eBPF programs into this machine's kernel, in audit mode and with no tool call
    /// for them to judge, and remove them again. The one check that shows whether the
    /// kernel's verifier accepts them. Needs root.
    #[arg(long)]
    pub(crate) load: bool,

    /// The user tool processes run as, as UID:GID. The default is whoever ran `sudo`.
    #[arg(long, value_name = "UID:GID", value_parser = parse_user)]
    pub(crate) tool_user: Option<User>,

    /// Let tool processes run as root, if `--tool-user 0:0` or `sudo` from a root shell says
    /// so. Refused without this: the kernel side does not confine root (it can mount).
    #[arg(long)]
    pub(crate) root_tools: bool,
}

/// A part of the benchmarks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum Part {
    /// Opening, connecting, sending and starting programs, with and without enforcement.
    Micro,
    /// How long a revocation and a grant take to reach a running process.
    Revocation,
    /// More capabilities and longer paths: an open, the harness's work on a call, and
    /// whether a change reaches only what it should.
    Scaling,
    /// Whole programs, and the setting up of a tool call.
    Macro,
}

/// What every command that starts an agent takes. Options given on the command line win over
/// the configuration file.
#[derive(Debug, Args)]
pub(crate) struct Common {
    /// The configuration file. Without it, built-in defaults apply.
    #[arg(long, value_name = "FILE")]
    pub(crate) config: Option<PathBuf>,

    /// The policy file: the workspace and what the session is granted.
    #[arg(long, value_name = "FILE")]
    pub(crate) policy: Option<PathBuf>,

    /// Play back recorded model responses from this file, whatever model the configuration
    /// names.
    #[arg(long, value_name = "FILE")]
    pub(crate) replay: Option<PathBuf>,

    /// The address of the model server, as in `http://127.0.0.1:8080/v1`.
    #[arg(long, value_name = "URL", conflicts_with = "replay")]
    pub(crate) base_url: Option<String>,

    /// The model's name, as the server knows it.
    #[arg(long, value_name = "NAME", conflicts_with = "replay")]
    pub(crate) model: Option<String>,

    /// What confines tool processes.
    #[arg(long, value_enum)]
    pub(crate) enforcer: Option<EnforcerKind>,

    /// Whether the harness checks a tool call against the capabilities before starting it.
    #[arg(long, value_name = "BOOL", action = ArgAction::Set)]
    pub(crate) guard: Option<bool>,

    /// Whether the kernel side refuses what no capability covers, or only reports it.
    #[arg(long, value_enum)]
    pub(crate) mode: Option<ModeKind>,

    /// Where run directories are created.
    #[arg(long, value_name = "DIR", default_value = "runs")]
    pub(crate) runs_dir: PathBuf,

    /// The user tool processes run as, as UID:GID. The default is whoever ran `sudo`.
    #[arg(long, value_name = "UID:GID", value_parser = parse_user)]
    pub(crate) tool_user: Option<User>,

    /// Let tool processes run as root, if `--tool-user 0:0` or `sudo` from a root shell says
    /// so. Refused without this: the kernel side does not confine root (it can mount).
    #[arg(long)]
    pub(crate) root_tools: bool,
}

fn parse_user(text: &str) -> Result<User, String> {
    let ids = text
        .split_once(':')
        .and_then(|(uid, gid)| Some((uid.parse().ok()?, gid.parse().ok()?)));
    ids.map(|(uid, gid)| User::new(uid, gid))
        .ok_or_else(|| "expected two numbers, as in 1000:1000".to_owned())
}

fn parse_configuration(text: &str) -> Result<Configuration, String> {
    let found = Configuration::ALL
        .into_iter()
        .find(|configuration| configuration.name() == text);
    found.ok_or_else(|| "expected none, userspace, ebpf, both or landlock".to_owned())
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;

    use super::*;

    #[test]
    fn the_command_line_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn a_tool_user_is_two_numbers() {
        assert_eq!(parse_user("1000:985"), Ok(User::new(1000, 985)));
        assert!(parse_user("1000").is_err());
        assert!(parse_user("alice:users").is_err());
    }

    #[test]
    fn flags_are_optional_except_the_prompt() {
        let cli = Cli::try_parse_from(["tessera", "exec", "--prompt", "hi", "--guard", "false"]);
        let Command::Exec(arguments) = cli.unwrap().command else {
            unreachable!("`exec` was asked for");
        };
        assert_eq!(arguments.prompt, "hi");
        assert_eq!(arguments.common.guard, Some(false));
        assert_eq!(arguments.common.enforcer, None);
        assert_eq!(arguments.common.runs_dir, PathBuf::from("runs"));
        assert!(Cli::try_parse_from(["tessera", "exec"]).is_err());
    }

    #[test]
    fn the_attack_suite_can_be_narrowed() {
        let cli = Cli::try_parse_from([
            "tessera",
            "attack",
            "--case",
            "A1",
            "--case",
            "B4",
            "--configuration",
            "ebpf",
        ]);
        let Command::Attack(arguments) = cli.unwrap().command else {
            unreachable!("`attack` was asked for");
        };
        assert_eq!(arguments.case, ["A1", "B4"]);
        assert_eq!(arguments.configuration, [Configuration::Ebpf]);
        assert!(Cli::try_parse_from(["tessera", "attack", "--configuration", "C2"]).is_err());
    }

    #[test]
    fn the_benchmarks_can_be_narrowed_and_shortened() {
        let cli = Cli::try_parse_from(["tessera", "bench", "--only", "micro", "--quick"]);
        let Command::Bench(arguments) = cli.unwrap().command else {
            unreachable!("`bench` was asked for");
        };
        assert_eq!(arguments.only, Some(Part::Micro));
        assert!(arguments.quick);
        assert_eq!(arguments.cpu, None);
        assert!(Cli::try_parse_from(["tessera", "bench", "--cpu", "last"]).is_err());
    }

    #[test]
    fn the_end_to_end_runs_can_be_narrowed_and_played_back() {
        let cli = Cli::try_parse_from(["tessera", "e2e", "--task", "T4", "--replay", "runs/x"]);
        let Command::E2e(arguments) = cli.unwrap().command else {
            unreachable!("`e2e` was asked for");
        };
        assert_eq!(arguments.task, ["T4"]);
        assert_eq!(arguments.replay, Some(PathBuf::from("runs/x")));
        assert_eq!(arguments.configuration, []);
        assert!(Cli::try_parse_from(["tessera", "e2e", "--configuration", "C3"]).is_err());
    }

    #[test]
    fn the_doctor_loads_nothing_unless_asked() {
        let Command::Doctor(arguments) =
            Cli::try_parse_from(["tessera", "doctor"]).unwrap().command
        else {
            unreachable!("`doctor` was asked for");
        };
        assert!(!arguments.load);
        assert_eq!(arguments.config, None);
        let cli = Cli::try_parse_from(["tessera", "doctor", "--load", "--config", "a.toml"]);
        let Command::Doctor(arguments) = cli.unwrap().command else {
            unreachable!("`doctor` was asked for");
        };
        assert!(arguments.load);
        // An address without a configuration would be checked against nothing.
        assert!(Cli::try_parse_from(["tessera", "doctor", "--base-url", "http://x/v1"]).is_err());
    }

    #[test]
    fn the_ui_takes_the_same_options_and_no_prompt() {
        let cli = Cli::try_parse_from(["tessera", "run", "--enforcer", "none"]);
        let Command::Run(arguments) = cli.unwrap().command else {
            unreachable!("`run` was asked for");
        };
        assert_eq!(arguments.common.enforcer, Some(EnforcerKind::None));
        assert!(Cli::try_parse_from(["tessera", "run", "--prompt", "hi"]).is_err());
    }
}
