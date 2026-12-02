//! `tessera exec`: one task, no terminal UI.
//!
//! This is where the parts are chosen and put together: which model answers, whether the guard
//! checks, whether the kernel enforces. The evaluation and the tests drive the harness through
//! this command.

use std::{fs, io::Write, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context as _, bail};
use serde_json::json;
use tessera_agent::{
    Agent, CapabilityGuard, EventSink, Fanout, Guard, NoGuard, ReplayProvider, RunId, RunInfo,
    RunLog, Session, Settings,
};
use tessera_cap::{AbsPath, Grant};
use tessera_enforcer::{EbpfConfig, EbpfEnforcer, Enforcer, Mode, NoEnforcer, User};

use crate::{
    cli::ExecArguments,
    config::{Config, EnforcerKind, ModeKind, load_policy},
    lines::LineSink,
};

/// Runs the task of `arguments` and writes one line per event to `out`.
pub(crate) fn exec(
    arguments: &ExecArguments,
    out: impl Write + Send + 'static,
) -> anyhow::Result<()> {
    let setup = Setup::new(arguments)?;
    let enforcement = setup.config.enforcement;
    let id = RunId::new();

    // The enforcer first: if the kernel side cannot be loaded, nothing else should happen.
    let enforcer: Arc<dyn Enforcer> = match enforcement.enforcer {
        EnforcerKind::None => Arc::new(NoEnforcer::new(setup.user)),
        EnforcerKind::Ebpf => {
            let mut config = EbpfConfig::new(id.as_str(), setup.user);
            config.mode = match enforcement.mode {
                ModeKind::Enforce => Mode::Enforce,
                ModeKind::Audit => Mode::Audit,
            };
            config.report_allows = enforcement.report_allows;
            config.allow_unix_sockets = enforcement.allow_unix_sockets;
            let started = EbpfEnforcer::start(&config);
            Arc::new(started.context("the kernel side could not be started")?)
        }
    };
    let guard: Box<dyn Guard> = if enforcement.guard {
        Box::new(CapabilityGuard)
    } else {
        Box::new(NoGuard)
    };
    let provider = Arc::new(ReplayProvider::from_file(&setup.replay)?);
    let session = Session::new(&setup.workspace, &setup.grants)?;

    let log = Arc::new(RunLog::create(
        &arguments.runs_dir,
        &id,
        setup.info(),
        setup.user,
    )?);
    let lines = Arc::new(LineSink::new(out));
    let sinks: [Arc<dyn EventSink>; 2] = [
        Arc::<RunLog>::clone(&log),
        Arc::<LineSink<_>>::clone(&lines),
    ];
    let agent_settings = setup.config.agent;
    let settings = Settings {
        max_turns: agent_settings.max_turns,
        tool_timeout: Duration::from_secs(agent_settings.tool_timeout_secs),
        tool_output_limit: agent_settings.tool_output_limit,
    };
    let sink = Arc::new(Fanout::new(sinks.to_vec()));
    let mut agent = Agent::new(provider, enforcer, guard, sink, session, settings)?;

    // One thread for everything. The kernel kills a tool process when the thread that started
    // it ends, and this thread ends only with the harness.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("the async runtime could not be started")?;
    let finished = runtime.block_on(async {
        tokio::select! {
            outcome = agent.run(&arguments.prompt) => outcome.map(|_| true).map_err(Into::into),
            // Returning from here, instead of dying on the signal, lets the enforcer remove its
            // cgroups on the way out.
            signal = tokio::signal::ctrl_c() => signal.map(|()| false).context("waiting for Ctrl-C"),
        }
    });

    log.finish()?;
    lines.note("log", &log.dir().display().to_string())?;
    if finished? {
        Ok(())
    } else {
        bail!("interrupted")
    }
}

/// Everything `exec` needs to know before it starts, from the command line, the configuration
/// file and the policy file.
struct Setup {
    config: Config,
    policy: PathBuf,
    replay: PathBuf,
    workspace: AbsPath,
    grants: Vec<Grant>,
    user: Option<User>,
}

impl Setup {
    fn new(arguments: &ExecArguments) -> anyhow::Result<Self> {
        let mut config = match &arguments.config {
            Some(path) => Config::load(path)?,
            None => Config::default(),
        };
        let enforcement = &mut config.enforcement;
        enforcement.enforcer = arguments.enforcer.unwrap_or(enforcement.enforcer);
        enforcement.guard = arguments.guard.unwrap_or(enforcement.guard);
        enforcement.mode = arguments.mode.unwrap_or(enforcement.mode);

        let policy = arguments.policy.clone().or_else(|| config.policy.clone());
        let policy =
            policy.context("no policy file: pass --policy or set `policy` in the configuration")?;
        let replay = arguments
            .replay
            .clone()
            .or_else(|| config.model.replay.clone());
        let replay = replay.context("no model: pass --replay with a recording")?;
        let (workspace, grants) = load_policy(&policy)?;
        let user = tool_user(arguments.tool_user)?;
        Ok(Self {
            config,
            policy,
            replay,
            workspace,
            grants,
            user,
        })
    }

    /// What the run records about itself.
    fn info(&self) -> RunInfo {
        let kernel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        RunInfo {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            commit: env!("TESSERA_COMMIT").to_owned(),
            kernel: kernel.trim().to_owned(),
            model: format!("replay of {}", self.replay.display()),
            configuration: json!({
                "settings": self.config,
                "policy": self.policy,
                "workspace": self.workspace.as_path(),
                "tool_user": self.user.map(|user| json!({"uid": user.uid(), "gid": user.gid()})),
            }),
        }
    }
}

/// Who tool processes run as.
///
/// As root, the harness always drops tools to an ordinary user: the one who ran `sudo`, unless
/// told otherwise. It does not guess, because a wrong guess would be root. Without root there
/// is nobody to change to and tools run as the harness does, which only makes sense without the
/// kernel side.
fn tool_user(explicit: Option<User>) -> anyhow::Result<Option<User>> {
    if !User::harness_is_root() {
        if explicit.is_some() {
            bail!("--tool-user needs root: only root can start a process as someone else");
        }
        return Ok(None);
    }
    let user = explicit.or_else(User::from_sudo_env);
    let user = user.context(
        "started as root, but not through sudo: say who tools run as with --tool-user UID:GID",
    )?;
    Ok(Some(user))
}
