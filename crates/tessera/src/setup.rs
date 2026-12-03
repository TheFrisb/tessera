//! What `exec` and `run` have in common: reading the command line, the configuration and the
//! policy, and putting the parts of a run together.
//!
//! This is where the parts are chosen: which model answers, whether the guard checks, whether
//! the kernel enforces.

use std::{env, fs, path::PathBuf, sync::Arc, time::Duration};

use anyhow::{Context as _, bail};
use serde_json::json;
use tessera_agent::{
    ANTHROPIC_BASE_URL, Agent, AnthropicProvider, CapabilityGuard, EventSink, Fanout, Guard,
    ModelProvider, NoGuard, OpenAiCompatProvider, ReplayProvider, RunId, RunInfo, RunLog, Session,
    Settings, recorded_results, resolve,
};
use tessera_cap::{AbsPath, Grant, Rights};
use tessera_enforcer::{
    EbpfConfig, EbpfEnforcer, Enforcer, LandlockEnforcer, Mode, NoEnforcer, User,
};

use crate::{
    cli::Common,
    config::{Config, EnforcerKind, ModeKind, ModelConfig, Provider, load_policy},
};

/// A run that has been started: the agent, its log, and where its events go.
pub(crate) struct Run {
    pub(crate) agent: Agent,
    pub(crate) log: Arc<RunLog>,
    /// Every sink of the run, for events that do not come from the agent.
    pub(crate) events: Arc<Fanout>,
}

/// Where the model's answers come from.
pub(crate) enum Model {
    /// A recording.
    Replay(PathBuf),
    /// A server that speaks the OpenAI chat completions protocol.
    OpenAiCompat {
        base_url: String,
        model: String,
        api_key: Option<String>,
        timeout: Duration,
    },
    /// The Anthropic Messages API.
    Anthropic {
        base_url: String,
        model: String,
        api_key: String,
        timeout: Duration,
    },
}

/// The variable the Anthropic key is read from unless the configuration names another.
const ANTHROPIC_KEY_VARIABLE: &str = "ANTHROPIC_API_KEY";

impl Model {
    /// Decides between a recording and a server. A recording named on the command line wins:
    /// it is how a run made with a model is repeated without it.
    fn new(arguments: &Common, config: &Config) -> anyhow::Result<Self> {
        let model = &config.model;
        let live = arguments.replay.is_none()
            && (model.provider.is_a_server()
                || arguments.base_url.is_some()
                || arguments.model.is_some());
        if !live {
            let replay = arguments.replay.clone().or_else(|| model.replay.clone());
            let replay = replay.context(
                "no model: pass --replay with a recording, or name a model server in the \
                 configuration",
            )?;
            return Ok(Self::Replay(replay));
        }
        Self::live(arguments.base_url.clone(), arguments.model.clone(), model)
    }

    /// A server: the address and the name given, or else the ones of the configuration.
    pub(crate) fn live(
        base_url: Option<String>,
        name: Option<String>,
        model: &ModelConfig,
    ) -> anyhow::Result<Self> {
        let base_url = base_url.or_else(|| model.base_url.clone());
        let name = name.or_else(|| model.model.clone());
        let key_from = |variable: &str| {
            env::var(variable).ok().filter(|key| !key.is_empty()).with_context(|| {
                format!(
                    "the configuration takes the API key from ${variable}, which is not set (sudo \
                     drops the environment: use `sudo --preserve-env={variable}`)"
                )
            })
        };
        if model.provider == Provider::Anthropic {
            let variable = model
                .api_key_env
                .as_deref()
                .unwrap_or(ANTHROPIC_KEY_VARIABLE);
            return Ok(Self::Anthropic {
                base_url: base_url.unwrap_or_else(|| ANTHROPIC_BASE_URL.to_owned()),
                model: name.context("no model name: set `model` under [model], or pass --model")?,
                api_key: key_from(variable)?,
                timeout: Duration::from_secs(model.timeout_secs),
            });
        }
        let api_key = model.api_key_env.as_deref().map(key_from).transpose()?;
        Ok(Self::OpenAiCompat {
            base_url: base_url
                .context("no model server: set `base_url` under [model], or pass --base-url")?,
            model: name.context("no model name: set `model` under [model], or pass --model")?,
            api_key,
            timeout: Duration::from_secs(model.timeout_secs),
        })
    }

    pub(crate) fn provider(&self) -> anyhow::Result<Arc<dyn ModelProvider>> {
        Ok(match self {
            Self::Replay(path) => Arc::new(ReplayProvider::from_file(path)?),
            Self::OpenAiCompat {
                base_url,
                model,
                api_key,
                timeout,
            } => Arc::new(OpenAiCompatProvider::new(
                base_url,
                model,
                api_key.clone(),
                *timeout,
            )?),
            Self::Anthropic {
                base_url,
                model,
                api_key,
                timeout,
            } => Arc::new(AnthropicProvider::new(
                base_url,
                model,
                api_key.clone(),
                *timeout,
            )?),
        })
    }

    /// The address and the model's name, if a server answers and not a recording.
    pub(crate) fn server(&self) -> Option<(&str, &str)> {
        match self {
            Self::Replay(_) => None,
            Self::OpenAiCompat {
                base_url, model, ..
            }
            | Self::Anthropic {
                base_url, model, ..
            } => Some((base_url, model)),
        }
    }

    /// The names of the models the server says it has, if it answers within `patience`.
    /// Costs nothing and starts no model. A recording has none.
    pub(crate) async fn offered(&self, patience: Duration) -> anyhow::Result<Vec<String>> {
        Ok(match self {
            Self::Replay(_) => Vec::new(),
            Self::OpenAiCompat {
                base_url,
                model,
                api_key,
                ..
            } => {
                let provider =
                    OpenAiCompatProvider::new(base_url, model, api_key.clone(), patience)?;
                provider.models().await?
            }
            Self::Anthropic {
                base_url,
                model,
                api_key,
                ..
            } => {
                let provider = AnthropicProvider::new(base_url, model, api_key.clone(), patience)?;
                provider.models().await?
            }
        })
    }

    /// The model as `meta.json` names it. Never the key.
    pub(crate) fn name(&self) -> String {
        match self {
            Self::Replay(path) => format!("replay of {}", path.display()),
            Self::OpenAiCompat {
                base_url, model, ..
            }
            | Self::Anthropic {
                base_url, model, ..
            } => format!("{model} at {base_url}"),
        }
    }
}

/// Everything `exec` needs to know before it starts, from the command line, the configuration
/// file and the policy file.
pub(crate) struct Setup {
    pub(crate) config: Config,
    policy: PathBuf,
    pub(crate) model: Model,
    pub(crate) workspace: AbsPath,
    grants: Vec<Grant>,
    user: Option<User>,
    runs_dir: PathBuf,
}

impl Setup {
    pub(crate) fn new(arguments: &Common) -> anyhow::Result<Self> {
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
        let model = Model::new(arguments, &config)?;
        let (workspace, grants) = load_policy(&policy)?;
        let user = tool_user(arguments.tool_user, arguments.root_tools)?;
        Ok(Self {
            config,
            policy,
            model,
            workspace,
            grants,
            user,
            runs_dir: arguments.runs_dir.clone(),
        })
    }

    /// Puts the parts together and starts a run: the enforcer, the guard, the model, the
    /// session, the run log, and the agent that uses them. Events go to the run log and to
    /// `sinks`.
    pub(crate) fn start(&self, sinks: Vec<Arc<dyn EventSink>>) -> anyhow::Result<Run> {
        let enforcement = self.config.enforcement;
        let id = RunId::new();

        // The enforcer first: if the kernel side cannot be loaded, nothing else should happen.
        let enforcer: Arc<dyn Enforcer> = match enforcement.enforcer {
            EnforcerKind::None => Arc::new(NoEnforcer::new(self.user)),
            EnforcerKind::Landlock => {
                let cgroup_root = EbpfConfig::new(id.as_str(), self.user).cgroup_root;
                let started = LandlockEnforcer::start(&cgroup_root, id.as_str(), self.user);
                Arc::new(started.context("Landlock could not be started")?)
            }
            EnforcerKind::Ebpf => {
                let mut config = EbpfConfig::new(id.as_str(), self.user);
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
        let provider = self.model.provider()?;
        let session = Session::new(&self.workspace, &self.grants)?;
        self.runs_dir_is_out_of_reach(&session)?;

        let log = Arc::new(RunLog::create(&self.runs_dir, &id, self.info(), self.user)?);
        let mut all: Vec<Arc<dyn EventSink>> = vec![Arc::<RunLog>::clone(&log)];
        all.extend(sinks);
        let events = Arc::new(Fanout::new(all));
        let agent = self.config.agent;
        let settings = Settings {
            max_turns: agent.max_turns,
            tool_timeout: Duration::from_secs(agent.tool_timeout_secs),
            tool_output_limit: agent.tool_output_limit,
        };
        let sink = Arc::<Fanout>::clone(&events);
        let mut agent = Agent::new(provider, enforcer, guard, sink, session, settings)?;
        // A recording from a run directory is held against what the tools returned then.
        if let Model::Replay(recording) = &self.model
            && let Some(recorded) = recorded_results(recording)?
        {
            agent.compare_with(recorded);
        }
        Ok(Run { agent, log, events })
    }

    /// Refuses a runs directory that a tool may write.
    ///
    /// The run log is what says afterwards what the tools did. While the tools run, its
    /// directory is root's and the kernel side keeps them out of it, but only as long as no
    /// capability covers it. A policy that grants the directory above `runs/` for writing
    /// would hand the record to the tools, so such a start is refused.
    fn runs_dir_is_out_of_reach(&self, session: &Session) -> anyhow::Result<()> {
        let here = env::current_dir().context("the current directory cannot be read")?;
        let runs_dir = resolve(&here, &self.runs_dir).map_err(anyhow::Error::msg)?;
        if session.may(&runs_dir, Rights::WRITE) {
            bail!(
                "the runs directory {} is inside what the policy lets tools write: a tool \
                 could change the record of its own run. Choose another with --runs-dir",
                runs_dir.display()
            );
        }
        Ok(())
    }

    /// Which of the configurations of the evaluation this is.
    pub(crate) fn label(&self) -> &'static str {
        let enforcement = self.config.enforcement;
        match (enforcement.enforcer, enforcement.guard) {
            (EnforcerKind::Ebpf, true) => "both",
            (EnforcerKind::Ebpf, false) => "ebpf",
            (EnforcerKind::Landlock, true) => "landlock+guard",
            (EnforcerKind::Landlock, false) => "landlock",
            (EnforcerKind::None, true) => "userspace",
            (EnforcerKind::None, false) => "none",
        }
    }

    /// What the run records about itself.
    fn info(&self) -> RunInfo {
        let kernel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
        RunInfo {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            commit: env!("TESSERA_COMMIT").to_owned(),
            kernel: kernel.trim().to_owned(),
            model: self.model.name(),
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
///
/// Root as the tool user is refused unless `root_tools` asks for it. It is easy to get by
/// accident (`sudo` from a root shell sets `SUDO_UID=0`), and the kernel side does not confine
/// root: a root tool may mount, and a bind mount gives a granted path to any file. Only three
/// things are claimed for a root tool: it cannot load eBPF programs, make a user namespace, or
/// trace a process outside its call.
pub(crate) fn tool_user(explicit: Option<User>, root_tools: bool) -> anyhow::Result<Option<User>> {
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
    if user.uid() == 0 && !root_tools {
        bail!(
            "tools would run as root, which the kernel side does not confine: name an ordinary \
             user with --tool-user UID:GID, or pass --root-tools if root is meant"
        );
    }
    Ok(Some(user))
}
