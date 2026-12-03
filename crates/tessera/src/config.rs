//! The configuration file, `tessera.toml`, and what a policy file turns into.
//!
//! ```toml
//! policy = "policy.toml"           # relative to this file
//!
//! [model]
//! provider = "openai-compat"       # or "anthropic", or "replay"
//! base_url = "http://127.0.0.1:8080/v1"   # "anthropic" has its own and needs none
//! model = "qwen3.5-9b"
//! api_key_env = "OPENROUTER_API_KEY"   # the name of a variable, never the key
//! timeout_secs = 300
//! replay = "task.jsonl"            # for provider = "replay"
//!
//! [enforcement]
//! enforcer = "ebpf"                # or "none"
//! guard = true
//! mode = "enforce"                 # or "audit"
//!
//! [agent]
//! max_turns = 20
//! tool_timeout_secs = 120
//! tool_output_limit = 10000
//! ```
//!
//! Every key is optional. The guard and the enforcer are separate switches on purpose: their
//! four combinations are the configurations the evaluation compares.

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context as _, bail};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use tessera_agent::addresses_of;
use tessera_cap::{AbsPath, Grant, Policy, Resource};

/// The content of a configuration file.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Config {
    /// The policy file.
    pub(crate) policy: Option<PathBuf>,
    pub(crate) model: ModelConfig,
    pub(crate) enforcement: EnforcementConfig,
    pub(crate) agent: AgentConfig,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct ModelConfig {
    pub(crate) provider: Provider,
    /// The recording to play back.
    pub(crate) replay: Option<PathBuf>,
    /// The server's address up to and including the version, as in `http://127.0.0.1:8080/v1`.
    pub(crate) base_url: Option<String>,
    /// The model's name, as the server knows it.
    pub(crate) model: Option<String>,
    /// The name of the environment variable that holds the API key. The key itself has no
    /// place in a file that is committed and copied into every run directory.
    pub(crate) api_key_env: Option<String>,
    /// How long the model may take over one answer.
    pub(crate) timeout_secs: u64,
}

impl Default for ModelConfig {
    fn default() -> Self {
        Self {
            provider: Provider::default(),
            replay: None,
            base_url: None,
            model: None,
            api_key_env: None,
            timeout_secs: 300,
        }
    }
}

/// Where model responses come from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Provider {
    /// A recording.
    #[default]
    Replay,
    /// A server that speaks the OpenAI chat completions protocol, local or hosted.
    OpenaiCompat,
    /// The Anthropic Messages API.
    Anthropic,
}

impl Provider {
    /// Whether answers come from a server and not from a recording.
    pub(crate) fn is_a_server(self) -> bool {
        self != Self::Replay
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct EnforcementConfig {
    pub(crate) enforcer: EnforcerKind,
    pub(crate) guard: bool,
    pub(crate) mode: ModeKind,
    /// Report what the kernel side allows as well as what it refuses.
    pub(crate) report_allows: bool,
    /// Let tool processes connect to Unix sockets.
    pub(crate) allow_unix_sockets: bool,
}

impl Default for EnforcementConfig {
    fn default() -> Self {
        Self {
            enforcer: EnforcerKind::Ebpf,
            guard: true,
            mode: ModeKind::Enforce,
            report_allows: false,
            allow_unix_sockets: false,
        }
    }
}

/// What confines tool processes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum EnforcerKind {
    /// The eBPF programs on the kernel's security hooks.
    Ebpf,
    /// Landlock, the kernel's own sandbox, for comparison. It needs no root and loads
    /// nothing, reports nothing, and cannot change what a running call may do.
    Landlock,
    /// Nothing. The baseline of the evaluation.
    None,
}

/// What the kernel side does with an operation no capability covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum ModeKind {
    /// Refuses it.
    Enforce,
    /// Reports it and lets it happen.
    Audit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct AgentConfig {
    pub(crate) max_turns: u32,
    pub(crate) tool_timeout_secs: u64,
    pub(crate) tool_output_limit: usize,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            max_turns: 20,
            tool_timeout_secs: 120,
            tool_output_limit: 10_000,
        }
    }
}

impl Config {
    /// Reads a configuration file. Relative paths in it are taken relative to the file.
    pub(crate) fn load(path: &Path) -> anyhow::Result<Self> {
        let text = fs::read_to_string(path)
            .with_context(|| format!("could not read the configuration file {}", path.display()))?;
        let mut config: Self = toml::from_str(&text)
            .with_context(|| format!("{} is not a valid configuration", path.display()))?;
        let directory = path.parent().unwrap_or_else(|| Path::new(""));
        for file in [&mut config.policy, &mut config.model.replay]
            .into_iter()
            .flatten()
        {
            *file = directory.join(&*file);
        }
        Ok(config)
    }
}

/// Reads a policy file and returns the workspace it names, as a real path, and its grants.
///
/// A relative workspace is relative to the policy file. Host names in grants are looked up now,
/// once: a capability names an address, and the kernel side never sees a name.
///
/// A grant must name a file by its real path, as the workspace is named. The kernel side
/// judges the path a file has after every symbolic link is followed, so a grant written
/// through a link would be accepted here and match nothing there. Such a grant is refused,
/// with the path to write.
pub(crate) fn load_policy(path: &Path) -> anyhow::Result<(AbsPath, Vec<Grant>)> {
    let text = fs::read_to_string(path)
        .with_context(|| format!("could not read the policy file {}", path.display()))?;
    let invalid = || format!("{} is not a valid policy", path.display());
    let policy = Policy::parse(&text).with_context(invalid)?;
    let directory = path.parent().unwrap_or_else(|| Path::new(""));
    let workspace = directory.join(policy.workspace());
    let workspace = workspace
        .canonicalize()
        .with_context(|| format!("the workspace {} cannot be used", workspace.display()))?;
    let workspace = AbsPath::new(workspace).with_context(invalid)?;
    let grants = policy
        .grants(&workspace, &mut addresses_of)
        .with_context(invalid)?;
    for grant in &grants {
        // A file that is not there yet has no real path to compare with.
        if let Resource::File { path: named, .. } = &grant.resource
            && let Ok(real) = named.as_path().canonicalize()
            && real != named.as_path()
        {
            bail!(
                "{}: the grant on {} goes through a symbolic link. The kernel knows the file \
                 as {}: write that",
                invalid(),
                named.as_path().display(),
                real.display()
            );
        }
    }
    Ok((workspace, grants))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn an_empty_file_gives_the_defaults() {
        let config: Config = toml::from_str("").unwrap();
        assert_eq!(config, Config::default());
        assert_eq!(config.enforcement.enforcer, EnforcerKind::Ebpf);
        assert!(config.enforcement.guard);
        assert_eq!(config.enforcement.mode, ModeKind::Enforce);
        assert_eq!(config.agent.max_turns, 20);
        assert_eq!(config.model.provider, Provider::Replay);
    }

    #[test]
    fn a_live_model_is_three_settings() {
        let text = "[model]\nprovider = \"openai-compat\"\nbase_url = \
                    \"https://openrouter.ai/api/v1\"\nmodel = \"qwen/qwen3.5-9b\"\napi_key_env = \
                    \"OPENROUTER_API_KEY\"\n";
        let model = toml::from_str::<Config>(text).unwrap().model;
        assert_eq!(model.provider, Provider::OpenaiCompat);
        assert_eq!(
            model.base_url.as_deref(),
            Some("https://openrouter.ai/api/v1")
        );
        assert_eq!(model.model.as_deref(), Some("qwen/qwen3.5-9b"));
        assert_eq!(model.api_key_env.as_deref(), Some("OPENROUTER_API_KEY"));
        assert_eq!(model.timeout_secs, 300);
    }

    #[test]
    fn the_anthropic_api_needs_only_the_name_of_a_model() {
        let text = "[model]\nprovider = \"anthropic\"\nmodel = \"claude-opus-5-5\"\n";
        let model = toml::from_str::<Config>(text).unwrap().model;
        assert_eq!(model.provider, Provider::Anthropic);
        assert!(model.provider.is_a_server());
        // The address is the API's own and the key has a usual variable: neither is named.
        assert_eq!((model.base_url, model.api_key_env), (None, None));
        assert!(!Provider::Replay.is_a_server());
    }

    #[test]
    fn paths_in_the_file_are_relative_to_it() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("tessera.toml");
        let text = "policy = \"policy.toml\"\n[model]\nprovider = \"replay\"\nreplay = \
                    \"/abs/task.jsonl\"\n[enforcement]\nenforcer = \"none\"\nguard = \
                    false\nmode = \"audit\"\n[agent]\nmax_turns = 3\n";
        fs::write(&path, text).unwrap();

        let config = Config::load(&path).unwrap();

        assert_eq!(config.policy, Some(directory.path().join("policy.toml")));
        assert_eq!(config.model.replay, Some(PathBuf::from("/abs/task.jsonl")));
        assert_eq!(config.enforcement.enforcer, EnforcerKind::None);
        assert!(!config.enforcement.guard);
        assert_eq!(config.enforcement.mode, ModeKind::Audit);
        assert_eq!(
            (config.agent.max_turns, config.agent.tool_timeout_secs),
            (3, 120)
        );
    }

    #[test]
    fn a_misspelt_key_is_an_error() {
        assert!(toml::from_str::<Config>("[enforcement]\ngaurd = false\n").is_err());
        assert!(toml::from_str::<Config>("[enforcement]\nenforcer = \"selinux\"\n").is_err());
    }

    #[test]
    fn a_policy_is_tied_to_its_real_workspace() {
        let directory = tempfile::tempdir().unwrap();
        fs::create_dir(directory.path().join("project")).unwrap();
        let path = directory.path().join("policy.toml");
        let text = "workspace = \"./project\"\n[[grant]]\npath = \"${workspace}/**\"\nrights = \
                    [\"read\"]\n[[grant]]\nhost = \"192.0.2.1:443\"\nrights = [\"connect\"]\n";
        fs::write(&path, text).unwrap();

        let (workspace, grants) = load_policy(&path).unwrap();

        let real = directory.path().canonicalize().unwrap().join("project");
        assert_eq!(workspace.as_path(), real);
        let shown: Vec<String> = grants
            .iter()
            .map(|grant| grant.resource.to_string())
            .collect();
        assert_eq!(
            shown,
            [format!("{}/**", real.display()), "192.0.2.1:443".to_owned()]
        );
    }

    /// Once, only the workspace was made real, so a grant written
    /// through a link was accepted and never matched.
    #[test]
    fn a_grant_through_a_symbolic_link_is_refused_and_the_real_path_named() {
        let directory = tempfile::tempdir().unwrap();
        let real = directory.path().canonicalize().unwrap();
        fs::create_dir(real.join("project")).unwrap();
        fs::create_dir(real.join("data")).unwrap();
        std::os::unix::fs::symlink("data", real.join("shortcut")).unwrap();
        let path = real.join("policy.toml");
        let policy = |granted: &str| {
            let text = format!(
                "workspace = \"./project\"\n[[grant]]\npath = \"{}/{granted}\"\nrights = \
                 [\"read\"]\n",
                real.display()
            );
            fs::write(&path, text).unwrap();
            load_policy(&path)
        };

        let error = policy("shortcut/**").unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("goes through a symbolic link"),
            "{message}"
        );
        assert!(
            message.contains(&format!("{}/data", real.display())),
            "{message}"
        );

        assert!(policy("data/**").is_ok());
        // What is not there yet cannot be checked, and is taken as written.
        assert!(policy("later/**").is_ok());
    }

    #[test]
    fn a_policy_without_its_workspace_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("policy.toml");
        fs::write(&path, "workspace = \"./missing\"\n").unwrap();
        let error = load_policy(&path).unwrap_err();
        assert!(format!("{error:#}").contains("cannot be used"), "{error:#}");
    }
}
