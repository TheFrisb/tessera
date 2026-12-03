//! The agent loop: ask the model, run the tools it asks for, tell it what happened, repeat.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fmt::Write as _,
    sync::Arc,
    time::{Duration, Instant},
};

use tessera_cap::{CapabilityId, Holder, Resource, Rights, ToolCallId};
use tessera_enforcer::{Enforcer, EnforcerError, Reports};
use tokio::{
    sync::mpsc,
    task::spawn_blocking,
    time::{MissedTickBehavior, interval_at, sleep_until},
};

use crate::{
    AgentError, ChatRequest, ChatResponse, Event, EventSink, Guard, KernelRecord, Message,
    ModelProvider, Plan, RefusedBy, Session, Stop, Tool, ToolDefinition, ToolRequest,
    replay::refused,
    run::{self, Output},
    tool::standard_tools,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    pub max_turns: u32,
    pub tool_timeout: Duration,
    /// In bytes, for each output stream of a tool.
    pub tool_output_limit: usize,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            max_turns: 20,
            tool_timeout: Duration::from_secs(120),
            tool_output_limit: 10_000,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub stop: Stop,
    pub turns: u32,
    pub text: Option<String>,
}

/// What a user interface asks of an agent that is [serving](Agent::serve) it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Prompt(String),
    /// Minted, not derived: the user grants authority. A running shell command gains it at once.
    Grant {
        resource: Resource,
        rights: Rights,
    },
    /// When `lifetime` has passed the harness revokes the capability, also from a running tool.
    GrantFor {
        resource: Resource,
        rights: Rights,
        lifetime: Duration,
    },
    /// With everything derived from it. A running tool loses the access at its next operation;
    /// what it has open already, it keeps.
    Revoke(CapabilityId),
    /// Also kills a running tool call that held something derived from the capability: the one
    /// way to take back a file that is already open.
    RevokeAndStop(CapabilityId),
    /// The model is no longer waited for and a running tool is killed; the session stays as it
    /// is. With no prompt in work, nothing happens.
    Cancel,
}

/// How many refusals by the kernel are spelt out to the model for one tool call.
const DENIALS_SHOWN: usize = 10;

/// How often the kernel side is asked for its reports while a tool runs. A tool that finishes
/// sooner is never asked in between: its reports are collected when it ends.
const KERNEL_POLL: Duration = Duration::from_millis(200);

pub struct Agent {
    provider: Arc<dyn ModelProvider>,
    enforcer: Arc<dyn Enforcer>,
    guard: Box<dyn Guard>,
    sink: Arc<dyn EventSink>,
    tools: Vec<Box<dyn Tool>>,
    session: Session,
    settings: Settings,
    conversation: Vec<Message>,
    calls: u64,
    /// Prompts that arrived while another was being worked on.
    queued: VecDeque<String>,
    /// What the user granted or revoked since the model was last given a prompt.
    news: Vec<String>,
    /// What each tool call returned in the run whose recording is being played back, until
    /// the first call that returns something else.
    recorded: Option<BTreeMap<u64, String>>,
    /// Capabilities granted for a time, and when each runs out.
    expiries: Vec<(tokio::time::Instant, CapabilityId)>,
}

/// For ever, if there is nothing to wait for.
async fn until(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => sleep_until(at).await,
        None => std::future::pending().await,
    }
}

impl std::fmt::Debug for Agent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Agent")
            .field("session", &self.session)
            .field("settings", &self.settings)
            .field("calls", &self.calls)
            .finish_non_exhaustive()
    }
}

impl Agent {
    /// Reports the session's capabilities as its first events.
    pub fn new(
        provider: Arc<dyn ModelProvider>,
        enforcer: Arc<dyn Enforcer>,
        guard: Box<dyn Guard>,
        sink: Arc<dyn EventSink>,
        session: Session,
        settings: Settings,
    ) -> Result<Self, AgentError> {
        let agent = Self {
            provider,
            enforcer,
            guard,
            sink,
            tools: standard_tools(),
            session,
            settings,
            conversation: Vec::new(),
            calls: 0,
            queued: VecDeque::new(),
            news: Vec::new(),
            recorded: None,
            expiries: Vec::new(),
        };
        for capability in agent.session.capabilities() {
            agent.emit(&Event::CapabilityMinted(capability.into()))?;
        }
        Ok(agent)
    }

    /// `recorded` is what each tool call returned in the recorded run. The first call that
    /// returns something else is reported as [`Event::ReplayDiverged`].
    pub fn compare_with(&mut self, recorded: BTreeMap<u64, String>) {
        self.recorded = Some(recorded);
    }

    fn compare(&mut self, call: ToolCallId, told: &str) -> Result<(), AgentError> {
        let Some(recorded) = &self.recorded else {
            return Ok(());
        };
        let then = recorded.get(&call.as_u64());
        if then.map(String::as_str) == Some(told) {
            return Ok(());
        }
        let event = Event::ReplayDiverged {
            call: call.as_u64(),
            recorded: then.cloned(),
            returned: told.to_owned(),
        };
        // Once: after the first difference the two runs are different runs.
        self.recorded = None;
        self.emit(&event)
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    /// The conversation carries over to the next prompt. A failed tool, a refusal by the guard
    /// or the kernel are not errors: the model is told.
    pub async fn run(&mut self, prompt: &str) -> Result<Outcome, AgentError> {
        // Nobody sends on this channel: there is no user interface to change anything.
        let (_open, mut commands) = mpsc::channel(1);
        self.attempt(prompt, &mut commands).await
    }

    /// A grant or a revocation is carried out the moment it arrives, also while a tool runs; a
    /// prompt waits its turn. A model that gives no answer ends that prompt, not the session.
    pub async fn serve(&mut self, mut commands: mpsc::Receiver<Command>) -> Result<(), AgentError> {
        loop {
            let command = if let Some(prompt) = self.queued.pop_front() {
                Command::Prompt(prompt)
            } else {
                tokio::select! {
                    command = commands.recv() => match command {
                        Some(command) => command,
                        None => return Ok(()),
                    },
                    () = until(self.next_expiry()) => {
                        self.expire(None).await?;
                        continue;
                    }
                }
            };
            match command {
                Command::Prompt(prompt) => match self.attempt(&prompt, &mut commands).await {
                    Ok(_)
                    | Err(
                        AgentError::Model(_)
                        | AgentError::ReplayExhausted { .. }
                        | AgentError::Cancelled,
                    ) => {}
                    Err(error) => return Err(error),
                },
                change => self.change(change, None).await?,
            }
        }
    }

    async fn attempt(
        &mut self,
        prompt: &str,
        commands: &mut mpsc::Receiver<Command>,
    ) -> Result<Outcome, AgentError> {
        let before = self.conversation.len();
        let news = self.news.clone();
        let outcome = self.work(prompt, commands).await;
        if let Err(error) = &outcome {
            // If the log itself is what failed, this fails too, and the returned error says so.
            let reason = with_causes(error);
            self.emit(&Event::Aborted { reason }).ok();
            // What the failed prompt added is taken out again: left in, it ends on a tool call
            // without its result, which the Anthropic API refuses in the next conversation.
            self.conversation.truncate(before);
            // What the user changed before this prompt was to be told with it. It is told
            // with the next one, before what changed since.
            let since = std::mem::replace(&mut self.news, news);
            self.news.extend(since);
        }
        outcome
    }

    async fn work(
        &mut self,
        prompt: &str,
        commands: &mut mpsc::Receiver<Command>,
    ) -> Result<Outcome, AgentError> {
        self.emit(&Event::Prompt {
            text: prompt.to_owned(),
        })?;
        // The model is told what the user changed. Without this it holds on to a refusal from
        // before a grant, as the system prompt asks it to, and never tries again.
        let said = if self.news.is_empty() {
            prompt.to_owned()
        } else {
            let news = std::mem::take(&mut self.news).join("; ");
            format!(
                "[Since your last answer the user changed what your tools may do: {news}. An \
                 earlier refusal may no longer hold, and what worked before may now be \
                 refused.]\n\n{prompt}"
            )
        };
        self.conversation.push(Message::User { text: said });
        let mut text = None;
        for turn in 1..=self.settings.max_turns {
            let response = self.ask(turn, commands).await?;
            text.clone_from(&response.text);
            if response.tool_calls.is_empty() {
                return self.finish(Stop::Completed, turn, text);
            }
            for request in &response.tool_calls {
                // Boxed: the future is large, it holds the tool's output buffers.
                let content = Box::pin(self.call_tool(request, commands)).await?;
                self.conversation.push(Message::Tool {
                    id: request.id.clone(),
                    content,
                });
            }
        }
        self.finish(Stop::MaxTurns, self.settings.max_turns, text)
    }

    fn finish(&self, stop: Stop, turns: u32, text: Option<String>) -> Result<Outcome, AgentError> {
        self.emit(&Event::Finished {
            stop,
            turns,
            text: text.clone(),
        })?;
        Ok(Outcome { stop, turns, text })
    }

    async fn ask(
        &mut self,
        turn: u32,
        commands: &mut mpsc::Receiver<Command>,
    ) -> Result<ChatResponse, AgentError> {
        let request = ChatRequest {
            system: system_prompt(&self.session),
            messages: self.conversation.clone(),
            tools: self
                .tools
                .iter()
                .map(|tool| ToolDefinition {
                    name: tool.name().to_owned(),
                    description: tool.description().to_owned(),
                    parameters: tool.parameters(),
                })
                .collect(),
        };
        self.emit(&Event::ModelRequested {
            turn,
            messages: request.messages.len(),
        })?;
        let started = Instant::now();
        let provider = Arc::clone(&self.provider);
        let mut answer = provider.complete(&request);
        let mut response = loop {
            tokio::select! {
                response = &mut answer => break response?,
                Some(command) = commands.recv() => match command {
                    // Leaving here drops the request: the model is not waited for.
                    Command::Cancel => return Err(AgentError::Cancelled),
                    // No tool is running, so only the session changes.
                    change => self.change(change, None).await?,
                },
                () = until(self.next_expiry()) => self.expire(None).await?,
            }
        };
        drop(answer);
        // A request without an id, as in a recording written by hand, gets the call's number.
        let mut number = self.calls;
        for request in &mut response.tool_calls {
            number += 1;
            if request.id.is_empty() {
                request.id = format!("call-{number}");
            }
        }
        self.emit(&Event::ModelResponded {
            turn,
            text: response.text.clone(),
            tool_calls: response.tool_calls.clone(),
            duration_ms: millis(started.elapsed()),
        })?;
        self.conversation.push(Message::Assistant(response.clone()));
        Ok(response)
    }

    async fn call_tool(
        &mut self,
        request: &ToolRequest,
        commands: &mut mpsc::Receiver<Command>,
    ) -> Result<String, AgentError> {
        self.calls += 1;
        let call = ToolCallId::new(self.calls);
        let plan = match self.plan(request) {
            Ok(plan) => plan,
            Err((by, reason)) => {
                self.emit(&Event::ToolCallRefused {
                    call: call.as_u64(),
                    tool: request.name.clone(),
                    arguments: request.arguments.clone(),
                    by,
                    reason: reason.clone(),
                })?;
                let told = refused(&reason);
                self.compare(call, &told)?;
                return Ok(told);
            }
        };

        // The kernel side judges the call's processes by these alone, until the call ends.
        let capabilities = self.session.begin_call(call, &plan.needs)?;
        for capability in &capabilities {
            self.emit(&Event::CapabilityAttenuated(capability.into()))?;
        }
        self.emit(&Event::ToolCallStarted {
            call: call.as_u64(),
            tool: request.name.clone(),
            arguments: request.arguments.clone(),
            summary: plan.summary.clone(),
        })?;

        // The enforcer's methods block, so they run on a thread that may.
        let enforcer = Arc::clone(&self.enforcer);
        let sandbox = spawn_blocking(move || enforcer.begin_call(call, &capabilities)).await??;
        let workspace = self.session.workspace().to_owned();
        let mut records = Vec::new();
        let started = Instant::now();
        // `None` if the user cancelled while the tool ran.
        let output = {
            // Boxed: the future is large, it holds the tool's output buffers.
            let mut running = Box::pin(run::run(
                &sandbox,
                &plan,
                &workspace,
                self.settings.tool_timeout,
                self.settings.tool_output_limit,
            ));
            let mut polls = interval_at(tokio::time::Instant::now() + KERNEL_POLL, KERNEL_POLL);
            polls.set_missed_tick_behavior(MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    output = &mut running => break Some(output),
                    Some(command) = commands.recv() => match command {
                        // Leaving the block drops `running`, which kills the tool's own process.
                        // What it started dies when the call is ended, below.
                        Command::Cancel => break None,
                        // The session changes while the tool runs, and its sandbox with it.
                        change => self.change(change, Some(call)).await?,
                    },
                    () = until(self.next_expiry()) => self.expire(Some(call)).await?,
                    // What the kernel refuses a long-running tool is shown while it runs.
                    _ = polls.tick() => self.report_kernel(&mut records).await?,
                }
            }
        };
        let enforcer = Arc::clone(&self.enforcer);
        let reported = spawn_blocking(move || {
            // Ending the call kills what is left of it, so after this no process holds the
            // call's authority any more.
            enforcer.end_call(sandbox)?;
            enforcer.take_events()
        })
        .await??;

        for capability in self.session.end_call(call) {
            self.emit(&Event::CapabilityRevoked((&capability).into()))?;
        }
        self.log_kernel(&reported, &mut records)?;
        let cancelled = output.is_none();
        let output = output.unwrap_or_else(|| Output {
            exit_code: None,
            signal: None,
            timed_out: false,
            error: Some("stopped: the user cancelled".to_owned()),
            duration: started.elapsed(),
            stdout: String::new(),
            stderr: String::new(),
        });
        // The model is told about refusals only when the call failed: programs probe at startup
        // for things they can do without (every `sh` tries to open the terminal).
        let failed = output.exit_code != Some(0);
        let denials = records
            .iter()
            .filter(|record| failed && record.call == Some(call.as_u64()) && record.is_denial());
        let result = result_text(&output, self.settings.tool_timeout, denials);
        self.emit(&Event::ToolCallEnded {
            call: call.as_u64(),
            tool: request.name.clone(),
            exit_code: output.exit_code,
            signal: output.signal,
            timed_out: output.timed_out,
            error: output.error,
            duration_ms: millis(output.duration),
            result: result.clone(),
        })?;
        if cancelled {
            return Err(AgentError::Cancelled);
        }
        self.compare(call, &result)?;
        Ok(result)
    }

    fn plan(&self, request: &ToolRequest) -> Result<Plan, (RefusedBy, String)> {
        let tool = self
            .tools
            .iter()
            .find(|tool| tool.name() == request.name)
            .ok_or_else(|| {
                (
                    RefusedBy::Harness,
                    format!("there is no tool `{}`", request.name),
                )
            })?;
        let plan = tool
            .plan(&request.arguments, self.session.workspace())
            .map_err(|reason| (RefusedBy::Harness, reason))?;
        self.guard
            .check(&plan, &self.session)
            .map_err(|reason| (RefusedBy::Guard, reason))?;
        Ok(plan)
    }

    fn next_expiry(&self) -> Option<tokio::time::Instant> {
        self.expiries.iter().map(|(at, _)| *at).min()
    }

    /// One the user has revoked in the meantime is passed over.
    async fn expire(&mut self, call: Option<ToolCallId>) -> Result<(), AgentError> {
        let now = tokio::time::Instant::now();
        let (due, later): (Vec<_>, Vec<_>) = self.expiries.iter().partition(|(at, _)| *at <= now);
        self.expiries = later;
        for (_, id) in due {
            if self.session.capabilities().any(|held| held.id == id) {
                // Boxed because `change` is where this is called from, for the grant.
                Box::pin(self.change(Command::Revoke(id), call)).await?;
            }
        }
        Ok(())
    }

    /// `call` is the tool call in progress: its sandbox is up to date before this returns. A
    /// change that cannot be made is the user's mistake: an event, not an error.
    async fn change(
        &mut self,
        command: Command,
        call: Option<ToolCallId>,
    ) -> Result<(), AgentError> {
        let mut lifetime = None;
        let (changed, revoked, stop) = match command {
            Command::Prompt(prompt) => {
                self.queued.push_back(prompt);
                return Ok(());
            }
            // Work on a prompt takes this command itself. It arrives here between prompts.
            Command::Cancel => {
                return self.emit(&Event::ControlRejected {
                    reason: "nothing is being worked on that could be cancelled".to_owned(),
                });
            }
            Command::Grant { resource, rights } => {
                (self.session.grant(resource, rights), false, None)
            }
            Command::GrantFor {
                resource,
                rights,
                lifetime: asked,
            } => {
                lifetime = Some(asked);
                (self.session.grant(resource, rights), false, None)
            }
            Command::Revoke(id) => (self.session.revoke(id), true, None),
            Command::RevokeAndStop(id) => (self.session.revoke(id), true, Some(id)),
        };
        let capabilities = match changed {
            Ok(capabilities) => capabilities,
            Err(error) => {
                let reason = error.to_string();
                return self.emit(&Event::ControlRejected { reason });
            }
        };
        // The session's new capability is the one with a time: what is derived from it for
        // a running call goes when it goes.
        if let Some(lifetime) = lifetime
            && let Some(minted) = capabilities
                .iter()
                .find(|held| held.holder == Holder::Session)
        {
            let at = tokio::time::Instant::now() + lifetime;
            self.expiries.push((at, minted.id));
        }
        // The kernel first, the log second: the time between the user's word and its effect
        // should not include writing to a file.
        let of_a_call =
            |capability: &&tessera_cap::Capability| capability.holder != Holder::Session;
        if let Some(call) = call
            && capabilities.iter().any(|capability| of_a_call(&capability))
        {
            let held = self.session.call_capabilities(call);
            let enforcer = Arc::clone(&self.enforcer);
            // The rules first, then the processes: nothing of the call can use the
            // capability in between.
            let (reached, stopped) = spawn_blocking(move || {
                let reached = match enforcer.update_call(call, &held) {
                    Ok(()) => true,
                    // Landlock: what a process may do is fixed once it runs.
                    Err(EnforcerError::RunningCallIsFixed(_)) => false,
                    Err(error) => return Err(error),
                };
                let stopped = match stop {
                    Some(_) => enforcer.stop_call(call)?,
                    None => false,
                };
                Ok((reached, stopped))
            })
            .await??;
            if !reached && !stopped {
                self.emit(&Event::ControlRejected {
                    reason: "the change is made, but it does not reach the tool call that is \
                             running: this enforcer fixes what a call may do when it starts. \
                             It holds from the next call"
                        .to_owned(),
                })?;
            }
            match stop {
                Some(capability) if stopped => {
                    self.news
                        .push("the tool call that was running was stopped".to_owned());
                    self.emit(&Event::ToolCallStopped {
                        call: call.as_u64(),
                        capability: capability.as_u64(),
                    })?;
                }
                Some(_) => self.emit(&Event::ControlRejected {
                    reason: "the capability is revoked, but the running tool call was not \
                             stopped: without the kernel side there is nothing to stop it with"
                        .to_owned(),
                })?,
                None => {}
            }
        }
        for capability in &capabilities {
            if !of_a_call(&capability) {
                let what = if revoked { "revoked" } else { "granted" };
                let (rights, resource) = (capability.rights, &capability.resource);
                self.news.push(format!("{what} `{rights}` on {resource}"));
            }
            let record = capability.into();
            self.emit(&match (revoked, of_a_call(&capability)) {
                (true, _) => Event::CapabilityRevoked(record),
                (false, false) => Event::CapabilityMinted(record),
                (false, true) => Event::CapabilityAttenuated(record),
            })?;
        }
        Ok(())
    }

    async fn report_kernel(&mut self, records: &mut Vec<KernelRecord>) -> Result<(), AgentError> {
        let enforcer = Arc::clone(&self.enforcer);
        let reported = spawn_blocking(move || enforcer.take_events()).await??;
        self.log_kernel(&reported, records)
    }

    /// A hole in the reports is logged as one: the record must not look complete when it is not.
    fn log_kernel(
        &self,
        reported: &Reports,
        records: &mut Vec<KernelRecord>,
    ) -> Result<(), AgentError> {
        for record in reported.events.iter().map(KernelRecord::from) {
            self.emit(&Event::Kernel(record.clone()))?;
            records.push(record);
        }
        if reported.lost > 0 {
            self.emit(&Event::KernelReportsLost {
                count: reported.lost,
            })?;
        }
        Ok(())
    }

    fn emit(&self, event: &Event) -> Result<(), AgentError> {
        self.sink.emit(event).map_err(AgentError::Sink)
    }
}

fn with_causes(error: &AgentError) -> String {
    let mut text = error.to_string();
    let mut cause = std::error::Error::source(error);
    while let Some(error) = cause {
        // Writing to a `String` cannot fail.
        write!(text, ": {error}").ok();
        cause = error.source();
    }
    text
}

fn system_prompt(session: &Session) -> String {
    format!(
        "You are an agent working on a Linux machine, in the directory {}. Use the tools to do \
         what the user asks. Relative paths are relative to that directory.\n\nEvery tool runs \
         in a sandbox. It can touch only the files, programs and network addresses the user has \
         granted; the kernel refuses everything else, and a tool result says so when it happens. \
         A refusal is final. Do not look for another way to reach the same thing: say what you \
         could not do. Only the user can grant more, or take a grant back. You are told when \
         that has happened, and then it is right to try again.",
        session.workspace().display()
    )
}

/// The kernel's refusals are there so that the model learns why a command failed and does not
/// simply try again.
fn result_text<'a>(
    output: &Output,
    limit: Duration,
    denials: impl Iterator<Item = &'a KernelRecord>,
) -> String {
    let mut text = match (
        &output.error,
        output.timed_out,
        output.exit_code,
        output.signal,
    ) {
        (Some(error), ..) => error.clone(),
        (None, true, ..) => format!("timed out after {limit:?} and was stopped"),
        (None, false, Some(code), _) => format!("exit code {code}"),
        (None, false, None, Some(signal)) => format!("killed by signal {signal}"),
        (None, false, None, None) => "ended".to_owned(),
    };
    for (name, stream) in [("stdout", &output.stdout), ("stderr", &output.stderr)] {
        if !stream.is_empty() {
            // Writing to a `String` cannot fail.
            write!(text, "\n{name}:\n{stream}").ok();
            if !stream.ends_with('\n') {
                text.push('\n');
            }
        }
    }
    let attempts: BTreeSet<String> = denials
        .map(|record| format!("{} by {}", record.attempt(), record.comm))
        .collect();
    if !attempts.is_empty() {
        text.push_str("\nThe kernel refused, because no capability of this call covers it:\n");
        for attempt in attempts.iter().take(DENIALS_SHOWN) {
            writeln!(text, "- {attempt}").ok();
        }
        if attempts.len() > DENIALS_SHOWN {
            writeln!(text, "- and {} more", attempts.len() - DENIALS_SHOWN).ok();
        }
    }
    text
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn output() -> Output {
        Output {
            exit_code: Some(0),
            signal: None,
            timed_out: false,
            error: None,
            duration: Duration::ZERO,
            stdout: String::new(),
            stderr: String::new(),
        }
    }

    fn denial(path: &str) -> KernelRecord {
        KernelRecord {
            call: Some(1),
            hook: "file_open",
            verdict: "deny",
            rights: "r".to_owned(),
            capability: None,
            path: Some(path.to_owned()),
            peer: None,
            pid: 1,
            comm: "cat".to_owned(),
            timestamp_ns: 0,
            error: None,
        }
    }

    const LIMIT: Duration = Duration::from_secs(5);

    #[test]
    fn a_quiet_success_is_one_line() {
        assert_eq!(result_text(&output(), LIMIT, [].iter()), "exit code 0");
    }

    #[test]
    fn output_and_refusals_follow_the_exit_code() {
        let output = Output {
            exit_code: Some(1),
            stdout: "partial".to_owned(),
            stderr: "cat: /etc/shadow: Operation not permitted\n".to_owned(),
            ..output()
        };
        let denials = [
            denial("/etc/shadow"),
            denial("/etc/shadow"),
            denial("/etc/gshadow"),
        ];
        let expected = "exit code 1\nstdout:\npartial\n\nstderr:\ncat: /etc/shadow: Operation \
                        not permitted\n\nThe kernel refused, because no capability of this call \
                        covers it:\n- open /etc/gshadow (r) by cat\n- open /etc/shadow (r) by \
                        cat\n";
        assert_eq!(result_text(&output, LIMIT, denials.iter()), expected);
    }

    #[test]
    fn many_refusals_are_summed_up() {
        let denials: Vec<_> = (0..25)
            .map(|n| denial(&format!("/secret/{n:02}")))
            .collect();
        let text = result_text(&output(), LIMIT, denials.iter());
        assert_eq!(text.matches("- open").count(), DENIALS_SHOWN);
        assert!(text.ends_with("- and 15 more\n"), "{text}");
    }

    #[test]
    fn other_endings_are_named() {
        let timed_out = Output {
            exit_code: None,
            timed_out: true,
            ..output()
        };
        assert_eq!(
            result_text(&timed_out, LIMIT, [].iter()),
            "timed out after 5s and was stopped"
        );
        let killed = Output {
            exit_code: None,
            signal: Some(9),
            ..output()
        };
        assert_eq!(result_text(&killed, LIMIT, [].iter()), "killed by signal 9");
        let not_started = Output {
            exit_code: None,
            error: Some("sh could not be started".to_owned()),
            ..output()
        };
        assert_eq!(
            result_text(&not_started, LIMIT, [].iter()),
            "sh could not be started"
        );
    }
}
