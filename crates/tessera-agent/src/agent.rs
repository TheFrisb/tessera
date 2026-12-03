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

/// Limits on what the agent does for one prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    /// How many times the model is asked before the agent gives up.
    pub max_turns: u32,
    /// How long one tool call may run.
    pub tool_timeout: Duration,
    /// How many bytes of each output stream of a tool are kept.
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

/// How work on a prompt ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// Why the agent stopped.
    pub stop: Stop,
    /// How many times the model was asked.
    pub turns: u32,
    /// The last thing the model said.
    pub text: Option<String>,
}

/// What a user interface asks of an agent that is [serving](Agent::serve) it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// A task to work on.
    Prompt(String),
    /// Add a capability to the session. This is the user granting authority, so it is minted,
    /// not derived. A shell command that is running gains the access at once.
    Grant {
        /// What is granted.
        resource: Resource,
        /// The rights on it.
        rights: Rights,
    },
    /// The same grant, for a time: when `lifetime` has passed, the harness revokes the
    /// capability as the user would with [`Command::Revoke`], also from a tool that is
    /// running then.
    GrantFor {
        /// What is granted.
        resource: Resource,
        /// The rights on it.
        rights: Rights,
        /// How long the capability lasts.
        lifetime: Duration,
    },
    /// Take a capability of the session away, with everything derived from it. A tool that is
    /// running loses the access at its next operation. What it has open already, it keeps.
    Revoke(CapabilityId),
    /// The same, and a tool call that is running and held something derived from the
    /// capability is killed: the one way to take back a file that is already open.
    RevokeAndStop(CapabilityId),
    /// Stop the work on the prompt that is being worked on: the model is no longer waited
    /// for, and a tool that is running is killed and its call ended like any other. The
    /// session and its capabilities stay as they are. With no prompt in work, nothing happens.
    Cancel,
}

/// How many refusals by the kernel are spelt out to the model for one tool call.
const DENIALS_SHOWN: usize = 10;

/// How often the kernel side is asked for its reports while a tool runs. A tool that finishes
/// sooner is never asked in between: its reports are collected when it ends.
const KERNEL_POLL: Duration = Duration::from_millis(200);

/// An agent: a model, the tools it may ask for, and the session whose authority they run under.
pub struct Agent {
    provider: Arc<dyn ModelProvider>,
    enforcer: Arc<dyn Enforcer>,
    guard: Box<dyn Guard>,
    sink: Arc<dyn EventSink>,
    tools: Vec<Box<dyn Tool>>,
    session: Session,
    settings: Settings,
    conversation: Vec<Message>,
    /// How many tool calls have been numbered so far.
    calls: u64,
    /// Prompts that arrived while another was being worked on.
    queued: VecDeque<String>,
    /// What the user granted or revoked since the model was last given a prompt.
    news: Vec<String>,
    /// What each tool call returned in the run whose recording is being played back, until
    /// the first call that returns something else.
    recorded: Option<BTreeMap<u64, String>>,
    /// The capabilities that were granted for a time, and when each runs out.
    expiries: Vec<(tokio::time::Instant, CapabilityId)>,
}

/// Waits until `at`. For ever, if there is nothing to wait for.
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
    /// Puts an agent together and reports the session's capabilities as its first events.
    ///
    /// The four parts are chosen independently. In particular the guard and the enforcer are:
    /// each can be the real one or the one that does nothing, which gives the four
    /// configurations the evaluation compares.
    ///
    /// # Errors
    ///
    /// Fails if the first events cannot be recorded.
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

    /// Holds this run against a recorded one: `recorded` is what each tool call returned
    /// then ([`recorded_results`](crate::recorded_results)). The first call that returns
    /// something else is reported as [`Event::ReplayDiverged`].
    pub fn compare_with(&mut self, recorded: BTreeMap<u64, String>) {
        self.recorded = Some(recorded);
    }

    /// Says so if `told`, what the model is told about `call`, is not what it was told in
    /// the recorded run.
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

    /// The session.
    pub fn session(&self) -> &Session {
        &self.session
    }

    /// Works on `prompt` until the model answers without asking for a tool, or the limit on
    /// turns is reached. The conversation carries over to the next prompt.
    ///
    /// A tool that fails, a call the guard refuses and an operation the kernel denies are not
    /// errors: the model is told, and decides what to do next.
    ///
    /// # Errors
    ///
    /// Fails if the harness itself cannot go on: the model provider gives no answer, the
    /// enforcer fails, or an event cannot be recorded.
    pub async fn run(&mut self, prompt: &str) -> Result<Outcome, AgentError> {
        // Nobody sends on this channel: there is no user interface to change anything.
        let (_open, mut commands) = mpsc::channel(1);
        self.attempt(prompt, &mut commands).await
    }

    /// Does what a user interface asks, command by command, until the interface closes the
    /// channel.
    ///
    /// A [`Command::Grant`] or a revocation is carried out the moment it arrives, also
    /// while the model is thinking or a tool is running: the session changes, and so does what
    /// the running tool call may do. A prompt that arrives during work on another waits its
    /// turn.
    ///
    /// A model that gives no answer ends the work on that prompt, not the session: the log
    /// says why, and the next command is served. So does a [`Command::Cancel`].
    ///
    /// # Errors
    ///
    /// Fails if the harness itself cannot go on: the enforcer fails, or an event cannot be
    /// recorded.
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

    /// Works on a prompt and, if that fails, says so in the log.
    async fn attempt(
        &mut self,
        prompt: &str,
        commands: &mut mpsc::Receiver<Command>,
    ) -> Result<Outcome, AgentError> {
        let before = self.conversation.len();
        let news = self.news.clone();
        let outcome = self.work(prompt, commands).await;
        if let Err(error) = &outcome {
            // So that the log says why it ends here. If the log itself is what failed, this
            // fails too, and the error that is returned says so.
            let reason = with_causes(error);
            self.emit(&Event::Aborted { reason }).ok();
            // What the failed prompt added is taken out of the conversation again. Left in,
            // it ends on a question nobody answered or on a tool call without its result,
            // and the next prompt makes a conversation that a model server may refuse: the
            // Anthropic API refuses a tool call that has no result. The log and the screen
            // keep the failed prompt; what its tools did stays done, and the model is not
            // told of it. A prompt the user cancelled is treated the same way.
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
                // Boxed because the future is large: it holds the buffers the tool's output is read
                // through.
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

    /// Sends the conversation to the model and adds its answer to it.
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

    /// Carries out one tool call and returns what the model is told about it.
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

        // The call's own capabilities, derived from the session's. They exist until the call
        // ends, and the kernel side judges the call's processes by them alone.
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
            // Boxed because the future is large: it holds the buffers the tool's output is
            // read through.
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
                        // Leaving the block drops `running`, which kills the tool's own
                        // process. What it started dies when the call is ended, below, like
                        // any call's.
                        Command::Cancel => break None,
                        // The user changes the session while the tool runs, and the tool's
                        // sandbox with it. This is what a sandbox fixed at start cannot do.
                        change => self.change(change, Some(call)).await?,
                    },
                    // A capability that was granted for a time is taken from the running
                    // tool like one the user revokes.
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
        // A program that succeeds has coped with whatever it was refused: programs probe for
        // things at startup that they can do without (every `sh` tries to open the terminal).
        // The model is told about refusals only when the call failed, so that it does not go
        // after something that did not matter. The log has all of them either way.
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

    /// Finds the tool, lets it read the arguments, and asks the guard.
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

    /// When the next capability that was granted for a time runs out, if any was.
    fn next_expiry(&self) -> Option<tokio::time::Instant> {
        self.expiries.iter().map(|(at, _)| *at).min()
    }

    /// Revokes the capabilities whose time has run out, as [`Command::Revoke`] does. One the
    /// user has revoked in the meantime is passed over.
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

    /// Carries out a change the user asked for, now. `call` is the tool call in progress, if
    /// there is one: its sandbox is brought up to date before this returns.
    ///
    /// A change that cannot be made (no such capability, rights that do not fit) is the user's
    /// mistake, not a failure of the harness: it is reported as an event and nothing changes.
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

    /// Fetches what the kernel side has reported so far, logs it, and adds it to `records`.
    async fn report_kernel(&mut self, records: &mut Vec<KernelRecord>) -> Result<(), AgentError> {
        let enforcer = Arc::clone(&self.enforcer);
        let reported = spawn_blocking(move || enforcer.take_events()).await??;
        self.log_kernel(&reported, records)
    }

    /// Logs what the kernel side reported and adds it to `records`. A hole in its reports is
    /// logged as one: the record must not look complete when it is not.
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

/// An error and what caused it, in one line.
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

/// What the model is told about a finished tool call: how it ended, what it printed, and what
/// the kernel refused. The last part is there so that the model learns why a command failed and
/// does not simply try again.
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
