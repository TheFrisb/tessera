//! The agent harness: a model, tools, and the checks around every tool call.
//!
//! [`Agent`] runs the loop. It asks a [`ModelProvider`] what to do, and for every tool call the
//! model asks for it goes through the same steps: the [`Tool`] reads the arguments and returns a
//! [`Plan`]; the [`Guard`] may refuse the plan; the [`Session`] derives the call's capabilities;
//! the [`Enforcer`](tessera_enforcer::Enforcer) sets up a sandbox with them; the tool's program
//! runs in it; the sandbox is removed and the capabilities are revoked. Everything that happens
//! on the way is an [`Event`] and goes to an [`EventSink`], of which the [`RunLog`] is the one
//! that writes the record of the run.
//!
//! Tools never run inside the harness process, not even the ones that read and write files. The
//! harness is root; the model's requests are carried out by an ordinary user's process, in a
//! sandbox.
//!
//! This crate draws nothing on the terminal and prints nothing. It reaches the kernel only
//! through `tessera-enforcer`.

mod agent;
mod anthropic;
mod error;
mod event;
mod guard;
mod http;
mod log;
mod model;
mod openai;
mod path;
mod replay;
mod run;
mod session;
mod shell;
mod tool;

pub use self::{
    agent::{Agent, Command, Outcome, Settings},
    anthropic::{ANTHROPIC_BASE_URL, AnthropicProvider},
    error::AgentError,
    event::{
        CapabilityRecord, Event, EventSink, Fanout, KernelRecord, MemorySink, RefusedBy, Stop,
    },
    guard::{CapabilityGuard, Guard, NoGuard},
    log::{RunId, RunInfo, RunLog},
    model::{ChatRequest, ChatResponse, Message, ModelProvider, ToolDefinition, ToolRequest},
    openai::OpenAiCompatProvider,
    path::resolve,
    replay::{ReplayProvider, recorded_results},
    run::TOOL_PATH,
    session::Session,
    tool::{
        HttpFetch, Needs, Plan, ReadFile, RunShell, TOOL_PROGRAMS, Tool, WriteFile, addresses_of,
        standard_tools,
    },
};
