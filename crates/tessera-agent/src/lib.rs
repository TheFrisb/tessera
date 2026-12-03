//! The agent harness: a model, tools, and the checks around every tool call.
//! Tools never run inside the harness process; this crate prints nothing.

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
