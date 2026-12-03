//! What goes to a language model and what comes back, independent of any provider.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::AgentError;

/// Something that answers a conversation with the next assistant message.
///
/// The agent loop knows only this trait. Which model answers, and whether one answers at all or
/// a recording does, is decided when the harness starts.
#[async_trait]
pub trait ModelProvider: Send + Sync {
    /// Returns the model's next message for the conversation in `request`.
    ///
    /// # Errors
    ///
    /// Fails if no response can be obtained.
    async fn complete(&self, request: &ChatRequest) -> Result<ChatResponse, AgentError>;
}

/// One request to a model: the whole conversation so far and the tools on offer.
#[derive(Clone, Debug, PartialEq)]
pub struct ChatRequest {
    /// Instructions that precede the conversation.
    pub system: String,
    /// The conversation, oldest message first.
    pub messages: Vec<Message>,
    /// The tools the model may ask for.
    pub tools: Vec<ToolDefinition>,
}

/// One message of a conversation.
#[derive(Clone, Debug, PartialEq)]
pub enum Message {
    /// What the user asked.
    User {
        /// The text.
        text: String,
    },
    /// What the model answered.
    Assistant(ChatResponse),
    /// The result of a tool call the model asked for.
    Tool {
        /// The id the model gave the request.
        id: String,
        /// The result, as text.
        content: String,
    },
}

/// A tool as the model sees it.
#[derive(Clone, Debug, PartialEq)]
pub struct ToolDefinition {
    /// The name the model uses to ask for it.
    pub name: String,
    /// What it does, for the model to read.
    pub description: String,
    /// JSON Schema of its arguments.
    pub parameters: Value,
}

/// A model's message: text, requests for tool calls, or both.
///
/// This is also the line format of a recording, which is why it can be read and written.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatResponse {
    /// What the model said.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// The tool calls it asks for, in the order to make them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolRequest>,
    /// The message as the provider received it, for a provider whose protocol wants an answer
    /// sent back unchanged in the next request. The Anthropic API does: a block of the model's
    /// thinking carries a signature over the conversation before it. Not part of a recording:
    /// a replay sends nothing back to anyone.
    #[serde(skip)]
    pub verbatim: Option<Value>,
}

/// A model's request to call a tool.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolRequest {
    /// The id the model gave the request. The result is sent back under the same id. May be
    /// left out of a recording written by hand; the harness then numbers the request itself.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    /// The tool's name.
    pub name: String,
    /// The arguments, as the model wrote them. Nothing has checked them yet.
    #[serde(default)]
    pub arguments: Value,
}

impl ToolRequest {
    /// The arguments in the form a model's own request can be sent back to it: a JSON object.
    ///
    /// A model can write anything where the arguments belong. The tool refuses what is no
    /// object and the model is told, but the request stays in the conversation, and a server
    /// that reads the conversation strictly refuses all of it from then on (`llama-server`
    /// answers 500 to every later request). So what was no object goes back inside one, under
    /// a name that says what it is.
    pub(crate) fn arguments_as_object(&self) -> Value {
        match &self.arguments {
            Value::Object(_) => self.arguments.clone(),
            other => serde_json::json!({"invalid_arguments": other}),
        }
    }
}
