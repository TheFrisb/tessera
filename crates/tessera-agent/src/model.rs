//! What goes to a language model and what comes back, independent of any provider.

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::AgentError;

#[async_trait]
pub trait ModelProvider: Send + Sync {
    async fn complete(&self, request: &ChatRequest) -> Result<ChatResponse, AgentError>;
}

#[derive(Clone, Debug, PartialEq)]
pub struct ChatRequest {
    pub system: String,
    /// Oldest message first.
    pub messages: Vec<Message>,
    pub tools: Vec<ToolDefinition>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Message {
    User { text: String },
    Assistant(ChatResponse),
    Tool { id: String, content: String },
}

#[derive(Clone, Debug, PartialEq)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    /// JSON Schema of its arguments.
    pub parameters: Value,
}

/// Also the line format of a recording.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatResponse {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// In the order to make them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolRequest>,
    /// The message as received, for a provider that wants it sent back unchanged (Anthropic:
    /// thinking blocks are signed). Not part of a recording.
    #[serde(skip)]
    pub verbatim: Option<Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolRequest {
    /// May be left out of a recording written by hand; the harness then numbers the request.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    pub name: String,
    /// As the model wrote them: nothing has checked them yet.
    #[serde(default)]
    pub arguments: Value,
}

impl ToolRequest {
    /// What was no JSON object goes back inside one: a strict server (`llama-server`) answers
    /// 500 to every later request if the conversation holds such a request.
    pub(crate) fn arguments_as_object(&self) -> Value {
        match &self.arguments {
            Value::Object(_) => self.arguments.clone(),
            other => serde_json::json!({"invalid_arguments": other}),
        }
    }
}
