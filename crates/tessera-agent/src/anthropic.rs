//! A model provider for the Anthropic Messages API.
//!
//! There is no official Rust library for it, so this is the API over plain HTTP, written by
//! hand like the OpenAI one: one request is one `POST <base URL>/messages` with the whole
//! conversation and the tools on offer, and the answer is one assistant message.
//!
//! ```text
//! request:  {"model": ..., "max_tokens": ..., "system": ..., "cache_control": ...,
//!            "messages": [{"role": "user" | "assistant", "content": [block, ...]}],
//!            "tools": [{name, description, input_schema}]}
//! response: {"stop_reason": ..., "content": [
//!               {"type": "thinking", "thinking": ..., "signature": ...},
//!               {"type": "text", "text": ...},
//!               {"type": "tool_use", "id": ..., "name": ..., "input": {...}}]}
//! ```
//!
//! Three things differ from the OpenAI protocol, and each decides something here.
//!
//! - **There are two roles.** The result of a tool call is a block in a user message, and all
//!   results of one answer belong in the same message. So messages that follow each other with the
//!   same role are joined into one ([`wire_messages`]).
//! - **An answer goes back unchanged.** A block of the model's thinking carries a signature over
//!   the conversation before it, and the API refuses a conversation in which such a block or
//!   anything before it was altered. So the content of an answer is kept as it came
//!   ([`ChatResponse::verbatim`]) and sent back as it came. The same rule is why the system prompt
//!   and the tools must be the same in every request of a conversation, which they are, and why the
//!   agent only ever adds to a conversation or cuts off its end.
//! - **The API says why a message ended.** A message that ran out of tokens or that the model's
//!   safeguards declined is an error here, not an answer: half a tool call must not be acted on.
//!
//! The request rules are those of API version `2026-10-21`: no sampling parameters, and the
//! thinking is left to the model's default (current models decide for themselves how much to
//! think). The answer is not streamed.

use std::{fmt, time::Duration};

use async_trait::async_trait;
use reqwest::header::CONTENT_TYPE;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::{
    AgentError, ChatRequest, ChatResponse, Message, ModelProvider, ToolRequest,
    http::{self, Models},
};

/// Where the API is, up to and including the version in the path.
pub const ANTHROPIC_BASE_URL: &str = "https://api.anthropic.com/v1";

/// The version of the API whose rules this file follows, sent with every request.
const API_VERSION: &str = "2026-10-21";

/// The most tokens one answer may take, thinking included. Enough for any step of an agent,
/// and small enough that an answer that is not streamed arrives within the timeout.
const MAX_TOKENS: u32 = 16_000;

/// Asks the Anthropic API for the model's next message.
pub struct AnthropicProvider {
    client: reqwest::Client,
    url: String,
    models_url: String,
    model: String,
    api_key: String,
}

impl fmt::Debug for AnthropicProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Written by hand so that the key cannot end up in a log.
        f.debug_struct("AnthropicProvider")
            .field("url", &self.url)
            .field("model", &self.model)
            .finish_non_exhaustive()
    }
}

impl AnthropicProvider {
    /// A provider for `model` at `base_url`, which is the address up to and including the
    /// version ([`ANTHROPIC_BASE_URL`] unless a test or a gateway stands in).
    ///
    /// `timeout` is how long one answer may take, from sending the request to the last byte of
    /// the response.
    ///
    /// # Errors
    ///
    /// Fails if the HTTP client cannot be set up.
    pub fn new(
        base_url: &str,
        model: &str,
        api_key: String,
        timeout: Duration,
    ) -> Result<Self, AgentError> {
        let base_url = base_url.trim_end_matches('/');
        Ok(Self {
            client: http::client(timeout)?,
            url: format!("{base_url}/messages"),
            // More than the API has models, so that one page holds them all.
            models_url: format!("{base_url}/models?limit=1000"),
            model: model.to_owned(),
            api_key,
        })
    }

    /// Asks the API which models the key may use (`GET <base URL>/models`) and returns their
    /// names. Costs nothing, so it serves as the question "does the API take this key".
    ///
    /// # Errors
    ///
    /// Fails if the API cannot be reached, refuses the request, or answers with something that
    /// is not a list of models.
    pub async fn models(&self) -> Result<Vec<String>, AgentError> {
        let url = &self.models_url;
        let text = self.send(self.client.get(url), url).await?;
        Models::read(&text, url)
    }

    /// Sends a request with the key and the version, and returns the body of a successful
    /// answer.
    async fn send(
        &self,
        request: reqwest::RequestBuilder,
        url: &str,
    ) -> Result<String, AgentError> {
        let request = request
            .header("x-api-key", &self.api_key)
            .header("anthropic-version", API_VERSION);
        http::send(request, url).await
    }
}

#[async_trait]
impl ModelProvider for AnthropicProvider {
    async fn complete(&self, request: &ChatRequest) -> Result<ChatResponse, AgentError> {
        let body = body(&self.model, request).to_string();
        let post = self
            .client
            .post(&self.url)
            .header(CONTENT_TYPE, "application/json")
            .body(body);
        let text = self.send(post, &self.url).await?;
        parse(&text)
            .map_err(|reason| AgentError::Model(format!("{} answered, but {reason}", self.url)))
    }
}

/// The request body for a conversation.
fn body(model: &str, request: &ChatRequest) -> Value {
    let mut body = Map::new();
    body.insert("model".to_owned(), json!(model));
    body.insert("max_tokens".to_owned(), json!(MAX_TOKENS));
    body.insert("system".to_owned(), json!(request.system));
    // Every request repeats the conversation so far. With this the API keeps what it has
    // already read for a few minutes and charges a fraction for reading it again. It changes
    // no answer.
    body.insert("cache_control".to_owned(), json!({"type": "ephemeral"}));
    body.insert(
        "messages".to_owned(),
        Value::Array(wire_messages(&request.messages)),
    );
    if !request.tools.is_empty() {
        let tools = request.tools.iter().map(|tool| {
            json!({
                "name": tool.name,
                "description": tool.description,
                "input_schema": tool.parameters,
            })
        });
        body.insert("tools".to_owned(), tools.collect());
    }
    Value::Object(body)
}

/// The conversation as the API wants it: user and assistant messages, each a list of blocks.
///
/// Messages that follow each other with the same role become one. That puts the results of
/// all tool calls of one answer into one user message, where the API wants them, and a prompt
/// that follows tool results (after the limit of turns was reached) behind them in that same
/// message.
fn wire_messages(messages: &[Message]) -> Vec<Value> {
    let mut wire: Vec<(&str, Vec<Value>)> = Vec::new();
    for message in messages {
        let (role, blocks) = match message {
            Message::User { text } => ("user", vec![json!({"type": "text", "text": text})]),
            Message::Tool { id, content } => (
                "user",
                vec![json!({"type": "tool_result", "tool_use_id": id, "content": content})],
            ),
            Message::Assistant(response) => ("assistant", assistant_blocks(response)),
        };
        match wire.last_mut() {
            Some((last, content)) if *last == role => content.extend(blocks),
            _ => wire.push((role, blocks)),
        }
    }
    wire.into_iter()
        .map(|(role, content)| json!({"role": role, "content": content}))
        .collect()
}

/// An earlier answer of the model, as it goes back to the API.
fn assistant_blocks(response: &ChatResponse) -> Vec<Value> {
    // As it came, thinking and all: nothing else passes the API's check of the signatures.
    if let Some(Value::Array(blocks)) = &response.verbatim {
        return blocks.clone();
    }
    // An answer that did not come from this API, such as one of a recording that a test
    // plays before it asks a real model.
    let mut blocks = Vec::new();
    match &response.text {
        Some(text) if !text.trim().is_empty() => {
            blocks.push(json!({"type": "text", "text": text}));
        }
        // The API refuses an empty message and an empty text.
        _ if response.tool_calls.is_empty() => {
            blocks.push(json!({"type": "text", "text": "(no text)"}));
        }
        _ => {}
    }
    blocks.extend(response.tool_calls.iter().map(|call| {
        json!({
            "type": "tool_use",
            "id": call.id,
            "name": call.name,
            "input": call.arguments_as_object(),
        })
    }));
    blocks
}

/// A response body, as far as it is read.
#[derive(Deserialize)]
struct Answer {
    content: Vec<Value>,
    #[serde(default)]
    stop_reason: Option<String>,
    #[serde(default)]
    stop_details: Option<Value>,
}

/// Reads a response body. The error says what is wrong with it, for a person.
fn parse(text: &str) -> Result<ChatResponse, String> {
    let answer: Answer =
        serde_json::from_str(text).map_err(|error| format!("not with a message ({error})"))?;
    match answer.stop_reason.as_deref() {
        // The model finished, or asks for tools.
        Some("end_turn" | "tool_use" | "stop_sequence") => {}
        // A message cut off at the limit may end in the middle of a sentence or of a tool
        // call. Acting on half an answer is worse than stopping.
        Some("max_tokens" | "model_context_window_exceeded") => {
            return Err(
                "the message was cut off: the model ran out of tokens or context".to_owned(),
            );
        }
        // The model's safeguards declined the request. What content there is, is partial.
        Some("refusal") => {
            let category = answer
                .stop_details
                .as_ref()
                .and_then(|details| details["category"].as_str());
            return Err(match category {
                Some(category) => format!("the model declined to answer (category: {category})"),
                None => "the model declined to answer".to_owned(),
            });
        }
        other => {
            return Err(format!(
                "the message ended in a way this harness does not know ({})",
                other.unwrap_or("no stop reason")
            ));
        }
    }

    let mut texts = Vec::new();
    let mut tool_calls = Vec::new();
    for block in &answer.content {
        match block["type"].as_str() {
            Some("text") => {
                let text = block["text"].as_str().unwrap_or_default();
                if !text.trim().is_empty() {
                    texts.push(text);
                }
            }
            Some("tool_use") => tool_calls.push(ToolRequest {
                id: block["id"].as_str().unwrap_or_default().to_owned(),
                name: block["name"]
                    .as_str()
                    .ok_or("with a tool call that names no tool")?
                    .to_owned(),
                arguments: block["input"].clone(),
            }),
            // Thinking, and whatever kind of block the API adds later: kept in `verbatim`
            // and sent back, not acted on.
            _ => {}
        }
    }
    Ok(ChatResponse {
        text: (!texts.is_empty()).then(|| texts.join("\n")),
        tool_calls,
        verbatim: Some(Value::Array(answer.content)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ToolDefinition, http::testing::serve_once};

    /// An answer as the API gives it: thinking, a sentence, and a request for a tool.
    fn answered() -> Value {
        json!([
            {"type": "thinking", "thinking": "", "signature": "c2lnbmVk"},
            {"type": "text", "text": "I will read it."},
            {"type": "tool_use", "id": "toolu_1", "name": "read_file", "input": {"path": "a.txt"}},
        ])
    }

    fn conversation() -> ChatRequest {
        ChatRequest {
            system: "Be brief.".to_owned(),
            messages: vec![
                Message::User {
                    text: "What is in a.txt and b.txt?".to_owned(),
                },
                Message::Assistant(ChatResponse {
                    text: Some("I will read it.".to_owned()),
                    tool_calls: vec![ToolRequest {
                        id: "toolu_1".to_owned(),
                        name: "read_file".to_owned(),
                        arguments: json!({"path": "a.txt"}),
                    }],
                    verbatim: Some(answered()),
                }),
                Message::Tool {
                    id: "toolu_1".to_owned(),
                    content: "exit code 0\nhello".to_owned(),
                },
            ],
            tools: vec![ToolDefinition {
                name: "read_file".to_owned(),
                description: "Reads a file.".to_owned(),
                parameters: json!({"type": "object"}),
            }],
        }
    }

    #[test]
    fn a_conversation_becomes_the_messages_of_the_api() {
        let body = body("claude-opus-5-5", &conversation());

        let expected = json!({
            "model": "claude-opus-5-5",
            "max_tokens": 16000,
            "system": "Be brief.",
            "cache_control": {"type": "ephemeral"},
            "messages": [
                {"role": "user", "content": [
                    {"type": "text", "text": "What is in a.txt and b.txt?"},
                ]},
                // The earlier answer exactly as it came, the thinking included.
                {"role": "assistant", "content": answered()},
                {"role": "user", "content": [
                    {"type": "tool_result", "tool_use_id": "toolu_1", "content": "exit code 0\nhello"},
                ]},
            ],
            "tools": [{
                "name": "read_file",
                "description": "Reads a file.",
                "input_schema": {"type": "object"},
            }],
        });
        assert_eq!(body, expected);
    }

    #[test]
    fn nothing_the_api_no_longer_takes_is_sent() {
        let body = body("claude-opus-5-5", &conversation());

        for removed in ["temperature", "top_p", "top_k", "stream"] {
            assert_eq!(body.get(removed), None, "{removed}");
        }
        // No tools, no key for them: the API refuses an empty list as it refuses none.
        let request = ChatRequest {
            tools: Vec::new(),
            ..conversation()
        };
        assert_eq!(super::body("claude-opus-5-5", &request).get("tools"), None);
    }

    #[test]
    fn messages_of_one_role_in_a_row_become_one() {
        let call = |id: &str| ToolRequest {
            id: id.to_owned(),
            name: "read_file".to_owned(),
            arguments: json!({"path": id}),
        };
        let result = |id: &str| Message::Tool {
            id: id.to_owned(),
            content: format!("content of {id}"),
        };
        let messages = [
            Message::User {
                text: "Read both.".to_owned(),
            },
            // No `verbatim`: an answer that did not come from the API is put together.
            Message::Assistant(ChatResponse {
                tool_calls: vec![call("a"), call("b")],
                ..ChatResponse::default()
            }),
            result("a"),
            result("b"),
            // The limit of turns ended the task here, and the user asks again.
            Message::User {
                text: "And now?".to_owned(),
            },
        ];

        let wire = wire_messages(&messages);

        let expected = json!([
            {"role": "user", "content": [{"type": "text", "text": "Read both."}]},
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": "a", "name": "read_file", "input": {"path": "a"}},
                {"type": "tool_use", "id": "b", "name": "read_file", "input": {"path": "b"}},
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "a", "content": "content of a"},
                {"type": "tool_result", "tool_use_id": "b", "content": "content of b"},
                {"type": "text", "text": "And now?"},
            ]},
        ]);
        assert_eq!(Value::Array(wire), expected);
    }

    #[test]
    fn an_answer_from_elsewhere_goes_back_in_a_form_the_api_takes() {
        // Arguments that were no object, and an answer with nothing in it.
        let bad = ChatResponse {
            tool_calls: vec![ToolRequest {
                id: "c1".to_owned(),
                name: "run_shell".to_owned(),
                arguments: json!("ls -la"),
            }],
            ..ChatResponse::default()
        };
        let empty = ChatResponse::default();

        assert_eq!(
            assistant_blocks(&bad),
            [json!({"type": "tool_use", "id": "c1", "name": "run_shell",
                    "input": {"invalid_arguments": "ls -la"}})]
        );
        assert_eq!(
            assistant_blocks(&empty),
            [json!({"type": "text", "text": "(no text)"})]
        );
    }

    #[test]
    fn an_answer_is_read_and_kept_as_it_came() {
        let text = json!({
            "id": "msg_1", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
            "content": answered(), "stop_reason": "tool_use", "stop_details": null,
            "usage": {"input_tokens": 10, "output_tokens": 20},
        })
        .to_string();

        let response = parse(&text).unwrap();

        assert_eq!(response.text.as_deref(), Some("I will read it."));
        assert_eq!(
            response.tool_calls,
            [ToolRequest {
                id: "toolu_1".to_owned(),
                name: "read_file".to_owned(),
                arguments: json!({"path": "a.txt"}),
            }]
        );
        assert_eq!(response.verbatim, Some(answered()));
    }

    #[test]
    fn plain_text_is_read_as_text() {
        let text = r#"{"content": [{"type": "text", "text": "It says hello."}],
                       "stop_reason": "end_turn"}"#;

        let response = parse(text).unwrap();

        assert_eq!(response.text.as_deref(), Some("It says hello."));
        assert_eq!(response.tool_calls, []);
    }

    #[test]
    fn a_message_that_did_not_end_the_ordinary_way_is_not_acted_on() {
        let ended = |reason: &str, details: Value| {
            let text = json!({
                "content": [{"type": "tool_use", "id": "t", "name": "run_shell", "input": {}}],
                "stop_reason": reason,
                "stop_details": details,
            });
            parse(&text.to_string()).unwrap_err()
        };

        assert!(ended("max_tokens", Value::Null).contains("cut off"));
        assert_eq!(
            ended("refusal", json!({"type": "refusal", "category": "cyber"})),
            "the model declined to answer (category: cyber)"
        );
        assert_eq!(
            ended("refusal", json!({"type": "refusal", "category": null})),
            "the model declined to answer"
        );
        assert!(ended("pause_turn", Value::Null).contains("pause_turn"));
    }

    #[test]
    fn a_body_that_is_no_message_is_refused() {
        assert!(parse("<html>").unwrap_err().contains("not with a message"));
        assert!(
            parse(r#"{"type": "error"}"#)
                .unwrap_err()
                .contains("content")
        );
    }

    fn provider(base_url: &str) -> AnthropicProvider {
        let key = "sk-test-1234".to_owned();
        AnthropicProvider::new(base_url, "claude-opus-5-5", key, Duration::from_secs(10)).unwrap()
    }

    #[tokio::test]
    async fn a_request_goes_to_the_messages_endpoint_with_the_key_and_the_version() {
        let answer = r#"{"content": [{"type": "text", "text": "It says hello."}],
                         "stop_reason": "end_turn"}"#;
        let (base_url, server) = serve_once("200 OK", answer).await;

        let response = provider(&base_url).complete(&conversation()).await.unwrap();

        assert_eq!(response.text.as_deref(), Some("It says hello."));
        let received = server.await.unwrap().to_lowercase();
        assert!(
            received.starts_with("post /v1/messages http/1.1\r\n"),
            "{received}"
        );
        assert!(
            received.contains("\r\nx-api-key: sk-test-1234\r\n"),
            "{received}"
        );
        assert!(
            received.contains("\r\nanthropic-version: 2026-10-21\r\n"),
            "{received}"
        );
        assert!(!received.contains("authorization:"), "{received}");
        assert!(
            received.contains(r#""model":"claude-opus-5-5""#),
            "{received}"
        );
    }

    #[tokio::test]
    async fn a_refusal_by_the_api_is_an_error_that_does_not_show_the_key() {
        let body = r#"{"type": "error", "error": {"type": "authentication_error",
                       "message": "invalid x-api-key"}, "request_id": "req_1"}"#;
        let (base_url, server) = serve_once("401 Unauthorized", body).await;

        let error = provider(&base_url)
            .complete(&conversation())
            .await
            .unwrap_err();

        server.await.unwrap();
        let shown = format!("{error} {error:?} {:?}", provider(&base_url));
        assert!(shown.contains("/v1/messages answered 401"), "{shown}");
        assert!(shown.contains("invalid x-api-key"), "{shown}");
        assert!(!shown.contains("sk-test-1234"), "{shown}");
    }

    #[tokio::test]
    async fn the_models_a_key_may_use_are_asked_for() {
        let body = r#"{"data": [{"id": "claude-opus-5-5", "type": "model"},
                                {"id": "claude-haiku-5-5", "type": "model"}], "has_more": false}"#;
        let (base_url, server) = serve_once("200 OK", body).await;

        let models = provider(&base_url).models().await.unwrap();

        assert_eq!(models, ["claude-opus-5-5", "claude-haiku-5-5"]);
        let received = server.await.unwrap().to_lowercase();
        assert!(
            received.starts_with("get /v1/models?limit=1000 http/1.1\r\n"),
            "{received}"
        );
        assert!(
            received.contains("\r\nx-api-key: sk-test-1234\r\n"),
            "{received}"
        );
    }
}
