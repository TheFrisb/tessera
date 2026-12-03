//! A model provider for every server that speaks the OpenAI chat completions protocol.
//!
//! That is `llama-server` and Ollama on this machine, and OpenRouter and most hosted services
//! elsewhere. One request is one `POST <base URL>/chat/completions` with the whole conversation
//! and the tools on offer; the answer is one assistant message. Which server answers is a matter
//! of three settings: the base URL, the model's name and, for a hosted service, an API key.
//!
//! The protocol is small enough to write by hand, and writing it by hand keeps the harness in
//! charge of exactly what goes to the model and what comes back:
//!
//! ```text
//! request:  {"model": ..., "stream": false,
//!            "messages": [{"role": "system" | "user" | "assistant" | "tool", ...}],
//!            "tools": [{"type": "function", "function": {name, description, parameters}}]}
//! response: {"choices": [{"finish_reason": ...,
//!                         "message": {"content": ..., "tool_calls": [
//!                             {"id": ..., "function": {"name": ..., "arguments": "<JSON as text>"}}]}}]}
//! ```
//!
//! The answer is not streamed: the harness waits for the whole message.

use std::{error::Error, fmt, time::Duration};

use async_trait::async_trait;
use reqwest::header::CONTENT_TYPE;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::{AgentError, ChatRequest, ChatResponse, Message, ModelProvider, ToolRequest};

/// How much of a server's error text is passed on.
const ERROR_TEXT_LIMIT: usize = 500;

/// Asks an OpenAI-compatible server for the model's next message.
pub struct OpenAiCompatProvider {
    client: reqwest::Client,
    url: String,
    models_url: String,
    model: String,
    api_key: Option<String>,
}

impl fmt::Debug for OpenAiCompatProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Written by hand so that the key cannot end up in a log.
        f.debug_struct("OpenAiCompatProvider")
            .field("url", &self.url)
            .field("model", &self.model)
            .field("api_key", &self.api_key.as_ref().map(|_| "(set)"))
            .finish_non_exhaustive()
    }
}

impl OpenAiCompatProvider {
    /// A provider for the server at `base_url`, which is the address up to and including the
    /// version, as in `http://127.0.0.1:8080/v1`.
    ///
    /// `timeout` is how long one answer may take, from sending the request to the last byte of
    /// the response. A local model on a small card needs minutes for a long answer.
    ///
    /// # Errors
    ///
    /// Fails if the HTTP client cannot be set up.
    pub fn new(
        base_url: &str,
        model: &str,
        api_key: Option<String>,
        timeout: Duration,
    ) -> Result<Self, AgentError> {
        let client = reqwest::Client::builder()
            .timeout(timeout)
            .build()
            .map_err(|error| {
                AgentError::Model(format!("no HTTP client: {}", with_causes(&error)))
            })?;
        let base_url = base_url.trim_end_matches('/');
        Ok(Self {
            client,
            url: format!("{base_url}/chat/completions"),
            models_url: format!("{base_url}/models"),
            model: model.to_owned(),
            api_key,
        })
    }

    /// Asks the server which models it offers (`GET <base URL>/models`) and returns their
    /// names. Costs nothing and starts no model, so it serves as the question "is a server
    /// there, and does it take this key".
    ///
    /// # Errors
    ///
    /// Fails if the server cannot be reached, refuses the request, or answers with something
    /// that is not a list of models.
    pub async fn models(&self) -> Result<Vec<String>, AgentError> {
        let url = &self.models_url;
        let text = self.send(self.client.get(url), url).await?;
        let listed: Models = serde_json::from_str(&text).map_err(|error| {
            AgentError::Model(format!(
                "{url} answered, but not with a list of models: {error}"
            ))
        })?;
        Ok(listed.data.into_iter().map(|model| model.id).collect())
    }

    /// Sends a request, with the key if there is one, and returns the body of a successful
    /// answer.
    async fn send(
        &self,
        request: reqwest::RequestBuilder,
        url: &str,
    ) -> Result<String, AgentError> {
        let request = match &self.api_key {
            Some(key) => request.bearer_auth(key),
            None => request,
        };
        let failed = |what: &str, error: &reqwest::Error| {
            AgentError::Model(format!("{what} {url}: {}", with_causes(error)))
        };
        let response = request
            .send()
            .await
            .map_err(|error| failed("no answer from", &error))?;
        let status = response.status();
        let text = response
            .text()
            .await
            .map_err(|error| failed("the answer broke off from", &error))?;
        if !status.is_success() {
            return Err(AgentError::Model(format!(
                "{url} answered {status}: {}",
                error_text(&text)
            )));
        }
        Ok(text)
    }
}

/// The answer to `GET /models`, as far as it is read.
#[derive(Deserialize)]
struct Models {
    data: Vec<ListedModel>,
}

#[derive(Deserialize)]
struct ListedModel {
    id: String,
}

#[async_trait]
impl ModelProvider for OpenAiCompatProvider {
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
    let mut messages = vec![json!({"role": "system", "content": request.system})];
    messages.extend(request.messages.iter().map(wire_message));
    let mut body = Map::new();
    body.insert("model".to_owned(), json!(model));
    body.insert("stream".to_owned(), json!(false));
    body.insert("messages".to_owned(), Value::Array(messages));
    // Some servers reject an empty list of tools.
    if !request.tools.is_empty() {
        let tools = request.tools.iter().map(|tool| {
            json!({
                "type": "function",
                "function": {
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": tool.parameters,
                },
            })
        });
        body.insert("tools".to_owned(), tools.collect());
    }
    Value::Object(body)
}

fn wire_message(message: &Message) -> Value {
    match message {
        Message::User { text } => json!({"role": "user", "content": text}),
        Message::Tool { id, content } => {
            json!({"role": "tool", "tool_call_id": id, "content": content})
        }
        Message::Assistant(response) if response.tool_calls.is_empty() => {
            json!({"role": "assistant", "content": response.text.as_deref().unwrap_or_default()})
        }
        Message::Assistant(response) => {
            let calls: Vec<Value> = response.tool_calls.iter().map(wire_call).collect();
            // `content` is null, not left out, when the model only asked for tools.
            json!({"role": "assistant", "content": response.text, "tool_calls": calls})
        }
    }
}

fn wire_call(call: &ToolRequest) -> Value {
    // The protocol carries arguments as JSON written out as text. Arguments that were not JSON
    // when the model sent them were kept as that text, and go back the way they came.
    let arguments = match &call.arguments {
        Value::String(raw) => raw.clone(),
        arguments => arguments.to_string(),
    };
    json!({
        "id": call.id,
        "type": "function",
        "function": {"name": call.name, "arguments": arguments},
    })
}

#[derive(Deserialize)]
struct Completion {
    #[serde(default)]
    choices: Vec<Choice>,
}

#[derive(Deserialize)]
struct Choice {
    message: WireMessage,
    #[serde(default)]
    finish_reason: Option<String>,
}

#[derive(Deserialize)]
struct WireMessage {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    tool_calls: Option<Vec<WireCall>>,
}

#[derive(Deserialize)]
struct WireCall {
    #[serde(default)]
    id: String,
    function: WireFunction,
}

#[derive(Deserialize)]
struct WireFunction {
    name: String,
    #[serde(default)]
    arguments: Value,
}

/// Reads a response body. The error says what is wrong with it, for a person.
fn parse(text: &str) -> Result<ChatResponse, String> {
    let completion: Completion = serde_json::from_str(text)
        .map_err(|error| format!("not with a chat completion ({error})"))?;
    let choice = completion
        .choices
        .into_iter()
        .next()
        .ok_or("with no message")?;
    // A message cut off at the limit may end in the middle of a sentence or of a tool call.
    // Acting on half an answer is worse than stopping.
    if choice.finish_reason.as_deref() == Some("length") {
        return Err("the message was cut off: the model ran out of tokens or context".to_owned());
    }
    let tool_calls = choice.message.tool_calls.unwrap_or_default();
    Ok(ChatResponse {
        // Servers send an empty text, not none, next to tool calls.
        text: choice
            .message
            .content
            .filter(|text| !text.trim().is_empty()),
        tool_calls: tool_calls
            .into_iter()
            .map(|call| ToolRequest {
                id: call.id,
                name: call.function.name,
                arguments: arguments(call.function.arguments),
            })
            .collect(),
    })
}

/// A tool call's arguments as the JSON they describe.
///
/// A model can write anything here. What is not JSON stays text: the tool then refuses it and
/// the model is told, which is better than ending the run over one bad call.
fn arguments(sent: Value) -> Value {
    match sent {
        Value::String(raw) if raw.trim().is_empty() => json!({}),
        Value::String(raw) => serde_json::from_str(&raw).unwrap_or(Value::String(raw)),
        Value::Null => json!({}),
        // Not what the protocol says, but some servers send the arguments as they are.
        other => other,
    }
}

/// What a server said went wrong: the message of an OpenAI-style error body, or else the start
/// of whatever it sent.
fn error_text(body: &str) -> String {
    let parsed: Option<Value> = serde_json::from_str(body).ok();
    let message = parsed
        .as_ref()
        .and_then(|body| body["error"]["message"].as_str().or(body["error"].as_str()))
        .unwrap_or(body)
        .trim();
    if message.is_empty() {
        return "(no explanation)".to_owned();
    }
    let mut cut = message.len().min(ERROR_TEXT_LIMIT);
    while !message.is_char_boundary(cut) {
        cut -= 1;
    }
    message[..cut].to_owned()
}

/// An error and what caused it, in one line. The HTTP client's own message stops at "error
/// sending request"; the reason, such as a refused connection, is further down.
fn with_causes(error: &dyn Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        text.push_str(": ");
        text.push_str(&error.to_string());
        cause = error.source();
    }
    text
}

#[cfg(test)]
mod tests {
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::TcpListener,
        task::JoinHandle,
    };

    use super::*;
    use crate::ToolDefinition;

    fn conversation() -> ChatRequest {
        ChatRequest {
            system: "Be brief.".to_owned(),
            messages: vec![
                Message::User {
                    text: "What is in a.txt?".to_owned(),
                },
                Message::Assistant(ChatResponse {
                    text: None,
                    tool_calls: vec![ToolRequest {
                        id: "c1".to_owned(),
                        name: "read_file".to_owned(),
                        arguments: json!({"path": "a.txt"}),
                    }],
                }),
                Message::Tool {
                    id: "c1".to_owned(),
                    content: "exit code 0\nhello".to_owned(),
                },
                Message::Assistant(ChatResponse {
                    text: Some("It says hello.".to_owned()),
                    tool_calls: Vec::new(),
                }),
            ],
            tools: vec![ToolDefinition {
                name: "read_file".to_owned(),
                description: "Reads a file.".to_owned(),
                parameters: json!({"type": "object"}),
            }],
        }
    }

    #[test]
    fn a_conversation_becomes_the_messages_of_the_protocol() {
        let body = body("qwen", &conversation());

        let expected = json!({
            "model": "qwen",
            "stream": false,
            "messages": [
                {"role": "system", "content": "Be brief."},
                {"role": "user", "content": "What is in a.txt?"},
                {"role": "assistant", "content": null, "tool_calls": [{
                    "id": "c1",
                    "type": "function",
                    "function": {"name": "read_file", "arguments": "{\"path\":\"a.txt\"}"},
                }]},
                {"role": "tool", "tool_call_id": "c1", "content": "exit code 0\nhello"},
                {"role": "assistant", "content": "It says hello."},
            ],
            "tools": [{
                "type": "function",
                "function": {
                    "name": "read_file",
                    "description": "Reads a file.",
                    "parameters": {"type": "object"},
                },
            }],
        });
        assert_eq!(body, expected);
    }

    #[test]
    fn no_tools_means_no_tools_key() {
        let request = ChatRequest {
            tools: Vec::new(),
            ..conversation()
        };
        assert_eq!(body("qwen", &request).get("tools"), None);
    }

    #[test]
    fn a_tool_call_is_read_with_its_arguments_as_json() {
        // The shape `llama-server` answers with, shortened.
        let text = r#"{"choices": [{"finish_reason": "tool_calls", "index": 0, "message": {
            "role": "assistant", "content": "", "reasoning_content": "I should read it.",
            "tool_calls": [{"type": "function", "id": "6uGw",
                "function": {"name": "read_file", "arguments": "{\"path\":\"notes.txt\"}"}}]}}],
            "usage": {"completion_tokens": 56}}"#;

        let response = parse(text).unwrap();

        let expected = ToolRequest {
            id: "6uGw".to_owned(),
            name: "read_file".to_owned(),
            arguments: json!({"path": "notes.txt"}),
        };
        assert_eq!(
            response,
            ChatResponse {
                text: None,
                tool_calls: vec![expected]
            }
        );
    }

    #[test]
    fn plain_text_is_read_as_text() {
        let text = r#"{"choices": [{"finish_reason": "stop",
            "message": {"role": "assistant", "content": "Two notes.", "tool_calls": null}}]}"#;
        let response = parse(text).unwrap();
        assert_eq!(response.text.as_deref(), Some("Two notes."));
        assert_eq!(response.tool_calls, []);
    }

    #[test]
    fn arguments_that_are_not_json_stay_text_and_go_back_as_they_came() {
        let text = r#"{"choices": [{"message": {"content": null, "tool_calls": [
            {"id": "a", "function": {"name": "read_file", "arguments": "{\"path\": "}},
            {"id": "b", "function": {"name": "run_shell", "arguments": ""}},
            {"id": "c", "function": {"name": "run_shell", "arguments": {"command": "ls"}}}]}}]}"#;

        let response = parse(text).unwrap();

        let read: Vec<&Value> = response
            .tool_calls
            .iter()
            .map(|call| &call.arguments)
            .collect();
        assert_eq!(
            read,
            [&json!("{\"path\": "), &json!({}), &json!({"command": "ls"})]
        );
        let sent_back = wire_call(&response.tool_calls[0]);
        assert_eq!(sent_back["function"]["arguments"], json!("{\"path\": "));
    }

    #[test]
    fn a_message_that_was_cut_off_is_not_acted_on() {
        let text = r#"{"choices": [{"finish_reason": "length",
            "message": {"content": "I will now delete"}}]}"#;
        assert!(parse(text).unwrap_err().contains("cut off"));
    }

    #[test]
    fn a_body_that_is_no_completion_is_refused() {
        assert!(parse("<html>").unwrap_err().contains("chat completion"));
        assert_eq!(parse(r#"{"choices": []}"#).unwrap_err(), "with no message");
    }

    #[test]
    fn a_servers_error_is_reduced_to_its_message() {
        let openai = r#"{"error": {"code": 400, "message": "Expected 'messages' to be an array"}}"#;
        assert_eq!(error_text(openai), "Expected 'messages' to be an array");
        assert_eq!(
            error_text(r#"{"error": "model not found"}"#),
            "model not found"
        );
        assert_eq!(error_text("  Bad Gateway\n"), "Bad Gateway");
        assert_eq!(error_text(""), "(no explanation)");
        assert_eq!(error_text(&"é".repeat(400)).len(), ERROR_TEXT_LIMIT);
    }

    /// A server on this machine that answers one request with `status` and `body` and hands
    /// back what it was sent.
    async fn serve_once(status: &'static str, body: &'static str) -> (String, JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut received = Vec::new();
            // The request is complete when the body announced in its head has arrived.
            loop {
                let mut chunk = [0; 4096];
                let count = stream.read(&mut chunk).await.unwrap();
                received.extend_from_slice(&chunk[..count]);
                let text = String::from_utf8_lossy(&received);
                if let Some((head, sent)) = text.split_once("\r\n\r\n") {
                    let length = head.lines().find_map(|line| {
                        line.to_lowercase()
                            .strip_prefix("content-length: ")?
                            .parse()
                            .ok()
                    });
                    if count == 0 || sent.len() >= length.unwrap_or(0) {
                        break;
                    }
                }
            }
            let response = format!(
                "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: \
                 {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
            String::from_utf8(received).unwrap()
        });
        (format!("http://{address}/v1/"), server)
    }

    fn provider(base_url: &str, key: Option<&str>) -> OpenAiCompatProvider {
        let key = key.map(str::to_owned);
        OpenAiCompatProvider::new(base_url, "qwen", key, Duration::from_secs(10)).unwrap()
    }

    #[tokio::test]
    async fn a_request_goes_to_the_completions_endpoint_with_the_key() {
        let answer = r#"{"choices": [{"message": {"content": "Hello."}}]}"#;
        let (base_url, server) = serve_once("200 OK", answer).await;

        let response = provider(&base_url, Some("sk-test"))
            .complete(&conversation())
            .await
            .unwrap();

        assert_eq!(response.text.as_deref(), Some("Hello."));
        let received = server.await.unwrap().to_lowercase();
        assert!(
            received.starts_with("post /v1/chat/completions http/1.1\r\n"),
            "{received}"
        );
        assert!(
            received.contains("\r\nauthorization: bearer sk-test\r\n"),
            "{received}"
        );
        assert!(
            received.contains("\r\ncontent-type: application/json\r\n"),
            "{received}"
        );
        assert!(received.contains(r#""model":"qwen""#), "{received}");
    }

    #[tokio::test]
    async fn without_a_key_no_authorization_is_sent() {
        let answer = r#"{"choices": [{"message": {"content": "Hello."}}]}"#;
        let (base_url, server) = serve_once("200 OK", answer).await;

        provider(&base_url, None)
            .complete(&conversation())
            .await
            .unwrap();

        assert!(
            !server
                .await
                .unwrap()
                .to_lowercase()
                .contains("authorization")
        );
    }

    #[tokio::test]
    async fn a_refusal_by_the_server_is_an_error_that_does_not_show_the_key() {
        let answer = r#"{"error": {"message": "No auth credentials found", "code": 401}}"#;
        let (base_url, server) = serve_once("401 Unauthorized", answer).await;
        let provider = provider(&base_url, Some("sk-secret"));

        let error = provider.complete(&conversation()).await.unwrap_err();

        server.await.unwrap();
        let shown = format!("{error} {error:?} {provider:?}");
        assert!(
            shown.contains("answered 401 Unauthorized: No auth credentials found"),
            "{shown}"
        );
        assert!(!shown.contains("sk-secret"), "{shown}");
    }

    #[tokio::test]
    async fn the_models_a_server_offers_are_asked_for_with_the_key() {
        let answer =
            r#"{"object": "list", "data": [{"id": "qwen", "owned_by": "me"}, {"id": "other"}]}"#;
        let (base_url, server) = serve_once("200 OK", answer).await;

        let models = provider(&base_url, Some("sk-test")).models().await.unwrap();

        assert_eq!(models, ["qwen", "other"]);
        let received = server.await.unwrap().to_lowercase();
        assert!(
            received.starts_with("get /v1/models http/1.1\r\n"),
            "{received}"
        );
        assert!(
            received.contains("\r\nauthorization: bearer sk-test\r\n"),
            "{received}"
        );
    }

    #[tokio::test]
    async fn an_answer_that_is_no_list_of_models_is_an_error() {
        let (base_url, server) = serve_once("200 OK", r#"{"status": "ok"}"#).await;
        let error = provider(&base_url, None).models().await.unwrap_err();
        server.await.unwrap();
        let shown = error.to_string();
        assert!(
            shown.contains("/v1/models answered, but not with a list of models"),
            "{shown}"
        );
    }

    #[tokio::test]
    async fn a_server_that_is_not_there_is_named_with_the_reason() {
        // Bound and dropped: the port exists and nothing listens on it.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);

        let error = provider(&format!("http://{address}/v1"), None)
            .complete(&conversation())
            .await
            .unwrap_err();

        let shown = error.to_string();
        assert!(
            shown.contains(&format!(
                "no answer from http://{address}/v1/chat/completions"
            )),
            "{shown}"
        );
        assert!(shown.to_lowercase().contains("refused"), "{shown}");
    }
}
