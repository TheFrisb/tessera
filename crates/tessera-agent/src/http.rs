//! What the model providers that talk to a server have in common: one request, one answer,
//! and an error a person can act on.

use std::{error::Error, time::Duration};

use serde::Deserialize;
use serde_json::Value;

use crate::AgentError;

/// How much of a server's error text is passed on.
const ERROR_TEXT_LIMIT: usize = 500;

/// An HTTP client that gives one answer `timeout`, from sending the request to the last byte
/// of the response.
pub(crate) fn client(timeout: Duration) -> Result<reqwest::Client, AgentError> {
    reqwest::Client::builder()
        .timeout(timeout)
        .build()
        .map_err(|error| AgentError::Model(format!("no HTTP client: {}", with_causes(&error))))
}

/// Sends a request to `url` and returns the body of a successful answer.
///
/// The request carries the key, the error never does: it names the address, the status and
/// what the server said.
pub(crate) async fn send(
    request: reqwest::RequestBuilder,
    url: &str,
) -> Result<String, AgentError> {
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

/// The answer to `GET <base URL>/models`, as far as it is read. The OpenAI protocol and the
/// Anthropic API both answer with `{"data": [{"id": ...}]}`.
#[derive(Deserialize)]
pub(crate) struct Models {
    data: Vec<ListedModel>,
}

#[derive(Deserialize)]
struct ListedModel {
    id: String,
}

impl Models {
    /// The names in the body `text` that `url` answered with.
    pub(crate) fn read(text: &str, url: &str) -> Result<Vec<String>, AgentError> {
        let listed: Self = serde_json::from_str(text).map_err(|error| {
            AgentError::Model(format!(
                "{url} answered, but not with a list of models: {error}"
            ))
        })?;
        Ok(listed.data.into_iter().map(|model| model.id).collect())
    }
}

/// What a server said went wrong: the message of an error body (`{"error": {"message": ...}}`,
/// which is the shape of the OpenAI protocol and of the Anthropic API), or else the start of
/// whatever it sent.
pub(crate) fn error_text(body: &str) -> String {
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
pub(crate) fn with_causes(error: &dyn Error) -> String {
    let mut text = error.to_string();
    let mut cause = error.source();
    while let Some(error) = cause {
        text.push_str(": ");
        text.push_str(&error.to_string());
        cause = error.source();
    }
    text
}

/// A stand-in for a server, for the tests of the providers.
#[cfg(test)]
pub(crate) mod testing {
    use tokio::{
        io::{AsyncReadExt as _, AsyncWriteExt as _},
        net::TcpListener,
        task::JoinHandle,
    };

    /// A server on this machine that answers one request with `status` and `body` and hands
    /// back what it was sent.
    pub(crate) async fn serve_once(
        status: &'static str,
        body: &'static str,
    ) -> (String, JoinHandle<String>) {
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
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
