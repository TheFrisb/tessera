//! A model provider that plays back recorded responses.
//!
//! This is what makes a run repeatable. A live model answers differently every time; a recording
//! does not, so every test and every measurement that involves the agent loop runs against one.
//! A recording is a text file with one [`ChatResponse`] per line, as JSON. It can come from a
//! recorded session or be written by hand:
//!
//! ```text
//! {"text": "I will look.", "tool_calls": [{"name": "read_file", "arguments": {"path": "a.txt"}}]}
//! {"text": "The file says hello."}
//! ```

use std::{
    collections::{BTreeMap, VecDeque},
    fs,
    path::Path,
    sync::{Mutex, PoisonError},
};

use async_trait::async_trait;

use crate::{AgentError, ChatRequest, ChatResponse, ModelProvider};

/// Answers each request with the next recorded response, whatever the request says.
#[derive(Debug)]
pub struct ReplayProvider {
    recorded: usize,
    remaining: Mutex<VecDeque<ChatResponse>>,
}

impl ReplayProvider {
    /// A provider that plays back `responses` in order.
    pub fn new(responses: Vec<ChatResponse>) -> Self {
        Self {
            recorded: responses.len(),
            remaining: Mutex::new(responses.into()),
        }
    }

    /// Reads a recording. Empty lines are skipped.
    ///
    /// # Errors
    ///
    /// Fails if the file cannot be read or a line is not a response.
    pub fn from_file(path: &Path) -> Result<Self, AgentError> {
        let text = fs::read_to_string(path).map_err(|source| AgentError::Read {
            path: path.to_owned(),
            source,
        })?;
        let mut responses = Vec::new();
        for (index, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            responses.push(serde_json::from_str(line).map_err(|source| {
                AgentError::ReplayFormat {
                    path: path.to_owned(),
                    line: index + 1,
                    source,
                }
            })?);
        }
        Ok(Self::new(responses))
    }
}

/// What the tool calls of a recorded run returned: for each call's number, what the model was
/// told about it.
///
/// A recording holds the model's side of a run only, and [`ReplayProvider`] gives the next
/// answer whatever it is asked. So a replay repeats the tool *calls* of a run. Whether it
/// repeats the *run* shows only if the results are compared too, and they are in the
/// `events.jsonl` that lies beside a `recording.jsonl` in a run directory. A recording written
/// by hand has no such neighbour: then there is nothing to compare with, and the answer is
/// `None`.
///
/// # Errors
///
/// Fails if the events are there and cannot be read.
pub fn recorded_results(recording: &Path) -> Result<Option<BTreeMap<u64, String>>, AgentError> {
    let events = recording.with_file_name("events.jsonl");
    if recording
        .file_name()
        .is_none_or(|name| name != "recording.jsonl")
        || !events.exists()
    {
        return Ok(None);
    }
    let text = fs::read_to_string(&events).map_err(|source| AgentError::Read {
        path: events.clone(),
        source,
    })?;
    let mut results = BTreeMap::new();
    for (index, line) in text.lines().enumerate() {
        let event: serde_json::Value =
            serde_json::from_str(line).map_err(|source| AgentError::ReplayFormat {
                path: events.clone(),
                line: index + 1,
                source,
            })?;
        let told = match event["type"].as_str() {
            Some("tool_call_ended") => event["result"].as_str().map(str::to_owned),
            Some("tool_call_refused") => event["reason"].as_str().map(refused),
            _ => None,
        };
        if let (Some(call), Some(told)) = (event["call"].as_u64(), told) {
            results.insert(call, told);
        }
    }
    Ok(Some(results))
}

/// What the model is told about a call that was refused before anything started.
pub(crate) fn refused(reason: &str) -> String {
    format!("Refused before anything was started: {reason}")
}

#[async_trait]
impl ModelProvider for ReplayProvider {
    async fn complete(&self, _request: &ChatRequest) -> Result<ChatResponse, AgentError> {
        self.remaining
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
            .ok_or(AgentError::ReplayExhausted {
                recorded: self.recorded,
            })
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use serde_json::json;

    use super::*;
    use crate::ToolRequest;

    fn request() -> ChatRequest {
        ChatRequest {
            system: String::new(),
            messages: Vec::new(),
            tools: Vec::new(),
        }
    }

    #[tokio::test]
    async fn responses_come_back_in_order_and_then_run_out() {
        let first = ChatResponse {
            text: Some("one".to_owned()),
            tool_calls: Vec::new(),
            ..ChatResponse::default()
        };
        let second = ChatResponse {
            text: Some("two".to_owned()),
            tool_calls: Vec::new(),
            ..ChatResponse::default()
        };
        let provider = ReplayProvider::new(vec![first.clone(), second.clone()]);

        assert_eq!(provider.complete(&request()).await.unwrap(), first);
        assert_eq!(provider.complete(&request()).await.unwrap(), second);
        let error = provider.complete(&request()).await.unwrap_err();
        assert!(matches!(error, AgentError::ReplayExhausted { recorded: 2 }));
    }

    #[tokio::test]
    async fn a_recording_written_by_hand_is_accepted() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        writeln!(
            file,
            r#"{{"tool_calls": [{{"name": "read_file", "arguments": {{"path": "a"}}}}]}}"#
        )
        .unwrap();
        writeln!(file).unwrap();
        writeln!(file, r#"{{"text": "done"}}"#).unwrap();
        let provider = ReplayProvider::from_file(file.path()).unwrap();

        let first = provider.complete(&request()).await.unwrap();

        let expected = ToolRequest {
            id: String::new(),
            name: "read_file".to_owned(),
            arguments: json!({"path": "a"}),
        };
        assert_eq!(
            first,
            ChatResponse {
                text: None,
                tool_calls: vec![expected],
                ..ChatResponse::default()
            }
        );
        assert_eq!(
            provider.complete(&request()).await.unwrap().text.as_deref(),
            Some("done")
        );
    }

    #[test]
    fn a_broken_line_is_reported_with_its_number() {
        let mut file = tempfile::NamedTempFile::new().unwrap();
        writeln!(file, r#"{{"text": "fine"}}"#).unwrap();
        writeln!(file, r#"{{"txet": "misspelt"}}"#).unwrap();

        let error = ReplayProvider::from_file(file.path()).unwrap_err();

        assert!(matches!(error, AgentError::ReplayFormat { line: 2, .. }));
    }
}
