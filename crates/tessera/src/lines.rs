//! The line output of `tessera exec`: one line per event that a person wants to see.

use std::{
    fmt::Display,
    io::{self, Write},
    sync::{Mutex, PoisonError},
};

use tessera_agent::{Event, EventSink, RefusedBy, Stop};

/// Writes events as lines to `W`, which is the standard output in practice.
#[derive(Debug)]
pub(crate) struct LineSink<W> {
    out: Mutex<W>,
}

impl<W> LineSink<W> {
    pub(crate) fn new(out: W) -> Self {
        Self {
            out: Mutex::new(out),
        }
    }
}

impl<W: Write + Send> LineSink<W> {
    /// Writes a line that is not an event.
    ///
    /// One line: what a tool or the model put into the text (the name of a file a tool tried
    /// to open may hold a line break or an escape sequence) must not be able to forge a line
    /// of this output or to move the cursor.
    pub(crate) fn note(&self, label: &str, text: &str) -> io::Result<()> {
        let mut out = self.out.lock().unwrap_or_else(PoisonError::into_inner);
        writeln!(out, "{label:<9} {}", plain(text))?;
        out.flush()
    }
}

impl<W: Write + Send> EventSink for LineSink<W> {
    fn emit(&self, event: &Event) -> io::Result<()> {
        match line(event) {
            Some((label, text)) => self.note(&label, &text),
            None => Ok(()),
        }
    }
}

/// The label and text for an event, or `None` for events that only the log needs.
fn line(event: &Event) -> Option<(String, String)> {
    let line = match event {
        Event::CapabilityMinted(capability) => (
            "grant".to_owned(),
            format!(
                "#{} {} {}",
                capability.id, capability.resource, capability.rights
            ),
        ),
        Event::Prompt { text } => ("prompt".to_owned(), one_line(text)),
        Event::ModelResponded {
            turn,
            text,
            tool_calls,
            ..
        } => {
            let said = text
                .as_deref()
                .map_or_else(|| "(no text)".to_owned(), one_line);
            (
                "model".to_owned(),
                format!(
                    "turn {turn}, {}: {said}",
                    counted(tool_calls.len(), "tool call")
                ),
            )
        }
        Event::ToolCallStarted {
            call,
            tool,
            summary,
            ..
        } => (
            format!("call {call}"),
            format!("{tool}: {}", one_line(summary)),
        ),
        Event::ToolCallRefused {
            call,
            tool,
            by,
            reason,
            ..
        } => {
            let by = match by {
                RefusedBy::Harness => "harness",
                RefusedBy::Guard => "guard",
            };
            (
                format!("call {call}"),
                format!("{tool}: refused by the {by}: {}", one_line(reason)),
            )
        }
        Event::Kernel(record) => {
            let call = record
                .call
                .map_or_else(|| "?".to_owned(), |call| call.to_string());
            let verdict = record.verdict.to_uppercase();
            (
                "kernel".to_owned(),
                format!(
                    "call {call}: {verdict} {} by {}",
                    record.attempt(),
                    record.comm
                ),
            )
        }
        Event::KernelReportsLost { count } => (
            "kernel".to_owned(),
            format!(
                "{} lost: the event buffer was full",
                counted(*count, "report")
            ),
        ),
        Event::ToolCallEnded {
            call,
            duration_ms,
            result,
            ..
        } => (
            format!("result {call}"),
            format!("{} ({duration_ms} ms)", one_line(result)),
        ),
        Event::Finished { stop, turns, text } => {
            let how = match stop {
                Stop::Completed => "completed",
                Stop::MaxTurns => "stopped at the turn limit",
            };
            let said = text
                .as_deref()
                .map_or_else(String::new, |text| format!(": {}", one_line(text)));
            (
                "done".to_owned(),
                format!("{how} after {}{said}", counted(*turns, "turn")),
            )
        }
        Event::Aborted { reason } => ("stopped".to_owned(), one_line(reason)),
        Event::ToolCallStopped { call, capability } => (
            "stopped".to_owned(),
            format!("call {call}: it held what capability #{capability} gave it"),
        ),
        Event::ControlRejected { reason } => ("not done".to_owned(), one_line(reason)),
        Event::ReplayDiverged { call, recorded, .. } => (
            "diverged".to_owned(),
            match recorded {
                Some(_) => format!(
                    "at call {call}: it returned something else than in the recorded run \
                     (events.jsonl has both)"
                ),
                None => format!("at call {call}: the recorded run has no such call"),
            },
        ),
        _ => return None,
    };
    Some(line)
}

/// `3 tool calls`, `1 tool call`.
fn counted<N: Copy + Display + PartialEq + From<u8>>(count: N, noun: &str) -> String {
    let plural = if count == N::from(1) { "" } else { "s" };
    format!("{count} {noun}{plural}")
}

/// `text` without what a terminal would not print as it is: tabs become spaces, other control
/// characters go. Line breaks are control characters.
pub(crate) fn plain(text: &str) -> String {
    text.replace('\t', "    ")
        .chars()
        .filter(|character| !character.is_control())
        .collect()
}

/// The first line of `text`, with a mark if there is more.
fn one_line(text: &str) -> String {
    let mut lines = text.lines();
    let first = lines.next().unwrap_or_default();
    if lines.next().is_some() {
        format!("{first} [...]")
    } else {
        first.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    /// A writer whose content can be read back after the sink is done with it.
    #[derive(Clone, Default)]
    struct Shared(Arc<Mutex<Vec<u8>>>);

    impl Write for Shared {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A tool chooses the names of the files it tries to open, and they are printed.
    #[test]
    fn what_a_tool_wrote_cannot_forge_a_line_or_move_the_cursor() {
        let out = Shared::default();
        let sink = LineSink::new(out.clone());

        sink.emit(&Event::ToolCallRefused {
            call: 1,
            tool: "read_file".to_owned(),
            arguments: serde_json::Value::Null,
            by: RefusedBy::Guard,
            reason: "x\u{1b}[2Jy\rdone      completed\tok".to_owned(),
        })
        .unwrap();

        let written = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
        assert_eq!(
            written,
            "call 1    read_file: refused by the guard: x[2Jydone      completed    ok\n"
        );
    }

    #[test]
    fn events_become_aligned_lines() {
        let out = Shared::default();
        let sink = LineSink::new(out.clone());

        sink.emit(&Event::Prompt {
            text: "Read the notes.\nThen stop.".to_owned(),
        })
        .unwrap();
        sink.emit(&Event::ModelRequested {
            turn: 1,
            messages: 1,
        })
        .unwrap();
        sink.emit(&Event::ToolCallEnded {
            call: 2,
            tool: "read_file".to_owned(),
            exit_code: Some(0),
            signal: None,
            timed_out: false,
            error: None,
            duration_ms: 3,
            result: "exit code 0\nstdout:\nhello\n".to_owned(),
        })
        .unwrap();
        sink.emit(&Event::Finished {
            stop: Stop::Completed,
            turns: 2,
            text: Some("Done.".to_owned()),
        })
        .unwrap();

        sink.emit(&Event::Aborted {
            reason: "the model provider failed: no answer".to_owned(),
        })
        .unwrap();

        let written = String::from_utf8(out.0.lock().unwrap().clone()).unwrap();
        assert_eq!(
            written,
            "prompt    Read the notes. [...]\nresult 2  exit code 0 [...] (3 ms)\ndone      \
             completed after 2 turns: Done.\nstopped   the model provider failed: no answer\n"
        );
    }
}
