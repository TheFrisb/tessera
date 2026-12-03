//! Running a tool's program in a sandbox and collecting what it prints.

use std::{
    collections::VecDeque,
    fmt::Write as _,
    os::unix::process::ExitStatusExt as _,
    path::Path,
    process::Stdio,
    time::{Duration, Instant},
};

use tessera_enforcer::Sandbox;
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWriteExt as _},
    process::Command,
    time::timeout,
};

use crate::Plan;

pub const TOOL_PATH: &str = "/usr/local/bin:/usr/bin";

/// How long output is still collected after the tool's process has exited: a process it left
/// in the background can hold the output open.
const GRACE: Duration = Duration::from_millis(200);

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Output {
    pub(crate) exit_code: Option<i32>,
    pub(crate) signal: Option<i32>,
    pub(crate) timed_out: bool,
    pub(crate) error: Option<String>,
    pub(crate) duration: Duration,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

/// The environment is fresh: the harness's own may hold an API key. The kernel kills the tool
/// when the thread that started it ends, so the polling thread must outlive the call.
pub(crate) async fn run(
    sandbox: &Sandbox,
    plan: &Plan,
    workspace: &Path,
    limit: Duration,
    output_limit: usize,
) -> Output {
    let started = Instant::now();
    let mut output = Output {
        exit_code: None,
        signal: None,
        timed_out: false,
        error: None,
        duration: Duration::ZERO,
        stdout: String::new(),
        stderr: String::new(),
    };

    let command = sandbox.command(plan.program).map(|mut command| {
        command
            .args(&plan.args)
            .current_dir(workspace)
            .env_clear()
            .env("PATH", TOOL_PATH)
            .env("HOME", workspace)
            .env("LANG", "C.UTF-8")
            // Without this the shell looks its own name up in the user database at startup.
            .env("SHELL", "/bin/sh")
            .stdin(if plan.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut command = Command::from(command);
        command.kill_on_drop(true);
        command
    });
    let mut child = match command
        .map_err(|error| error.to_string())
        .and_then(|mut command| {
            command
                .spawn()
                .map_err(|error| format!("{} could not be started: {error}", plan.program))
        }) {
        Ok(child) => child,
        Err(error) => {
            output.error = Some(error);
            output.duration = started.elapsed();
            return output;
        }
    };

    let mut stdout = Clip::new(output_limit);
    let mut stderr = Clip::new(output_limit);
    let (stdin_pipe, stdout_pipe, stderr_pipe) =
        (child.stdin.take(), child.stdout.take(), child.stderr.take());
    let status = {
        let streams = async {
            let feed = async {
                if let (Some(mut pipe), Some(text)) = (stdin_pipe, plan.stdin.as_deref()) {
                    // A program that does not read its input closes the pipe; that is its
                    // business, and its exit code will say what came of it.
                    pipe.write_all(text.as_bytes()).await.ok();
                }
            };
            tokio::join!(
                feed,
                capture(stdout_pipe, &mut stdout),
                capture(stderr_pipe, &mut stderr)
            );
        };
        tokio::pin!(streams);
        let waited = timeout(limit, async {
            let mut streams_done = false;
            let status = loop {
                tokio::select! {
                    () = &mut streams, if !streams_done => streams_done = true,
                    status = child.wait() => break status,
                }
            };
            if !streams_done {
                timeout(GRACE, &mut streams).await.ok();
            }
            status
        })
        .await;
        match waited {
            Ok(status) => Some(status),
            Err(_elapsed) => {
                // Stops the program itself. What it started is stopped when the call ends and
                // its sandbox is removed.
                child.start_kill().ok();
                None
            }
        }
    };

    match status {
        None => output.timed_out = true,
        Some(Ok(status)) => {
            output.exit_code = status.code();
            output.signal = status.signal();
        }
        Some(Err(error)) => output.error = Some(format!("waiting for the program failed: {error}")),
    }
    output.duration = started.elapsed();
    output.stdout = stdout.finish();
    output.stderr = stderr.finish();
    output
}

async fn capture(pipe: Option<impl AsyncRead + Unpin>, clip: &mut Clip) {
    let Some(mut pipe) = pipe else { return };
    let mut buffer = [0; 8192];
    while let Ok(read) = pipe.read(&mut buffer).await
        && read > 0
    {
        clip.push(&buffer[..read]);
    }
}

/// Keeps the beginning and the end of a stream of bytes and counts what it leaves out, so that
/// a program printing without end costs a fixed amount of memory and still gets read.
#[derive(Debug)]
struct Clip {
    half: usize,
    head: Vec<u8>,
    tail: VecDeque<u8>,
    seen: usize,
}

impl Clip {
    fn new(limit: usize) -> Self {
        Self {
            half: limit.div_ceil(2),
            head: Vec::new(),
            tail: VecDeque::new(),
            seen: 0,
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        self.seen += bytes.len();
        let to_head = bytes.len().min(self.half - self.head.len());
        self.head.extend_from_slice(&bytes[..to_head]);
        self.tail.extend(&bytes[to_head..]);
        let excess = self.tail.len().saturating_sub(self.half);
        self.tail.drain(..excess);
    }

    fn finish(self) -> String {
        let omitted = self.seen - self.head.len() - self.tail.len();
        let mut text = String::from_utf8_lossy(&self.head).into_owned();
        if omitted > 0 {
            // Writing to a `String` cannot fail.
            write!(text, "\n[... {omitted} bytes left out ...]\n").ok();
        }
        let (first, second) = self.tail.as_slices();
        text.push_str(&String::from_utf8_lossy(&[first, second].concat()));
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn clipped(limit: usize, chunks: &[&str]) -> String {
        let mut clip = Clip::new(limit);
        for chunk in chunks {
            clip.push(chunk.as_bytes());
        }
        clip.finish()
    }

    #[test]
    fn short_output_is_kept_whole() {
        assert_eq!(clipped(10, &["hello"]), "hello");
        assert_eq!(clipped(10, &["he", "llo ", "you!"]), "hello you!");
        assert_eq!(clipped(10, &[]), "");
    }

    #[test]
    fn long_output_keeps_its_beginning_and_end() {
        assert_eq!(
            clipped(10, &["0123456789", "abcdefghij", "ABCDEFGHIJ"]),
            "01234\n[... 20 bytes left out ...]\nFGHIJ"
        );
        assert_eq!(clipped(4, &["abcde"]), "ab\n[... 1 bytes left out ...]\nde");
    }

    #[test]
    fn a_character_cut_in_half_does_not_break_the_text() {
        let text = clipped(4, &["aé", "xxxx", "éb"]);
        assert!(text.starts_with('a') && text.ends_with('b'), "{text:?}");
    }
}
