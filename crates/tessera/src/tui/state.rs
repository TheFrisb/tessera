//! What the screen shows that comes from the run's events.
//!
//! No terminal types here: events go in, plain data comes out, and the view draws it.

use std::collections::VecDeque;

use tessera_agent::{CapabilityRecord, Event, KernelRecord, RefusedBy, Stop};
use tessera_cap::Rights;

/// How many decisions of the kernel are kept for the kernel pane.
const KERNEL_KEPT: usize = 500;

/// How many lines of a tool's result are shown under the call, after the first.
const RESULT_LINES: usize = 8;

/// One item of the transcript.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Entry {
    /// What the user asked.
    You(String),
    /// What the model said.
    Agent(String),
    /// A tool call that was started.
    Call {
        call: u64,
        tool: String,
        summary: String,
        /// How it ended, once it has.
        outcome: Option<Outcome>,
    },
    /// A tool call that was turned down before any process started.
    Refused {
        tool: String,
        by: RefusedBy,
        reason: String,
    },
    /// Something the harness or the UI has to say.
    Note(String),
}

/// How a tool call ended, cut down to what fits under it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Outcome {
    /// The first line of the result: `exit code 0`, `timed out ...`.
    pub(crate) headline: String,
    pub(crate) duration_ms: u64,
    pub(crate) failed: bool,
    /// The first lines of what followed.
    pub(crate) lines: Vec<String>,
    /// How many lines were left out.
    pub(crate) more: usize,
}

/// What the agent is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Busy {
    /// Waiting for the user.
    Idle,
    /// Waiting for the model.
    Model,
    /// Waiting for a tool call.
    Tool(u64),
}

/// What the status line says that does not change during a run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Status {
    /// Which of the four configurations this is: `both`, `ebpf`, `userspace`, `none`.
    pub(crate) label: &'static str,
    /// `enforce` or `audit`, if the kernel side is on.
    pub(crate) mode: Option<&'static str>,
    /// The model's name.
    pub(crate) model: String,
    pub(crate) max_turns: u32,
}

/// What `/allow` would grant: what the kernel side last refused a tool, in the words of
/// `/grant`.
///
/// This is the approval prompt a kernel hook can offer. A program on a security hook cannot
/// hold an operation back while a person decides: it must answer at once, so the first
/// attempt fails. What the user can do is grant it for the next attempt, which a tool that
/// is still running makes without being started again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Offer {
    /// A path, or an address and port.
    pub(crate) target: String,
    /// The rights the refused operation asked for, as letters.
    pub(crate) rights: String,
}

impl Offer {
    /// What granting would let `record`'s operation through, if a grant can.
    fn of(record: &KernelRecord) -> Option<Self> {
        if !record.is_denial() || record.call.is_none() {
            return None;
        }
        if let Some(peer) = &record.peer {
            return Some(Self {
                target: peer.clone(),
                rights: Rights::CONNECT.to_string(),
            });
        }
        // What is neither a file nor an address, a look at another process for one, no
        // capability covers.
        let path = record.path.as_ref()?;
        let rights: Rights = record.rights.parse().ok()?;
        (!rights.contains(Rights::CONNECT)).then(|| Self {
            target: path.clone(),
            rights: record.rights.clone(),
        })
    }
}

/// Everything the screen shows, apart from the input line and the scroll position.
#[derive(Clone, Debug)]
pub(crate) struct State {
    pub(crate) entries: Vec<Entry>,
    /// The capabilities of the session.
    pub(crate) session: Vec<CapabilityRecord>,
    /// The capabilities of the tool call in progress.
    pub(crate) call: Vec<CapabilityRecord>,
    /// The kernel's latest decisions, oldest first.
    pub(crate) kernel: VecDeque<KernelRecord>,
    /// What `/allow` would grant, if the kernel side has refused a tool something.
    pub(crate) offer: Option<Offer>,
    pub(crate) busy: Busy,
    /// The turn of the current prompt.
    pub(crate) turn: u32,
    pub(crate) status: Status,
    /// Whether a change to the session's capabilities is worth a line in the transcript. Not
    /// at the start, when the policy file's grants arrive: the capabilities pane shows those.
    announce: bool,
}

impl State {
    pub(crate) fn new(status: Status) -> Self {
        Self {
            entries: Vec::new(),
            session: Vec::new(),
            call: Vec::new(),
            kernel: VecDeque::new(),
            offer: None,
            busy: Busy::Idle,
            turn: 0,
            status,
            announce: false,
        }
    }

    /// The session is set up: from here on, a grant or a revocation is the user's doing.
    pub(crate) fn opened(&mut self) {
        self.announce = true;
    }

    /// Adds a line of the UI's own to the transcript.
    pub(crate) fn note(&mut self, text: impl Into<String>) {
        self.entries.push(Entry::Note(text.into()));
    }

    /// Takes one event of the run.
    pub(crate) fn apply(&mut self, event: &Event) {
        match event {
            Event::Prompt { text } => {
                self.entries.push(Entry::You(text.clone()));
                self.busy = Busy::Model;
                self.turn = 0;
            }
            Event::ModelRequested { turn, .. } => {
                self.busy = Busy::Model;
                self.turn = *turn;
            }
            Event::ModelResponded {
                text: Some(text), ..
            } => self.entries.push(Entry::Agent(text.clone())),
            Event::CapabilityMinted(capability) => {
                if self.announce {
                    self.note(format!("granted {}", described(capability)));
                }
                self.session.push(capability.clone());
            }
            Event::CapabilityAttenuated(capability) => self.call.push(capability.clone()),
            Event::CapabilityRevoked(capability) => {
                if self.announce && capability.holder == "session" {
                    self.note(format!("revoked {}", described(capability)));
                }
                self.session.retain(|held| held.id != capability.id);
                self.call.retain(|held| held.id != capability.id);
            }
            Event::ToolCallRefused {
                tool, by, reason, ..
            } => self.entries.push(Entry::Refused {
                tool: tool.clone(),
                by: *by,
                reason: reason.clone(),
            }),
            Event::ToolCallStarted {
                call,
                tool,
                summary,
                ..
            } => {
                self.entries.push(Entry::Call {
                    call: *call,
                    tool: tool.clone(),
                    summary: summary.clone(),
                    outcome: None,
                });
                self.busy = Busy::Tool(*call);
            }
            Event::ToolCallEnded {
                call,
                exit_code,
                duration_ms,
                result,
                ..
            } => {
                let ended = Outcome::new(result, *duration_ms, *exit_code != Some(0));
                for entry in self.entries.iter_mut().rev() {
                    if let Entry::Call {
                        call: number,
                        outcome,
                        ..
                    } = entry
                        && number == call
                    {
                        *outcome = Some(ended);
                        break;
                    }
                }
                // The model is asked next; until then nothing is running.
                self.busy = Busy::Model;
            }
            Event::Kernel(record) => {
                if self.kernel.len() == KERNEL_KEPT {
                    self.kernel.pop_front();
                }
                self.kernel.push_back(record.clone());
                if let Some(offer) = Offer::of(record) {
                    self.offer = Some(offer);
                }
            }
            Event::KernelReportsLost { count } => self.note(format!(
                "the kernel refused or allowed {count} more operations than the events show: \
                 its buffer was full"
            )),
            Event::Finished { stop, turns, .. } => {
                self.busy = Busy::Idle;
                // The model's last words are in the transcript already.
                if *stop == Stop::MaxTurns {
                    self.note(format!("stopped at the limit of {turns} turns"));
                }
            }
            Event::ToolCallStopped { call, capability } => self.note(format!(
                "call {call} was stopped: it held what capability #{capability} gave it"
            )),
            Event::ControlRejected { reason } => self.note(format!("not done: {reason}")),
            Event::ReplayDiverged { call, .. } => self.note(format!(
                "call {call} did not return what it returned in the recorded run: from here on \
                 this is another run than the recorded one"
            )),
            Event::Aborted { reason } => {
                self.busy = Busy::Idle;
                self.note(format!("stopped: {reason}"));
            }
            // An event this UI has not been taught to show. The log has it.
            _ => {}
        }
    }
}

impl Outcome {
    fn new(result: &str, duration_ms: u64, failed: bool) -> Self {
        let mut all = result.lines();
        let headline = all.next().unwrap_or_default().to_owned();
        let lines: Vec<String> = all.by_ref().take(RESULT_LINES).map(str::to_owned).collect();
        Self {
            headline,
            duration_ms,
            failed,
            lines,
            more: all.count(),
        }
    }
}

/// `#3 /work/** rw`.
fn described(capability: &CapabilityRecord) -> String {
    format!(
        "#{} {} {}",
        capability.id, capability.resource, capability.rights
    )
}

#[cfg(test)]
pub(crate) mod tests {
    use serde_json::json;

    use super::*;

    pub(crate) fn state() -> State {
        State::new(Status {
            label: "both",
            mode: Some("enforce"),
            model: "qwen3.5-9b".to_owned(),
            max_turns: 20,
        })
    }

    pub(crate) fn capability(
        id: u64,
        holder: &str,
        resource: &str,
        rights: &str,
    ) -> CapabilityRecord {
        CapabilityRecord {
            id,
            parent: None,
            holder: holder.to_owned(),
            resource: resource.to_owned(),
            rights: rights.to_owned(),
        }
    }

    pub(crate) fn started(call: u64, command: &str) -> Event {
        Event::ToolCallStarted {
            call,
            tool: "run_shell".to_owned(),
            arguments: json!({"command": command}),
            summary: command.to_owned(),
        }
    }

    pub(crate) fn ended(call: u64, exit_code: i32, result: &str) -> Event {
        Event::ToolCallEnded {
            call,
            tool: "run_shell".to_owned(),
            exit_code: Some(exit_code),
            signal: None,
            timed_out: false,
            error: None,
            duration_ms: 2100,
            result: result.to_owned(),
        }
    }

    pub(crate) fn refusal(call: u64, path: &str) -> Event {
        Event::Kernel(KernelRecord {
            call: Some(call),
            hook: "file_open",
            verdict: "deny",
            rights: "r".to_owned(),
            capability: None,
            path: Some(path.to_owned()),
            peer: None,
            pid: 4242,
            comm: "cat".to_owned(),
            timestamp_ns: 1,
            error: None,
        })
    }

    #[test]
    fn capabilities_come_and_go_with_a_call() {
        let mut state = state();
        state.apply(&Event::CapabilityMinted(capability(
            1, "session", "/work/**", "rw",
        )));
        state.opened();

        state.apply(&Event::CapabilityAttenuated(capability(
            2, "call 1", "/work/**", "rw",
        )));
        state.apply(&started(1, "ls"));
        assert_eq!(state.busy, Busy::Tool(1));
        assert_eq!((state.session.len(), state.call.len()), (1, 1));

        state.apply(&Event::CapabilityRevoked(capability(
            2, "call 1", "/work/**", "rw",
        )));
        state.apply(&ended(1, 0, "exit code 0\nstdout:\na\nb\n"));
        assert_eq!((state.session.len(), state.call.len()), (1, 0));
        assert_eq!(state.busy, Busy::Model);
        // What the policy granted at the start and what a call held are not news.
        assert_eq!(state.entries.len(), 1);
    }

    #[test]
    fn a_result_lands_on_its_call_cut_to_a_few_lines() {
        let mut state = state();
        state.apply(&started(1, "seq 20"));
        state.apply(&started(2, "false"));
        let numbers: Vec<String> = (1..=20).map(|number| number.to_string()).collect();
        let numbers = numbers.join("\n");
        state.apply(&ended(1, 0, &format!("exit code 0\nstdout:\n{numbers}\n")));
        state.apply(&ended(2, 1, "exit code 1"));

        let Entry::Call {
            outcome: Some(first),
            ..
        } = &state.entries[0]
        else {
            unreachable!("the first call has ended: {:?}", state.entries[0]);
        };
        assert_eq!(first.headline, "exit code 0");
        assert_eq!(first.lines.len(), RESULT_LINES);
        assert_eq!(first.lines[1], "1");
        assert_eq!(first.more, 13);
        assert!(!first.failed);
        let Entry::Call {
            outcome: Some(second),
            ..
        } = &state.entries[1]
        else {
            unreachable!("the second call has ended: {:?}", state.entries[1]);
        };
        assert!(second.failed);
        assert_eq!((second.lines.len(), second.more), (0, 0));
    }

    #[test]
    fn what_the_user_changes_is_said_in_the_transcript() {
        let mut state = state();
        state.apply(&Event::CapabilityMinted(capability(
            1, "session", "/work/**", "rw",
        )));
        state.opened();

        state.apply(&Event::CapabilityMinted(capability(
            5,
            "session",
            "/etc/hostname",
            "r",
        )));
        state.apply(&Event::CapabilityRevoked(capability(
            1, "session", "/work/**", "rw",
        )));
        state.apply(&Event::ControlRejected {
            reason: "capability #9 does not exist".to_owned(),
        });

        let notes = [
            "granted #5 /etc/hostname r",
            "revoked #1 /work/** rw",
            "not done: capability #9 does not exist",
        ];
        assert_eq!(
            state.entries,
            notes.map(|note| Entry::Note(note.to_owned()))
        );
        assert_eq!(
            state.session,
            [capability(5, "session", "/etc/hostname", "r")]
        );
    }

    #[test]
    fn the_end_of_the_work_is_the_end_of_being_busy() {
        let mut state = state();
        state.apply(&Event::Prompt {
            text: "Hi.".to_owned(),
        });
        state.apply(&Event::ModelRequested {
            turn: 1,
            messages: 1,
        });
        assert_eq!((state.busy, state.turn), (Busy::Model, 1));
        state.apply(&Event::Aborted {
            reason: "the model provider failed".to_owned(),
        });
        assert_eq!(state.busy, Busy::Idle);

        state.apply(&Event::Prompt {
            text: "Again.".to_owned(),
        });
        state.apply(&Event::Finished {
            stop: Stop::MaxTurns,
            turns: 20,
            text: None,
        });
        assert_eq!(state.busy, Busy::Idle);
        assert_eq!(
            state.entries.last(),
            Some(&Entry::Note("stopped at the limit of 20 turns".to_owned()))
        );
    }

    #[test]
    fn only_the_latest_kernel_decisions_are_kept() {
        let mut state = state();
        for number in 0..KERNEL_KEPT + 20 {
            state.apply(&refusal(1, &format!("/file-{number}")));
        }
        assert_eq!(state.kernel.len(), KERNEL_KEPT);
        assert_eq!(state.kernel[0].path.as_deref(), Some("/file-20"));
    }

    #[test]
    fn the_latest_refusal_is_what_allow_would_grant() {
        let mut state = state();
        assert_eq!(state.offer, None);

        state.apply(&refusal(1, "/home/me/secret.txt"));
        let offered = |state: &State| {
            let offer = state.offer.clone().unwrap();
            format!("{} {}", offer.target, offer.rights)
        };
        assert_eq!(offered(&state), "/home/me/secret.txt r");

        // A connection is offered by its address; what was allowed, or refused to a process
        // of no call, or is no file and no address, changes nothing.
        let Event::Kernel(open) = refusal(1, "/x") else {
            unreachable!()
        };
        state.apply(&Event::Kernel(KernelRecord {
            hook: "socket_connect",
            rights: "c".to_owned(),
            path: None,
            peer: Some("192.0.2.7:443".to_owned()),
            ..open.clone()
        }));
        assert_eq!(offered(&state), "192.0.2.7:443 c");
        for unfit in [
            KernelRecord {
                verdict: "allow",
                ..open.clone()
            },
            KernelRecord {
                call: None,
                ..open.clone()
            },
            KernelRecord {
                hook: "ptrace_access_check",
                path: None,
                ..open
            },
        ] {
            state.apply(&Event::Kernel(unfit));
        }
        assert_eq!(offered(&state), "192.0.2.7:443 c");
    }
}
