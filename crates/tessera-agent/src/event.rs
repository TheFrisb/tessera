//! The events of a run, and where they go.
//!
//! Everything that happens in a run is an [`Event`]: the prompt, each exchange with the model,
//! each tool call, each capability that comes and goes, each decision the kernel reports. The
//! run log, the line output of `tessera exec` and the terminal UI are all [`EventSink`]s fed
//! from the same stream, so they cannot disagree about what happened.
//!
//! Events are records for a file. Their fields are numbers and text, not the types of the
//! capability model, so that a script can read `events.jsonl` without knowing Rust.

use std::{
    io,
    sync::{Arc, Mutex, PoisonError},
};

use serde::Serialize;
use serde_json::Value;
use tessera_cap::{Capability, Rights};
use tessera_enforcer::{CallEvent, Verdict};

use crate::ToolRequest;

/// One thing that happened in a run.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Event {
    /// The user gave the agent a task.
    Prompt {
        /// The task.
        text: String,
    },
    /// The conversation was sent to the model.
    ModelRequested {
        /// The turn, counting from one for each prompt.
        turn: u32,
        /// How many messages the conversation had.
        messages: usize,
    },
    /// The model answered.
    ModelResponded {
        /// The turn.
        turn: u32,
        /// What it said.
        text: Option<String>,
        /// The tool calls it asked for.
        tool_calls: Vec<ToolRequest>,
        /// How long the provider took, in milliseconds.
        duration_ms: u64,
    },
    /// Authority entered the system: the policy file or the user granted something.
    CapabilityMinted(CapabilityRecord),
    /// The harness derived a capability for a tool call from one the session holds.
    CapabilityAttenuated(CapabilityRecord),
    /// A capability ceased to exist.
    CapabilityRevoked(CapabilityRecord),
    /// A tool call was turned down before any process was started.
    ToolCallRefused {
        /// The call's number in this session.
        call: u64,
        /// The tool asked for.
        tool: String,
        /// The arguments, as the model wrote them.
        arguments: Value,
        /// Who turned it down.
        by: RefusedBy,
        /// Why. The model receives the same text.
        reason: String,
    },
    /// A tool call was accepted and its process is about to start.
    ToolCallStarted {
        /// The call's number in this session.
        call: u64,
        /// The tool.
        tool: String,
        /// The arguments, as the model wrote them.
        arguments: Value,
        /// The call in one line, for people.
        summary: String,
    },
    /// A tool call is over and its sandbox is gone.
    ToolCallEnded {
        /// The call's number.
        call: u64,
        /// The tool.
        tool: String,
        /// The exit code of the tool's process, if it exited on its own.
        exit_code: Option<i32>,
        /// The signal that killed the process, if one did.
        signal: Option<i32>,
        /// Whether the call ran out of time and was stopped.
        timed_out: bool,
        /// Why the process could not be started, if it could not.
        error: Option<String>,
        /// How long the process ran, in milliseconds.
        duration_ms: u64,
        /// What the model is told about the call, word for word: how it ended, what it printed
        /// (cut down if long), and what the kernel refused.
        result: String,
    },
    /// The kernel side judged an operation of a tool process.
    Kernel(KernelRecord),
    /// The kernel side judged operations that have no [`Event::Kernel`] in this record: the
    /// buffer its reports go through was full. Every one of those decisions was carried out;
    /// what is missing is the line that says so.
    KernelReportsLost {
        /// How many reports were lost since the last such event.
        count: u64,
    },
    /// The agent stopped working on the prompt.
    Finished {
        /// Why it stopped.
        stop: Stop,
        /// How many turns it took.
        turns: u32,
        /// The model's last words.
        text: Option<String>,
    },
    /// The user took a capability away and had the tool call that held it killed, so that
    /// what the call had open is closed too.
    ToolCallStopped {
        /// The call.
        call: u64,
        /// The capability of the session whose revocation stopped it.
        capability: u64,
    },
    /// A change to the session that the user asked for was not made: there is no such
    /// capability, or the rights do not fit the resource.
    ControlRejected {
        /// Why, for a person.
        reason: String,
    },
    /// A run that plays a recording back is no longer the recorded run: a tool call returned
    /// something else than it did then. Reported once, for the first call that differs. The
    /// model's answers still come from the recording, so from here on the run shows what
    /// those tool calls do now, not what the recorded run did.
    ReplayDiverged {
        /// The call.
        call: u64,
        /// What the model was told in the recorded run. `None` if that run had no such call.
        recorded: Option<String>,
        /// What it is told now.
        returned: String,
    },
    /// Work on the prompt ended without the agent finishing it: the harness could not go on,
    /// or the user stopped it.
    Aborted {
        /// Why, for a person.
        reason: String,
    },
}

/// Who turned a tool call down.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RefusedBy {
    /// The harness: there is no such tool, or the arguments make no sense.
    Harness,
    /// The guard: the call asks for something the session's capabilities do not cover.
    Guard,
}

/// Why the agent stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stop {
    /// The model answered without asking for a tool.
    Completed,
    /// The limit on turns was reached.
    MaxTurns,
}

/// A capability, as it is written to the log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct CapabilityRecord {
    /// Its id.
    pub id: u64,
    /// The id of the capability it was derived from, if any.
    pub parent: Option<u64>,
    /// `session`, or `call` and the call's number.
    pub holder: String,
    /// The resource, written as in the policy file.
    pub resource: String,
    /// The rights, one letter each: `r`, `w`, `x`, `c`.
    pub rights: String,
}

impl From<&Capability> for CapabilityRecord {
    fn from(capability: &Capability) -> Self {
        Self {
            id: capability.id.as_u64(),
            parent: capability.parent.map(tessera_cap::CapabilityId::as_u64),
            holder: capability.holder.to_string(),
            resource: capability.resource.to_string(),
            rights: capability.rights.to_string(),
        }
    }
}

/// A decision of the kernel side, as it is written to the log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct KernelRecord {
    /// The tool call whose sandbox the process was in, if that is still known.
    pub call: Option<u64>,
    /// The kernel's name of the hook that decided, for example `file_open` or `path_unlink`.
    pub hook: &'static str,
    /// `allow`, `deny`, or `would_deny` in audit mode.
    pub verdict: &'static str,
    /// The rights the operation needed, one letter each.
    pub rights: String,
    /// The id of the capability that allowed the operation.
    pub capability: Option<u64>,
    /// What the operation was about, for the hooks that look a path up: the file for
    /// `file_open` and `path_truncate`, the directory whose entries were to change for the
    /// other `path_*` hooks.
    pub path: Option<String>,
    /// The destination, for `socket_connect` and `socket_sendmsg`.
    pub peer: Option<String>,
    /// The process id.
    pub pid: u32,
    /// The process name, as the kernel knows it.
    pub comm: String,
    /// The kernel's monotonic clock at the time, in nanoseconds.
    pub timestamp_ns: u64,
    /// The error code, if the hook itself failed. The operation was refused in that case.
    pub error: Option<i32>,
}

impl KernelRecord {
    /// Whether the operation was stopped.
    pub fn is_denial(&self) -> bool {
        self.verdict == verdict_name(Verdict::Deny)
    }

    /// What was attempted, in a few words: the operation and its object.
    pub fn attempt(&self) -> String {
        let path = self.path.as_deref().unwrap_or("an unknown path");
        let peer = self.peer.as_deref().unwrap_or("an unknown address");
        match self.hook {
            "file_open" => format!("open {path} ({})", self.rights),
            "socket_connect" => format!("connect to {peer}"),
            "socket_sendmsg" => format!("send to {peer}"),
            "bpf" => "use the bpf system call".to_owned(),
            "userns_create" => "create a user namespace".to_owned(),
            "path_unlink" => format!("delete a file in {path}"),
            "path_rmdir" => format!("remove a directory in {path}"),
            "path_mkdir" => format!("create a directory in {path}"),
            "path_symlink" => format!("create a symbolic link in {path}"),
            "path_rename" => format!("move an entry out of or into {path}"),
            "path_truncate" => format!("truncate {path}"),
            "path_link" => "create a hard link".to_owned(),
            // A look is reported as a read, a request for control with no right at all.
            "ptrace_access_check" if self.rights == "r" => {
                "look into a process outside the sandbox".to_owned()
            }
            "ptrace_access_check" => "take control of another process".to_owned(),
            other => other.to_owned(),
        }
    }
}

impl From<&CallEvent> for KernelRecord {
    fn from(reported: &CallEvent) -> Self {
        let event = &reported.event;
        let mut path = event.path.display().to_string();
        if event.path_truncated {
            path.push_str("...");
        }
        Self {
            call: reported.call.map(tessera_cap::ToolCallId::as_u64),
            hook: event.hook.name(),
            verdict: verdict_name(event.verdict),
            rights: Rights::from_bits(event.rights).map_or_else(
                || format!("{:#x}", event.rights),
                |rights| rights.to_string(),
            ),
            capability: event.capability_id,
            path: event.hook.has_path().then_some(path),
            peer: event.peer.map(|peer| match peer.family {
                AF_INET => format!("{}:{}", peer.addr, peer.port),
                AF_UNIX => "a Unix socket".to_owned(),
                AF_INET6 => "an IPv6 address".to_owned(),
                family => format!("address family {family}"),
            }),
            pid: event.pid,
            comm: event.comm.clone(),
            timestamp_ns: event.timestamp_ns,
            error: event.error,
        }
    }
}

/// Address families, as the kernel numbers them.
const AF_UNIX: u16 = 1;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;

const fn verdict_name(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Allow => "allow",
        Verdict::Deny => "deny",
        Verdict::WouldDeny => "would_deny",
        _ => "unknown",
    }
}

/// Somewhere events go.
pub trait EventSink: Send + Sync {
    /// Takes one event.
    ///
    /// # Errors
    ///
    /// Fails if the event could not be recorded. The agent stops in that case: a run whose
    /// record has holes is of no use as evidence.
    fn emit(&self, event: &Event) -> io::Result<()>;
}

/// Keeps events in memory. For tests.
#[derive(Debug, Default)]
pub struct MemorySink {
    events: Mutex<Vec<Event>>,
}

impl MemorySink {
    /// An empty sink.
    pub fn new() -> Self {
        Self::default()
    }

    /// Everything emitted so far, oldest first.
    pub fn events(&self) -> Vec<Event> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl EventSink for MemorySink {
    fn emit(&self, event: &Event) -> io::Result<()> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(event.clone());
        Ok(())
    }
}

/// Passes every event on to several sinks, in order.
#[derive(Default)]
pub struct Fanout {
    sinks: Vec<Arc<dyn EventSink>>,
}

impl Fanout {
    /// A sink that feeds `sinks`.
    pub fn new(sinks: Vec<Arc<dyn EventSink>>) -> Self {
        Self { sinks }
    }
}

impl std::fmt::Debug for Fanout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Fanout")
            .field("sinks", &self.sinks.len())
            .finish()
    }
}

impl EventSink for Fanout {
    fn emit(&self, event: &Event) -> io::Result<()> {
        self.sinks.iter().try_for_each(|sink| sink.emit(event))
    }
}

#[cfg(test)]
mod tests {
    use std::{mem::offset_of, net::Ipv4Addr, path::PathBuf};

    use serde_json::json;
    use tessera_cap::{AbsPath, CapabilityStore, Holder, Resource, ToolCallId};
    use tessera_common::Event as Raw;
    use tessera_enforcer::{CgroupId, Hook, KernelEvent, Peer, rights};

    use super::*;

    #[test]
    fn an_event_is_one_flat_json_object_with_its_type() {
        let event = Event::ToolCallRefused {
            call: 3,
            tool: "read_file".to_owned(),
            arguments: json!({"path": "/etc/shadow"}),
            by: RefusedBy::Guard,
            reason: "not covered".to_owned(),
        };
        let expected = json!({
            "type": "tool_call_refused",
            "call": 3,
            "tool": "read_file",
            "arguments": {"path": "/etc/shadow"},
            "by": "guard",
            "reason": "not covered",
        });
        assert_eq!(serde_json::to_value(&event).unwrap(), expected);
    }

    #[test]
    fn a_capability_is_logged_the_way_the_policy_file_writes_it() {
        let mut store = CapabilityStore::new();
        let resource = Resource::subtree(AbsPath::new("/work").unwrap());
        let parent = store.mint(
            Holder::Session,
            resource.clone(),
            Rights::READ | Rights::WRITE,
        );
        let call = Holder::Call(ToolCallId::new(7));
        let child = store
            .attenuate(parent.unwrap(), call, resource, Rights::READ)
            .unwrap();

        let event = Event::CapabilityAttenuated(store.get(child).unwrap().into());

        let expected = json!({
            "type": "capability_attenuated",
            "id": 2,
            "parent": 1,
            "holder": "call 7",
            "resource": "/work/**",
            "rights": "r",
        });
        assert_eq!(serde_json::to_value(&event).unwrap(), expected);
    }

    /// Builds a kernel event the way every real one is built: by decoding the bytes of a record.
    fn kernel_event(hook: Hook, verdict: Verdict) -> KernelEvent {
        let mut record = vec![0u8; size_of::<Raw>()];
        let mut put = |offset: usize, bytes: &[u8]| {
            record[offset..offset + bytes.len()].copy_from_slice(bytes);
        };
        put(offset_of!(Raw, pid), &42u32.to_ne_bytes());
        put(offset_of!(Raw, hook), &[hook as u8]);
        put(offset_of!(Raw, verdict), &[verdict as u8]);
        put(offset_of!(Raw, comm), b"cat");
        if hook.has_path() {
            put(offset_of!(Raw, rights), &[rights::READ]);
            put(offset_of!(Raw, path), b"/etc/shadow");
            put(offset_of!(Raw, path_len), &12u32.to_ne_bytes());
        } else {
            put(offset_of!(Raw, rights), &[rights::CONNECT]);
            put(offset_of!(Raw, family), &2u16.to_ne_bytes());
            put(offset_of!(Raw, addr), &[192, 0, 2, 1]);
            put(offset_of!(Raw, port), &443u16.to_ne_bytes());
        }
        KernelEvent::decode(&record).unwrap()
    }

    #[test]
    fn a_refused_open_is_logged_with_its_path_and_call() {
        let reported = CallEvent {
            call: Some(ToolCallId::new(4)),
            event: kernel_event(Hook::FileOpen, Verdict::Deny),
        };
        assert_eq!(reported.event.path, PathBuf::from("/etc/shadow"));
        assert_eq!(reported.event.cgroup, CgroupId::new(0));

        let record = KernelRecord::from(&reported);

        assert_eq!(record.call, Some(4));
        assert_eq!((record.hook, record.verdict), ("file_open", "deny"));
        assert_eq!(record.path.as_deref(), Some("/etc/shadow"));
        assert_eq!(record.peer, None);
        assert_eq!(record.comm, "cat");
        assert!(record.is_denial());
        assert_eq!(record.attempt(), "open /etc/shadow (r)");
    }

    #[test]
    fn a_connect_is_logged_with_its_destination() {
        let reported = CallEvent {
            call: None,
            event: kernel_event(Hook::SocketConnect, Verdict::WouldDeny),
        };
        let peer = Peer {
            family: 2,
            addr: Ipv4Addr::new(192, 0, 2, 1),
            port: 443,
        };
        assert_eq!(reported.event.peer, Some(peer));

        let record = KernelRecord::from(&reported);

        assert_eq!(record.verdict, "would_deny");
        assert_eq!(record.path, None);
        assert_eq!(record.attempt(), "connect to 192.0.2.1:443");
        assert!(!record.is_denial());
    }

    #[test]
    fn a_change_to_a_directory_is_logged_with_the_directory() {
        let reported = CallEvent {
            call: Some(ToolCallId::new(1)),
            event: kernel_event(Hook::PathUnlink, Verdict::Deny),
        };

        let record = KernelRecord::from(&reported);

        assert_eq!(record.hook, "path_unlink");
        assert_eq!(record.path.as_deref(), Some("/etc/shadow"));
        assert_eq!(record.attempt(), "delete a file in /etc/shadow");
    }

    #[test]
    fn every_hook_has_words_for_what_was_attempted() {
        for hook in Hook::ALL {
            let reported = CallEvent {
                call: None,
                event: kernel_event(hook, Verdict::Deny),
            };
            let record = KernelRecord::from(&reported);
            // The bare name of the hook is what an unknown hook gets.
            assert_ne!(record.attempt(), hook.name());
            assert!(!record.attempt().contains("unknown"), "{}", hook.name());
        }
    }

    #[test]
    fn a_fanout_feeds_every_sink() {
        let first = Arc::new(MemorySink::new());
        let second = Arc::new(MemorySink::new());
        let sinks: [Arc<dyn EventSink>; 2] = [
            Arc::<MemorySink>::clone(&first),
            Arc::<MemorySink>::clone(&second),
        ];
        let fanout = Fanout::new(sinks.to_vec());
        let event = Event::Prompt {
            text: "hello".to_owned(),
        };

        fanout.emit(&event).unwrap();

        assert_eq!(first.events(), std::slice::from_ref(&event));
        assert_eq!(second.events(), [event]);
    }
}
