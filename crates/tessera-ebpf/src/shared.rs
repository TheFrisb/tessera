//! What every hook does the same way: finding out whether the current process is ours, and
//! reporting a decision.

use aya_ebpf::helpers::{
    bpf_get_current_cgroup_id, bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_ktime_get_ns,
};
use tessera_common::{Event, Hook, Verdict, refuse, settings};

use crate::{EVENTS, LOST, MANAGED, SETTINGS};

/// Return value that lets the operation proceed.
pub(crate) const ALLOW: i32 = 0;

/// Return value that makes the operation fail with "operation not permitted" (`-EPERM`).
const DENY: i32 = -1;

/// The process a hook is running for, if it is in a managed cgroup.
pub(crate) struct Subject {
    pub(crate) cgroup_id: u64,
    /// Process id in the upper half, thread id in the lower.
    pub(crate) pid_tgid: u64,
    /// The cgroup's `tessera_common::managed` flags.
    pub(crate) flags: u8,
    /// The `tessera_common::settings` bits in force.
    pub(crate) settings: u32,
}

impl Subject {
    /// Rule 1: returns `None` for a process outside every managed cgroup, and the hook then
    /// allows the operation without looking at it. Nothing in here can fail, and nothing a hook
    /// does before calling this may deny.
    pub(crate) fn current() -> Option<Self> {
        // SAFETY: the helper takes no arguments and only reads the current task.
        let cgroup_id = unsafe { bpf_get_current_cgroup_id() };
        let flags = MANAGED.get_ptr(&cgroup_id)?;
        // SAFETY: the pointer comes from a successful map lookup, so it is valid and aligned. The
        // harness may change the value at any time; a single byte is read whole either way.
        let flags = unsafe { *flags };
        Some(Self {
            cgroup_id,
            pid_tgid: bpf_get_current_pid_tgid(),
            flags,
            // The single entry always exists. If the lookup failed anyway, enforcing is the safe
            // reading.
            settings: SETTINGS.get(0).copied().unwrap_or(settings::ENFORCE),
        })
    }
}

/// What a hook has to say about one operation, apart from a path.
pub(crate) struct Report {
    pub(crate) hook: Hook,
    pub(crate) verdict: Verdict,
    /// The rights the operation needs.
    pub(crate) rights: u8,
    /// The capability that allowed it, or zero.
    pub(crate) capability_id: u64,
    /// Zero, or the negative errno that kept the hook from examining the operation.
    pub(crate) error: i32,
    pub(crate) family: u16,
    pub(crate) addr: [u8; 4],
    pub(crate) port: u16,
}

impl Report {
    /// A report with nothing in it yet but the hook and the rights needed. The verdict starts as
    /// a refusal, so that a hook which forgets to decide does not allow.
    pub(crate) const fn new(hook: Hook, rights: u8, subject: &Subject) -> Self {
        Self {
            hook,
            verdict: refuse(subject.settings),
            rights,
            capability_id: 0,
            error: 0,
            family: 0,
            addr: [0; 4],
            port: 0,
        }
    }

    /// Whether this decision goes into the event buffer: every refusal does, an allowed
    /// operation only if the harness asked for those.
    pub(crate) fn is_wanted(&self, subject: &Subject) -> bool {
        !matches!(self.verdict, Verdict::Allow) || subject.settings & settings::REPORT_ALLOWS != 0
    }

    /// Writes every field of `event` except the path and its length.
    pub(crate) fn write_to(&self, event: &mut Event, subject: &Subject) {
        // SAFETY: the helper takes no arguments.
        event.timestamp_ns = unsafe { bpf_ktime_get_ns() };
        event.cgroup_id = subject.cgroup_id;
        event.capability_id = self.capability_id;
        // The upper half is the thread group id, which is what user space calls the process id.
        event.pid = (subject.pid_tgid >> 32) as u32;
        event.error = self.error;
        event.addr = self.addr;
        event.family = self.family;
        event.port = self.port;
        event.hook = self.hook as u8;
        event.verdict = self.verdict as u8;
        event.rights = self.rights;
        event.reserved = 0;
        event.comm = bpf_get_current_comm().unwrap_or_default();
    }

    /// Sends the report as an event without a path, if it is wanted, and returns what the hook
    /// must return.
    ///
    /// The event is built directly in ring-buffer memory, which needs no working memory. A full
    /// buffer loses the report, never the decision, and the loss is counted.
    pub(crate) fn finish(&self, subject: &Subject) -> i32 {
        if self.is_wanted(subject) {
            match EVENTS.reserve::<Event>(0) {
                Some(mut entry) => {
                    let event = entry.as_mut_ptr();
                    // SAFETY: `event` points at reserved ring-buffer memory of the size of an
                    // `Event`. Every field but `path` is written before the record is
                    // submitted; `path` keeps whatever the memory held, and `path_len` says
                    // that none of it is valid.
                    unsafe {
                        self.write_to(&mut *event, subject);
                        (*event).path_len = 0;
                    }
                    entry.submit(0);
                }
                None => count_lost(),
            }
        }
        return_value(self.verdict)
    }
}

/// Counts a report that found no room in the event buffer (see `LOST`).
pub(crate) fn count_lost() {
    if let Some(lost) = LOST.get_ptr_mut(0) {
        // SAFETY: the pointer comes from a successful map lookup, so it is valid and aligned.
        // It points at this CPU's own count, which no other CPU touches.
        let lost = unsafe { &mut *lost };
        *lost = lost.wrapping_add(1);
    }
}

/// Handles a hook for something that is never permitted inside a sandbox, whatever capabilities
/// the cgroup holds.
pub(crate) fn never_in_a_sandbox(hook: Hook) -> i32 {
    let Some(subject) = Subject::current() else {
        return ALLOW;
    };
    Report::new(hook, 0, &subject).finish(&subject)
}

/// Turns a verdict into the value a hook returns to the kernel.
pub(crate) const fn return_value(verdict: Verdict) -> i32 {
    match verdict {
        Verdict::Deny => DENY,
        // `Verdict` is non-exhaustive; anything that is not an explicit denial proceeds, which
        // today means `Allow` and `WouldDeny`.
        _ => ALLOW,
    }
}
