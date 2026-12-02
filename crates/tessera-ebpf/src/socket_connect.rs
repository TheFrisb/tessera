//! The `socket_connect` hook:
//! `int socket_connect(struct socket *sock, struct sockaddr *address, int addrlen)`.
//!
//! The kernel calls it for every `connect`, after copying the address from the process, so the
//! address judged here is the one that will be used.

use aya_ebpf::{helpers::bpf_probe_read_kernel, macros::lsm, programs::LsmContext};
use tessera_common::{Hook, NetKey, Verdict, family, managed, rights};

use crate::{
    NET_CAPS,
    shared::{ALLOW, Report, Subject},
};

/// Reported when the address is too short to say where it points (`-EINVAL`).
const INVALID: i32 = -22;

/// Size of `struct sockaddr_in`. The kernel refuses a shorter IPv4 address later on anyway.
const SOCKADDR_IN_LEN: i32 = 16;

/// The start of a socket address, which is all this hook needs of it. For IPv4 that is the
/// family (2 bytes, native order), the port (2 bytes, big endian) and the address (4 bytes).
type AddressHead = [u8; 8];

#[lsm(hook = "socket_connect")]
pub fn socket_connect(ctx: LsmContext) -> i32 {
    let Some(subject) = Subject::current() else {
        return ALLOW;
    };
    let mut report = Report::new(Hook::SocketConnect, rights::CONNECT, &subject);
    judge(&ctx, &subject, &mut report);
    report.finish(&subject)
}

/// Fills in `report`. Returning early leaves the refusal it starts with in place.
fn judge(ctx: &LsmContext, subject: &Subject, report: &mut Report) {
    let address: *const AddressHead = ctx.arg(1);
    let len: i32 = ctx.arg(2);
    if len < size_of::<u16>() as i32 {
        report.error = INVALID;
        return;
    }
    // The kernel keeps the address in a buffer large enough for any family, so these eight bytes
    // are readable whatever `len` says; bytes beyond `len` are leftovers and are not trusted.
    // SAFETY: the helper copies from kernel memory with fault handling, so even a wrong address
    // cannot crash anything: it returns an error.
    let head = match unsafe { bpf_probe_read_kernel(address) } {
        Ok(head) => head,
        Err(error) => {
            report.error = error;
            return;
        }
    };
    report.family = u16::from_ne_bytes([head[0], head[1]]);

    match report.family {
        // Not a destination: connecting to it dissolves an existing connection.
        family::UNSPEC => report.verdict = Verdict::Allow,
        family::UNIX if subject.flags & managed::ALLOW_UNIX_SOCKETS != 0 => {
            report.verdict = Verdict::Allow;
        }
        family::INET if len >= SOCKADDR_IN_LEN => {
            report.port = u16::from_be_bytes([head[2], head[3]]);
            report.addr = [head[4], head[5], head[6], head[7]];
            // This port at this address, or failing that, any port at this address.
            let exact = NetKey::new(subject.cgroup_id, report.addr, report.port);
            let any_port = NetKey::new(subject.cgroup_id, report.addr, NetKey::ANY_PORT);
            let entry = NET_CAPS
                .get_ptr(&exact)
                .or_else(|| NET_CAPS.get_ptr(&any_port));
            if let Some(entry) = entry {
                // SAFETY: the pointer comes from a successful map lookup, so it is valid and
                // aligned. The harness may replace the entry meanwhile; the kernel keeps the old
                // memory readable until this program returns.
                let entry = unsafe { *entry };
                if entry.rights & rights::CONNECT != 0 {
                    report.capability_id = entry.capability_id;
                    report.verdict = Verdict::Allow;
                }
            }
        }
        // IPv6, Unix sockets without the flag, a truncated IPv4 address, and every other family.
        _ => {}
    }
}
