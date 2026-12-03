//! The two socket hooks, which judge a destination the same way.
//!
//! | Hook | Arguments | Judged |
//! |---|---|---|
//! | `socket_connect` | `(struct socket *sock, struct sockaddr *address, int addrlen)` | every call |
//! | `socket_sendmsg` | `(struct socket *sock, struct msghdr *msg, int size)` | a send that names its destination |
//!
//! The kernel calls `socket_connect` for every `connect`, after copying the address from the
//! process, so the address judged is the one that will be used.
//!
//! A process can also reach an address without `connect`: `sendto` and `sendmsg` take a
//! destination with the data. A datagram socket (UDP) sends to it directly. A TCP socket that
//! was never connected does the same with the flag `MSG_FASTOPEN`: the kernel then connects
//! inside the send, on a road that does not pass `socket_connect`. `socket_sendmsg` sees both,
//! and every other way of sending on a socket (`write`, `sendmmsg`, `sendfile`).
//!
//! A send without a destination goes where the socket was connected to, and that was judged
//! when the connection was made. It is let through without a lookup, so that the cost for
//! ordinary traffic is the test for a managed cgroup and one read.

use aya_ebpf::{helpers::bpf_probe_read_kernel, macros::lsm, programs::LsmContext};
use tessera_common::{Hook, NetKey, Verdict, family, managed, rights};

use crate::{
    MSGHDR_MSG_NAME_OFFSET, MSGHDR_MSG_NAMELEN_OFFSET, NET_CAPS,
    shared::{ALLOW, Report, Subject},
};

/// Reported when the address is too short to say where it points (`-EINVAL`).
const INVALID: i32 = -22;

/// Size of `struct sockaddr_in`. The kernel refuses a shorter IPv4 address later on anyway.
const SOCKADDR_IN_LEN: i32 = 16;

/// The start of a socket address, which is all these hooks need of it. For IPv4 that is the
/// family (2 bytes, native order), the port (2 bytes, big endian) and the address (4 bytes).
type AddressHead = [u8; 8];

#[lsm(hook = "socket_connect")]
pub fn socket_connect(ctx: LsmContext) -> i32 {
    let Some(subject) = Subject::current() else {
        return ALLOW;
    };
    let mut report = Report::new(Hook::SocketConnect, rights::CONNECT, &subject);
    judge(ctx.arg(1), ctx.arg(2), &subject, &mut report);
    report.finish(&subject)
}

#[lsm(hook = "socket_sendmsg")]
pub fn socket_sendmsg(ctx: LsmContext) -> i32 {
    let Some(subject) = Subject::current() else {
        return ALLOW;
    };
    let msg: *const u8 = ctx.arg(1);
    let mut report = Report::new(Hook::SocketSendmsg, rights::CONNECT, &subject);

    // `msg->msg_name`: the destination, already copied into kernel memory, or null.
    let name_field = msg.wrapping_add(MSGHDR_MSG_NAME_OFFSET.load() as usize);
    // SAFETY: the helper copies from kernel memory with fault handling, so even a wrong address
    // cannot crash anything: it returns an error.
    match unsafe { bpf_probe_read_kernel(name_field.cast::<usize>()) } {
        // No destination: the socket is connected, and the connection was judged.
        Ok(0) => return ALLOW,
        Ok(address) => {
            let len_field = msg.wrapping_add(MSGHDR_MSG_NAMELEN_OFFSET.load() as usize);
            // SAFETY: as above.
            match unsafe { bpf_probe_read_kernel(len_field.cast::<i32>()) } {
                Ok(len) => judge(address as *const AddressHead, len, &subject, &mut report),
                Err(error) => report.error = error,
            }
        }
        Err(error) => report.error = error,
    }
    report.finish(&subject)
}

/// Fills in `report` for a destination of `len` bytes at `address`, in kernel memory.
/// Returning early leaves the refusal the report starts with in place.
fn judge(address: *const AddressHead, len: i32, subject: &Subject, report: &mut Report) {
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
        // For `connect` this is not a destination: it dissolves an existing connection. For a
        // send it is one, because UDP reads an address without a family as an IPv4 address.
        // No program has a reason to send that way, so there it is refused, by the last arm.
        family::UNSPEC if matches!(report.hook, Hook::SocketConnect) => {
            report.verdict = Verdict::Allow;
        }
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
