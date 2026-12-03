//! The eBPF enforcer from the outside: capabilities in, confined processes out.
//!
//! Like `kernel.rs`, these tests load real eBPF programs and are ignored by default. Run them
//! with `just test-kernel`, inside a throwaway virtual machine.
//!
//! The tests run as root, as the harness does. Tool processes run as `nobody`, an ordinary user,
//! unless a test is about what even root may not do inside a sandbox.

#![expect(
    clippy::unwrap_used,
    reason = "helpers shared by tests may panic the way tests do"
)]

use std::{
    collections::BTreeSet,
    fs,
    io::{BufRead as _, BufReader, Read as _, Write as _},
    net::{Ipv4Addr, TcpListener, TcpStream, UdpSocket},
    os::unix::{
        fs::{PermissionsExt as _, chown},
        net::UnixListener,
        process::ExitStatusExt as _,
    },
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

use tempfile::TempDir;
use tessera_cap::{
    AbsPath, Access, Capability, CapabilityId, CapabilityStore, Holder, PathScope, Resource,
    Rights, ToolCallId,
};
use tessera_enforcer::{
    CallEvent, CgroupEnforcer, EbpfConfig, EbpfEnforcer, Enforcer, Hook, Mode, Sandbox, User,
    Verdict,
};

/// The user and group `nobody`.
const NOBODY: User = User::new(65534, 65534);

const CALL: ToolCallId = ToolCallId::new(1);
const HOLDER: Holder = Holder::Call(CALL);

/// An enforcer, a capability store, and a directory of test files an ordinary user can reach.
struct Fixture {
    enforcer: EbpfEnforcer,
    store: CapabilityStore,
    dir: PathBuf,
    _tempdir: TempDir,
}

impl Fixture {
    fn new(name: &str, configure: impl FnOnce(&mut EbpfConfig)) -> Self {
        let mut config =
            EbpfConfig::new(format!("test-{name}-{}", std::process::id()), Some(NOBODY));
        config.mode = Mode::Enforce;
        configure(&mut config);
        let enforcer = EbpfEnforcer::start(&config).unwrap();

        let tempdir = tempfile::tempdir().unwrap();
        fs::set_permissions(tempdir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let dir = tempdir.path().canonicalize().unwrap();

        // What any dynamically linked program needs before its first own instruction.
        let mut store = CapabilityStore::new();
        store
            .mint(HOLDER, subtree("/usr"), Rights::READ | Rights::EXEC)
            .unwrap();
        store
            .mint(HOLDER, exact("/etc/ld.so.cache"), Rights::READ)
            .unwrap();
        Self {
            enforcer,
            store,
            dir,
            _tempdir: tempdir,
        }
    }

    /// Creates a file that `nobody` owns.
    fn file(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.dir.join(name);
        fs::write(&path, contents).unwrap();
        chown(&path, Some(NOBODY.uid()), Some(NOBODY.gid())).unwrap();
        path
    }

    /// Creates a directory that `nobody` owns, so that ordinary permissions let a tool process
    /// add and remove its entries, and what stops it can only be the kernel side.
    fn directory(&self, name: &str) -> PathBuf {
        let path = self.dir.join(name);
        fs::create_dir(&path).unwrap();
        chown(&path, Some(NOBODY.uid()), Some(NOBODY.gid())).unwrap();
        path
    }

    fn grant(&mut self, resource: Resource, rights: Rights) -> CapabilityId {
        self.store.mint(HOLDER, resource, rights).unwrap()
    }

    /// The capabilities the call holds right now.
    fn capabilities(&self) -> Vec<Capability> {
        self.store.held_by(HOLDER).cloned().collect()
    }

    fn begin(&self) -> Sandbox {
        self.enforcer
            .begin_call(CALL, &self.capabilities())
            .unwrap()
    }

    /// Pushes the store's current state to the kernel.
    fn update(&self) {
        self.enforcer
            .update_call(CALL, &self.capabilities())
            .unwrap();
    }

    fn events(&self) -> Vec<CallEvent> {
        let events = self.enforcer.take_events().unwrap().events;
        for event in &events {
            assert_eq!(
                event.event.error, None,
                "a hook failed internally: {event:?}"
            );
        }
        events
    }
}

fn subtree(path: impl AsRef<Path>) -> Resource {
    Resource::subtree(AbsPath::new(path).unwrap())
}

fn exact(path: impl AsRef<Path>) -> Resource {
    Resource::exact(AbsPath::new(path).unwrap())
}

fn quiet(command: &mut Command) -> &mut Command {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
}

fn run(sandbox: &Sandbox, program: &str, args: &[&Path]) -> ExitStatus {
    quiet(sandbox.command(program).unwrap().args(args))
        .status()
        .unwrap()
}

/// Whether a process in the sandbox can open `path` for reading.
fn can_read(sandbox: &Sandbox, path: &Path) -> bool {
    run(sandbox, "cat", &[path]).success()
}

/// Whether a process in the sandbox can open `path` for writing. `tee -a` with empty input opens
/// the file for appending and changes nothing.
fn can_write(sandbox: &Sandbox, path: &Path) -> bool {
    run(sandbox, "tee", &[Path::new("-a"), path]).success()
}

/// Whether a process in the sandbox can connect to a TCP port on this machine. Bash opens the
/// connection itself when a redirection names `/dev/tcp/<host>/<port>`.
fn can_connect(sandbox: &Sandbox, host: &str, port: u16) -> bool {
    quiet(
        sandbox
            .command("bash")
            .unwrap()
            .args(["-c", r#"exec 3<>"/dev/tcp/$0/$1""#, host])
            .arg(port.to_string()),
    )
    .status()
    .unwrap()
    .success()
}

/// Runs a line of Python in the sandbox, with `args` as `sys.argv[1:]`. For system calls no
/// ordinary program makes on request: `truncate` by path, and `ptrace`.
fn python(sandbox: &Sandbox, code: &str, args: &[&Path]) -> ExitStatus {
    quiet(
        sandbox
            .command("python3")
            .unwrap()
            .args(["-c", code])
            .args(args),
    )
    .status()
    .unwrap()
}

/// `truncate(2)` by path. The `truncate` program opens the file and cuts it through the
/// descriptor, which is an open and not this system call.
const TRUNCATE: &str = "import os, sys; os.truncate(sys.argv[1], 0)";

/// `ptrace(PTRACE_ATTACH, pid)`: ask for control over another process, as a debugger does.
const ATTACH: &str = "import ctypes, sys; libc = ctypes.CDLL(None); \
                      sys.exit(0 if libc.ptrace(16, int(sys.argv[1]), 0, 0) == 0 else 1)";

/// One datagram (UDP) to the port given, from a socket that was never connected.
const SEND_DATAGRAM: &str = "import socket, sys; socket.socket(socket.AF_INET, \
                             socket.SOCK_DGRAM).sendto(b'x', ('127.0.0.1', int(sys.argv[1])))";

/// The same from an IPv6 socket, to the IPv4 address written as an IPv6 one.
const SEND_DATAGRAM_V6: &str = "import socket, sys; socket.socket(socket.AF_INET6, \
                                socket.SOCK_DGRAM).sendto(b'x', ('::ffff:127.0.0.1', \
                                int(sys.argv[1])))";

/// The same datagram as [`SEND_DATAGRAM`], with an address that claims no family
/// (`AF_UNSPEC`). UDP takes such an address for an IPv4 one. Python's own `sendto` cannot
/// write it, so this calls the C library.
const SEND_DATAGRAM_NO_FAMILY: &str = "import ctypes, socket, struct, sys\ns = \
                                       socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\naddress \
                                       = struct.pack('=H', 0) + struct.pack('!H', \
                                       int(sys.argv[1])) + socket.inet_aton('127.0.0.1') + \
                                       bytes(8)\nsent = ctypes.CDLL(None).sendto(s.fileno(), \
                                       b'x', 1, 0, address, 16)\nsys.exit(0 if sent == 1 else 1)";

/// A send on a TCP socket that was never connected, with the flag that makes the kernel
/// connect it on the way (TCP Fast Open).
const SEND_FAST_OPEN: &str = "import socket, sys; socket.socket().sendto(b'x', \
                              socket.MSG_FASTOPEN, ('127.0.0.1', int(sys.argv[1])))";

/// The ordinary way: connect, then send.
const CONNECT_AND_SEND: &str = "import socket, sys; s = socket.socket(); s.connect(('127.0.0.1', \
                                int(sys.argv[1]))); s.send(b'x')";

/// A UDP socket on the loopback address, and its port as an argument for [`python`].
fn datagram_socket() -> (UdpSocket, PathBuf) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.set_nonblocking(true).unwrap();
    let port = socket.local_addr().unwrap().port();
    (socket, PathBuf::from(port.to_string()))
}

/// A TCP listener on the loopback address, and its port as an argument for [`python`].
fn listener() -> (TcpListener, PathBuf) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, PathBuf::from(port.to_string()))
}

/// How many datagrams have arrived at `socket`. On the loopback address a datagram is there
/// by the time its sender has exited.
fn datagrams(socket: &UdpSocket) -> usize {
    let mut datagram = [0; 16];
    std::iter::from_fn(|| socket.recv_from(&mut datagram).ok()).count()
}

/// Whether a connection is waiting at `listener`.
fn connected(listener: &TcpListener) -> bool {
    listener.accept().is_ok()
}

/// The capability to connect to `port` of the loopback address, where `port` is what
/// [`datagram_socket`] and [`listener`] return.
fn endpoint(port: &Path) -> Resource {
    Resource::Net {
        addr: Ipv4Addr::LOCALHOST,
        port: Some(port.to_str().unwrap().parse().unwrap()),
    }
}

/// The events of `socket_sendmsg`: the verdict, and the family and port of the destination.
fn sends(events: &[CallEvent]) -> Vec<(Verdict, u16, u16)> {
    events
        .iter()
        .filter(|event| event.event.hook == Hook::SocketSendmsg)
        .map(|event| {
            let peer = event.event.peer.unwrap();
            (event.event.verdict, peer.family, peer.port)
        })
        .collect()
}

/// The events of `ptrace_access_check`, as the rights each reports: none for a request for
/// control, read for a look.
fn looks_and_attaches(events: &[CallEvent]) -> Vec<u8> {
    events
        .iter()
        .filter(|event| event.event.hook == Hook::PtraceAccessCheck)
        .map(|event| event.event.rights)
        .collect()
}

/// The events of one hook, as the directory or file each is about and its verdict.
fn reported(events: &[CallEvent], hook: Hook) -> Vec<(&Path, Verdict)> {
    events
        .iter()
        .filter(|event| event.event.hook == hook)
        .map(|event| (event.event.path.as_path(), event.event.verdict))
        .collect()
}

/// What [`reported`] returns for one operation that audit mode let through.
fn would_deny(path: &Path) -> Vec<(&Path, Verdict)> {
    vec![(path, Verdict::WouldDeny)]
}

/// A process outside every sandbox, for a sandboxed one to reach for. Killed when dropped.
struct Bystander(Child);

impl Bystander {
    fn start() -> Self {
        Self(quiet(Command::new("sleep").arg("600")).spawn().unwrap())
    }

    fn pid(&self) -> PathBuf {
        PathBuf::from(self.0.id().to_string())
    }
}

impl Drop for Bystander {
    fn drop(&mut self) {
        self.0.kill().ok();
        self.0.wait().ok();
    }
}

/// Waits for `child`, but not forever: a test that hangs in the VM says nothing.
fn wait(mut child: Child) -> ExitStatus {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() > deadline {
            child.kill().unwrap();
        }
        assert!(
            Instant::now() <= deadline,
            "the process did not finish in time"
        );
        std::thread::yield_now();
    }
}

/// Invariant 4 of the capability model, against the real kernel: what `check` says in user space
/// is what happens to a process.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn a_call_can_do_what_its_capabilities_say_and_nothing_else() {
    let mut fixture = Fixture::new("capabilities", |_| {});
    let readable = fixture.file("readable.txt", "r\n");
    let writable = fixture.file("writable.txt", "w\n");
    let untouchable = fixture.file("untouchable.txt", "u\n");
    fixture.grant(exact(&readable), Rights::READ);
    fixture.grant(exact(&writable), Rights::READ | Rights::WRITE);
    let sandbox = fixture.begin();

    let mut outcomes = Vec::new();
    for path in [&readable, &writable, &untouchable] {
        let read = can_read(&sandbox, path);
        let write = can_write(&sandbox, path);
        assert_eq!(
            read,
            fixture.store.check(
                HOLDER,
                &Access::File {
                    path,
                    rights: Rights::READ
                }
            ),
            "{path:?}"
        );
        assert_eq!(
            write,
            fixture.store.check(
                HOLDER,
                &Access::File {
                    path,
                    rights: Rights::WRITE
                }
            ),
            "{path:?}"
        );
        outcomes.push((read, write));
    }
    // Not vacuous: the three files really differ.
    assert_eq!(outcomes, [(true, false), (true, true), (false, false)]);

    // Every refusal is reported, with the call it belongs to.
    let events = fixture.events();
    let refused: Vec<&Path> = events
        .iter()
        .map(|event| event.event.path.as_path())
        .collect();
    assert_eq!(refused, [&readable, &untouchable, &untouchable]);
    for event in &events {
        assert_eq!(event.call, Some(CALL));
        assert_eq!(event.event.hook, Hook::FileOpen);
        assert_eq!(event.event.verdict, Verdict::Deny);
    }

    fixture.enforcer.end_call(sandbox).unwrap();
}

#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn tool_processes_run_as_the_configured_user() {
    let fixture = Fixture::new("user", |_| {});
    let sandbox = fixture.begin();

    let output = sandbox
        .command("id")
        .unwrap()
        .arg("-u")
        .stderr(Stdio::null())
        .output()
        .unwrap();

    assert!(output.status.success());
    assert_eq!(
        String::from_utf8_lossy(&output.stdout).trim(),
        NOBODY.uid().to_string()
    );
    fixture.enforcer.end_call(sandbox).unwrap();
}

/// The property no sandbox that is fixed at process start has: a process that is already running
/// gains and loses access while it runs.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn a_running_process_gains_and_loses_access_as_capabilities_change() {
    let mut fixture = Fixture::new("dynamic", |_| {});
    let file = fixture.file("data.txt", "data\n");
    let sandbox = fixture.begin();

    // Started without access: the shell keeps trying to open the file until it works.
    let waiting_for_access = quiet(
        sandbox
            .command("sh")
            .unwrap()
            .args(["-c", r#"until read -r line < "$0"; do sleep 0.02; done"#])
            .arg(&file),
    )
    .spawn()
    .unwrap();
    assert!(!can_read(&sandbox, &file));

    let capability = fixture.grant(exact(&file), Rights::READ);
    fixture.update();

    assert!(wait(waiting_for_access).success());

    // Started with access: the shell keeps opening the file for as long as it works.
    let using_access = quiet(
        sandbox
            .command("sh")
            .unwrap()
            .args(["-c", r#"while read -r line < "$0"; do sleep 0.02; done"#])
            .arg(&file),
    )
    .spawn()
    .unwrap();
    assert!(can_read(&sandbox, &file));

    fixture.store.revoke(capability).unwrap();
    fixture.update();

    assert!(wait(using_access).success());
    assert!(!can_read(&sandbox, &file));
    fixture.enforcer.end_call(sandbox).unwrap();
}

#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn connecting_needs_a_capability_for_the_endpoint() {
    let mut fixture = Fixture::new("connect", |_| {});
    let granted = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let other = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let granted_port = granted.local_addr().unwrap().port();
    let other_port = other.local_addr().unwrap().port();
    let endpoint = Resource::Net {
        addr: Ipv4Addr::LOCALHOST,
        port: Some(granted_port),
    };
    let capability = fixture.grant(endpoint, Rights::CONNECT);
    let sandbox = fixture.begin();

    assert!(can_connect(&sandbox, "127.0.0.1", granted_port));
    assert!(!can_connect(&sandbox, "127.0.0.1", other_port));
    // IPv6 is refused whatever the address: there are no capabilities for it.
    assert!(!can_connect(&sandbox, "::1", granted_port));

    let events = fixture.events();
    let connects: Vec<_> = events
        .iter()
        .filter(|event| event.event.hook == Hook::SocketConnect)
        .collect();
    assert_eq!(connects.len(), 2, "{events:#?}");
    let refused = connects[0].event.peer.unwrap();
    assert_eq!(
        (refused.addr, refused.port),
        (Ipv4Addr::LOCALHOST, other_port)
    );
    assert_eq!(connects[0].event.verdict, Verdict::Deny);
    assert_eq!(connects[1].event.peer.unwrap().family, 10, "AF_INET6");

    // A capability for every port of the address covers the other listener too.
    fixture.grant(
        Resource::Net {
            addr: Ipv4Addr::LOCALHOST,
            port: None,
        },
        Rights::CONNECT,
    );
    fixture.update();
    assert!(can_connect(&sandbox, "127.0.0.1", other_port));

    // And without any capability for the address, nothing connects.
    let all: Vec<_> = fixture
        .store
        .held_by(HOLDER)
        .map(|capability| capability.id)
        .collect();
    for id in all.into_iter().filter(|id| *id >= capability) {
        fixture.store.revoke(id).unwrap();
    }
    fixture.update();
    assert!(!can_connect(&sandbox, "127.0.0.1", granted_port));

    fixture.enforcer.end_call(sandbox).unwrap();
}

/// A destination can be reached without `connect`: the send names it. Such a send is judged
/// like a connection.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn a_send_that_names_its_destination_needs_a_capability_for_it() {
    let mut fixture = Fixture::new("send", |_| {});
    let (granted, granted_port) = datagram_socket();
    let (other, other_port) = datagram_socket();
    let (granted_listener, granted_tcp) = listener();
    let (other_listener, other_tcp) = listener();
    fixture.grant(endpoint(&granted_port), Rights::CONNECT);
    fixture.grant(endpoint(&granted_tcp), Rights::CONNECT);
    let sandbox = fixture.begin();

    // A datagram, and a TCP socket that the kernel connects inside the send.
    assert!(python(&sandbox, SEND_DATAGRAM, &[&granted_port]).success());
    assert!(!python(&sandbox, SEND_DATAGRAM, &[&other_port]).success());
    assert!(python(&sandbox, SEND_FAST_OPEN, &[&granted_tcp]).success());
    assert!(!python(&sandbox, SEND_FAST_OPEN, &[&other_tcp]).success());
    // Neither another family nor none gets around it, whatever the port.
    assert!(!python(&sandbox, SEND_DATAGRAM_V6, &[&granted_port]).success());
    assert!(!python(&sandbox, SEND_DATAGRAM_NO_FAMILY, &[&granted_port]).success());

    assert_eq!((datagrams(&granted), datagrams(&other)), (1, 0));
    assert!(connected(&granted_listener));
    assert!(!connected(&other_listener));

    let port = |port: &Path| port.to_str().unwrap().parse::<u16>().unwrap();
    let refused = [
        (Verdict::Deny, 2, port(&other_port)),
        (Verdict::Deny, 2, port(&other_tcp)),
        (Verdict::Deny, 10, 0),
        (Verdict::Deny, 0, 0),
    ];
    assert_eq!(sends(&fixture.events()), refused);

    // A send on a connected socket names no destination and is not judged again: with
    // allowed operations reported too, the connection shows up and the send does not.
    fixture.enforcer.end_call(sandbox).unwrap();
    drop(fixture);
    let mut fixture = Fixture::new("send-connected", |config| config.report_allows = true);
    fixture.grant(endpoint(&granted_tcp), Rights::CONNECT);
    let sandbox = fixture.begin();
    assert!(python(&sandbox, CONNECT_AND_SEND, &[&granted_tcp]).success());
    let events = fixture.events();
    let hooks: Vec<Hook> = events
        .iter()
        .map(|event| event.event.hook)
        .filter(|hook| hook.has_peer())
        .collect();
    assert_eq!(hooks, [Hook::SocketConnect]);

    fixture.enforcer.end_call(sandbox).unwrap();
}

#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn unix_sockets_are_refused_unless_the_run_allows_them() {
    const CONNECT: &str = "import socket, sys; socket.socket(socket.AF_UNIX).connect(sys.argv[1])";
    for allowed in [false, true] {
        let fixture = Fixture::new("unix", |config| config.allow_unix_sockets = allowed);
        let socket = fixture.dir.join("socket");
        let _listener = UnixListener::bind(&socket).unwrap();
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o777)).unwrap();
        let sandbox = fixture.begin();

        let status = quiet(
            sandbox
                .command("python3")
                .unwrap()
                .args(["-c", CONNECT])
                .arg(&socket),
        )
        .status()
        .unwrap();

        assert_eq!(status.success(), allowed);
        let events = fixture.events();
        let refused = events
            .iter()
            .filter(|event| event.event.hook == Hook::SocketConnect)
            .count();
        assert_eq!(refused, usize::from(!allowed), "{events:#?}");
        fixture.enforcer.end_call(sandbox).unwrap();
    }
}

/// New hooks start in audit mode: they report and stop nothing.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn audit_mode_reports_what_the_new_hooks_would_refuse() {
    let fixture = Fixture::new("audit", |config| {
        config.mode = Mode::Audit;
        config.user = None;
    });
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let sandbox = fixture.begin();

    assert!(can_connect(
        &sandbox,
        "127.0.0.1",
        listener.local_addr().unwrap().port()
    ));
    assert!(run(&sandbox, "bpftool", &[Path::new("map"), Path::new("list")]).success());
    assert!(
        run(
            &sandbox,
            "unshare",
            &[Path::new("--user"), Path::new("true")]
        )
        .success()
    );

    let bystander = Bystander::start();
    let exe = Path::new("/proc").join(bystander.pid()).join("exe");
    assert!(python(&sandbox, ATTACH, &[&bystander.pid()]).success());
    assert!(run(&sandbox, "readlink", &[&exe]).success());

    // Two sends that name a destination. The second shows what the hook's rule for an
    // address without a family rests on: the datagram arrives.
    let (socket, port) = datagram_socket();
    assert!(python(&sandbox, SEND_DATAGRAM, &[&port]).success());
    assert!(python(&sandbox, SEND_DATAGRAM_NO_FAMILY, &[&port]).success());
    assert_eq!(datagrams(&socket), 2);

    let events = fixture.events();
    let port: u16 = port.to_str().unwrap().parse().unwrap();
    assert_eq!(
        sends(&events),
        [(Verdict::WouldDeny, 2, port), (Verdict::WouldDeny, 0, 0)]
    );
    // The request for control, then the look.
    assert_eq!(looks_and_attaches(&events), [0, Rights::READ.bits()]);
    for hook in [
        Hook::SocketConnect,
        Hook::Bpf,
        Hook::UsernsCreate,
        Hook::PtraceAccessCheck,
        Hook::SocketSendmsg,
    ] {
        let reported = events.iter().find(|event| event.event.hook == hook);
        let reported = reported.unwrap_or_else(|| panic!("no event for {hook:?}: {events:#?}"));
        assert_eq!(reported.event.verdict, Verdict::WouldDeny);
    }
    fixture.enforcer.end_call(sandbox).unwrap();
}

/// The `path_*` hooks in audit mode: every change to a directory the call holds nothing on goes
/// through, which also shows that ordinary permissions allow it, and every one is reported
/// with the directory (for `truncate`, the file) it concerns.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn audit_mode_lets_changes_to_a_directory_through_and_reports_them() {
    let fixture = Fixture::new("audit-paths", |config| config.mode = Mode::Audit);
    let dir = fixture.directory("dir");
    let file = fixture.file("dir/file.txt", "contents\n");
    let doomed = fixture.file("dir/doomed.txt", "d\n");
    let sandbox = fixture.begin();

    assert!(run(&sandbox, "mkdir", &[&dir.join("new")]).success());
    assert!(run(&sandbox, "rmdir", &[&dir.join("new")]).success());
    assert!(run(&sandbox, "unlink", &[&doomed]).success());
    assert!(run(&sandbox, "ln", &[Path::new("-s"), &file, &dir.join("soft")]).success());
    assert!(run(&sandbox, "ln", &[&file, &dir.join("hard")]).success());
    assert!(run(&sandbox, "mv", &[&dir.join("hard"), &dir.join("moved")]).success());
    assert!(python(&sandbox, TRUNCATE, &[&file]).success());

    assert!(!doomed.exists());
    assert!(dir.join("soft").is_symlink());
    assert!(dir.join("moved").is_file());
    assert_eq!(fs::read_to_string(&file).unwrap(), "");

    let events = fixture.events();
    for hook in [
        Hook::PathMkdir,
        Hook::PathRmdir,
        Hook::PathUnlink,
        Hook::PathSymlink,
    ] {
        assert_eq!(reported(&events, hook), would_deny(&dir), "{hook:?}");
    }
    // A rename is judged twice: the directory the entry leaves and the one it arrives in.
    assert_eq!(
        reported(&events, Hook::PathRename),
        [would_deny(&dir), would_deny(&dir)].concat()
    );
    assert_eq!(reported(&events, Hook::PathTruncate), would_deny(&file));
    // A hard link is refused without a lookup, so its event names no path.
    assert_eq!(reported(&events, Hook::PathLink), would_deny(Path::new("")));
    fixture.enforcer.end_call(sandbox).unwrap();
}

/// The rule of the `path_*` hooks: the entries of a directory change only if the call may write
/// to the directory. Being allowed to read a file does not make it deletable.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn the_entries_of_a_directory_change_only_where_the_call_may_write() {
    let mut fixture = Fixture::new("paths", |_| {});
    let mine = fixture.directory("mine");
    let theirs = fixture.directory("theirs");
    for dir in ["mine", "theirs"] {
        fixture.file(&format!("{dir}/file.txt"), "contents\n");
        fixture.file(&format!("{dir}/other.txt"), "o\n");
        fixture.directory(&format!("{dir}/empty"));
    }
    fixture.grant(subtree(&mine), Rights::READ | Rights::WRITE);
    fixture.grant(subtree(&theirs), Rights::READ);
    let sandbox = fixture.begin();

    // Each of these is one system call on one directory.
    let attempt = |dir: &Path| {
        [
            run(&sandbox, "mkdir", &[&dir.join("new")]),
            run(&sandbox, "rmdir", &[&dir.join("empty")]),
            run(&sandbox, "unlink", &[&dir.join("other.txt")]),
            run(
                &sandbox,
                "ln",
                &[Path::new("-s"), Path::new("file.txt"), &dir.join("soft")],
            ),
            run(&sandbox, "mv", &[&dir.join("file.txt"), &dir.join("moved")]),
        ]
        .map(|status| status.success())
    };

    assert_eq!(attempt(&mine), [true; 5]);
    assert_eq!(fixture.events().len(), 0);

    assert_eq!(attempt(&theirs), [false; 5]);
    assert!(can_read(&sandbox, &theirs.join("file.txt")));
    assert!(theirs.join("other.txt").is_file());
    assert!(theirs.join("empty").is_dir());
    assert!(!theirs.join("new").exists());
    let events = fixture.events();
    for hook in [
        Hook::PathMkdir,
        Hook::PathRmdir,
        Hook::PathUnlink,
        Hook::PathSymlink,
        Hook::PathRename,
    ] {
        assert_eq!(
            reported(&events, hook),
            [(theirs.as_path(), Verdict::Deny)],
            "{hook:?}"
        );
    }

    // A rename needs both directories: nothing moves out of the one that may only be read, and
    // nothing moves into it. The event names the directory that stood in the way.
    assert!(
        !run(
            &sandbox,
            "mv",
            &[&theirs.join("file.txt"), &mine.join("taken")]
        )
        .success()
    );
    assert!(
        !run(
            &sandbox,
            "mv",
            &[&mine.join("moved"), &theirs.join("planted")]
        )
        .success()
    );
    assert!(theirs.join("file.txt").is_file());
    assert!(mine.join("moved").is_file());
    assert_eq!(
        reported(&fixture.events(), Hook::PathRename),
        [(theirs.as_path(), Verdict::Deny); 2]
    );
    fixture.enforcer.end_call(sandbox).unwrap();
}

/// `truncate(2)` destroys a file's contents without opening it.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn cutting_a_file_by_its_path_needs_the_write_right() {
    let mut fixture = Fixture::new("truncate", |_| {});
    let readable = fixture.file("readable.txt", "keep me\n");
    let writable = fixture.file("writable.txt", "cut me\n");
    fixture.grant(exact(&readable), Rights::READ);
    fixture.grant(exact(&writable), Rights::READ | Rights::WRITE);
    let sandbox = fixture.begin();

    assert!(!python(&sandbox, TRUNCATE, &[&readable]).success());
    assert!(python(&sandbox, TRUNCATE, &[&writable]).success());

    assert_eq!(fs::read_to_string(&readable).unwrap(), "keep me\n");
    assert_eq!(fs::read_to_string(&writable).unwrap(), "");
    assert_eq!(
        reported(&fixture.events(), Hook::PathTruncate),
        [(readable.as_path(), Verdict::Deny)]
    );
    fixture.enforcer.end_call(sandbox).unwrap();
}

/// A second name for a file would be a second path to it, and capabilities name paths. Refused
/// even where the call may write, and even between two files it may read.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn a_hard_link_is_refused_wherever_it_would_go() {
    let mut fixture = Fixture::new("link", |_| {});
    let dir = fixture.directory("dir");
    let file = fixture.file("dir/file.txt", "contents\n");
    fixture.grant(subtree(&dir), Rights::READ | Rights::WRITE);
    let sandbox = fixture.begin();

    // The same command works for the same user outside the sandbox.
    let outside = quiet(
        Command::new("setpriv")
            .args([
                "--reuid",
                "65534",
                "--regid",
                "65534",
                "--clear-groups",
                "ln",
            ])
            .args([&file, &dir.join("outside")]),
    )
    .status()
    .unwrap();
    assert!(outside.success());

    assert!(!run(&sandbox, "ln", &[&file, &dir.join("inside")]).success());
    assert!(!dir.join("inside").exists());
    assert_eq!(
        reported(&fixture.events(), Hook::PathLink),
        [(Path::new(""), Verdict::Deny)]
    );
    fixture.enforcer.end_call(sandbox).unwrap();
}

/// What stays forbidden even for root, and whatever capabilities the call holds.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn bpf_user_namespaces_and_reaching_another_process_are_refused_even_to_root() {
    let fixture = Fixture::new("never", |config| config.user = None);
    let bpftool = [Path::new("map"), Path::new("list")];
    let unshare = [Path::new("--user"), Path::new("true")];

    // Both work for a root process outside the sandbox, so a failure inside means the hook.
    assert!(
        quiet(Command::new("bpftool").args(bpftool))
            .status()
            .unwrap()
            .success()
    );
    assert!(
        quiet(Command::new("unshare").args(unshare))
            .status()
            .unwrap()
            .success()
    );

    let sandbox = fixture.begin();
    assert!(!run(&sandbox, "bpftool", &bpftool).success());
    assert!(!run(&sandbox, "unshare", &unshare).success());

    // Control over a process outside the sandbox would be a way out of it. So would a look:
    // what lets a process read `/proc/<pid>/exe` lets it open `/proc/<pid>/fd/<n>`, which
    // is a file the other process has open.
    let bystander = Bystander::start();
    let exe = Path::new("/proc").join(bystander.pid()).join("exe");
    assert!(!python(&sandbox, ATTACH, &[&bystander.pid()]).success());
    assert!(!run(&sandbox, "readlink", &[&exe]).success());
    // The processes of one call may look at each other: `$!` is the shell's own child.
    let sibling = [
        Path::new("-c"),
        Path::new("sleep 5 & readlink /proc/$!/exe"),
    ];
    assert!(run(&sandbox, "sh", &sibling).success());

    let events = fixture.events();
    assert_eq!(looks_and_attaches(&events), [0, Rights::READ.bits()]);
    for hook in [Hook::Bpf, Hook::UsernsCreate, Hook::PtraceAccessCheck] {
        let refused = events.iter().find(|event| event.event.hook == hook);
        let refused = refused.unwrap_or_else(|| panic!("no event for {hook:?}: {events:#?}"));
        assert_eq!(refused.event.verdict, Verdict::Deny);
        assert_eq!(refused.call, Some(CALL));
    }
    fixture.enforcer.end_call(sandbox).unwrap();
}

#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn ending_a_call_kills_its_processes_and_removes_its_cgroup() {
    let fixture = Fixture::new("end", |_| {});
    let run_cgroup =
        Path::new("/sys/fs/cgroup/tessera").join(format!("test-end-{}", std::process::id()));
    let call_cgroup = run_cgroup.join("call-1");
    let sandbox = fixture.begin();
    // A shell that starts a child of its own: both must go.
    let mut child = quiet(
        sandbox
            .command("sh")
            .unwrap()
            .args(["-c", "sleep 600 & sleep 600"]),
    )
    .spawn()
    .unwrap();
    assert!(call_cgroup.is_dir());

    fixture.enforcer.end_call(sandbox).unwrap();

    assert_eq!(child.wait().unwrap().signal(), Some(9));
    assert!(!call_cgroup.exists());
    // The same call number can be used again, and the run's cgroup goes with the enforcer.
    let again = fixture.begin();
    assert!(call_cgroup.is_dir());
    drop(again);
    drop(fixture);
    assert!(!run_cgroup.exists());
}

/// The baseline of the benchmarks: a cgroup like a call's, beside the calls' own, that the
/// programs were never told about. With the kernel side loaded and enforcing, a process in it
/// is left alone (the first test every hook makes), and a call of the kernel side right beside
/// it is still confined.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn a_cgroup_the_programs_were_not_told_about_is_left_alone() {
    let fixture = Fixture::new("beside", |_| {});
    let file = fixture.file("unnamed.txt", "nobody was granted this\n");
    let root = Path::new("/sys/fs/cgroup/tessera");
    let run = format!("test-plain-{}", std::process::id());
    let plain = CgroupEnforcer::start(root, &run, Some(NOBODY)).unwrap();
    let call_cgroup = root.join(&run).join("call-1");

    // No capability at all, and everything works: nothing is judged.
    let outside = plain.begin_call(CALL, &[]).unwrap();
    assert!(call_cgroup.is_dir());
    assert!(can_read(&outside, &file));
    plain.update_call(CALL, &[]).unwrap();
    // Confined, the same file is out of reach.
    let inside = fixture.begin();
    assert!(!can_read(&inside, &file));
    let refusals = fixture.enforcer.take_events().unwrap().events;
    assert!(
        refusals.iter().all(|reported| reported.call == Some(CALL)),
        "{refusals:?}"
    );
    assert_eq!(
        reported(&refusals, Hook::FileOpen),
        [(file.as_path(), Verdict::Deny)]
    );
    fixture.enforcer.end_call(inside).unwrap();

    // Ending the call kills what it left running and removes its cgroup, as the kernel
    // side does, and the run's cgroup goes with the enforcer.
    let mut child = quiet(outside.command("sleep").unwrap().arg("600"))
        .spawn()
        .unwrap();
    plain.end_call(outside).unwrap();
    assert_eq!(child.wait().unwrap().signal(), Some(9));
    assert!(!call_cgroup.exists());
    assert!(plain.update_call(CALL, &[]).is_err());
    drop(plain);
    assert!(!root.join(&run).exists());
}

/// A run keeps its cgroup locked while it lives. What a run that died left behind (its
/// cgroups, and a process in one of them) is cleared away when the next enforcer starts, and
/// the cgroups of a run that lives are not touched.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn what_a_dead_run_left_is_cleared_away_and_a_living_run_is_left_alone() {
    let root = Path::new("/sys/fs/cgroup/tessera");
    // A dead run, made by hand: nobody holds its directory.
    let dead = root.join(format!("test-dead-{}", std::process::id()));
    fs::create_dir_all(dead.join("call-7")).unwrap();
    let mut survivor = quiet(Command::new("sleep").arg("600")).spawn().unwrap();
    fs::write(dead.join("call-7/cgroup.procs"), survivor.id().to_string()).unwrap();
    // A living one, with a call that is running.
    let living = Fixture::new("living", |_| {});
    let sandbox = living.begin();
    let mut tool = quiet(sandbox.command("sleep").unwrap().arg("600"))
        .spawn()
        .unwrap();
    let living_cgroup = root.join(format!("test-living-{}/call-1", std::process::id()));
    // The living run started after the dead one was made, and has cleared it away already.
    assert_eq!(survivor.wait().unwrap().signal(), Some(9));
    assert!(!dead.exists());

    // Another enforcer starts beside the living run.
    let other = Fixture::new("other", |_| {});
    assert!(living_cgroup.is_dir());
    assert_eq!(
        tool.try_wait().unwrap(),
        None,
        "the living run's tool was killed"
    );
    drop(other);

    living.enforcer.end_call(sandbox).unwrap();
    assert_eq!(tool.wait().unwrap().signal(), Some(9));
}

/// Opens the file named by the first argument 6,000 times and expects to be refused each time.
const FLOOD: &str = "import sys\nrefused = 0\nfor _ in range(6000):\n    try:\n        \
                     open(sys.argv[1])\n    except PermissionError:\n        refused += 1\n\
                     sys.exit(0 if refused == 6000 else 1)";

/// The event buffer holds a little over 3,000 reports. A process that is refused more often
/// than that while nobody reads loses reports, never decisions, and the loss is counted.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn reports_that_find_the_buffer_full_are_counted() {
    let fixture = Fixture::new("lost", |_| {});
    let secret = fixture.file("secret.txt", "s\n");
    let sandbox = fixture.begin();

    // Every open was refused, also those whose report found no room.
    assert!(python(&sandbox, FLOOD, &[&secret]).success());

    let reports = fixture.enforcer.take_events().unwrap();
    let about_the_secret = |event: &&CallEvent| event.event.path == secret;
    let recorded = reports.events.iter().filter(about_the_secret).count();
    assert!(reports.lost > 0, "{recorded} reports, none lost");
    // Recorded or counted, nothing in between. What Python was refused on its way up came
    // first, when the buffer still had room.
    assert_eq!(recorded as u64 + reports.lost, 6000);
    // A loss is told once.
    assert_eq!(fixture.enforcer.take_events().unwrap().lost, 0);

    fixture.enforcer.end_call(sandbox).unwrap();
}

/// Copies the program named by the first argument into a file that exists only in memory and
/// executes that file: by the name its descriptor has under `/proc`, or, with a second
/// argument, by the descriptor itself (`execveat` with an empty path). Exits with 13 if the
/// kernel says "operation not permitted".
const EXECUTE_FROM_MEMORY: &str = "import os, sys\nfd = os.memfd_create('smuggled')\n\
                                   os.write(fd, open(sys.argv[1], 'rb').read())\ntry:\n    \
                                   os.execve(fd if len(sys.argv) > 2 else '/proc/self/fd/%d' % \
                                   fd, ['true'], {})\nexcept PermissionError:\n    sys.exit(13)";

/// A memory file has no path, and a process can fill one with any program. Without a check it
/// would run what it likes, whatever the `EXEC` right says.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn a_program_in_a_memory_file_is_not_executed() {
    let fixture = Fixture::new("memfd", |_| {});
    let sandbox = fixture.begin();
    let program = Path::new("/usr/bin/true");

    let by_name = python(&sandbox, EXECUTE_FROM_MEMORY, &[program]);
    let by_descriptor = python(&sandbox, EXECUTE_FROM_MEMORY, &[program, Path::new("fd")]);

    assert_eq!((by_name.code(), by_descriptor.code()), (Some(13), Some(13)));
    let events = fixture.events();
    let smuggled: Vec<_> = events
        .iter()
        .filter(|event| event.event.path.to_string_lossy().contains("smuggled"))
        .map(|event| {
            let event = &event.event;
            (
                event.hook,
                event.verdict,
                event.rights,
                event.path.as_path(),
            )
        })
        .collect();
    let refusal = (
        Hook::FileOpen,
        Verdict::Deny,
        Rights::EXEC.bits(),
        Path::new("/memfd:smuggled (deleted)"),
    );
    assert_eq!(smuggled, [refusal, refusal]);

    fixture.enforcer.end_call(sandbox).unwrap();
}

/// The other side of the same rule: a pipe is on a mount of the kernel's own too, and a shell
/// reopens its own pipes by name for `<(...)`. Only executing is refused there.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn a_process_still_reopens_its_own_pipe_by_name() {
    let fixture = Fixture::new("pipe", |_| {});
    let sandbox = fixture.begin();

    let output = sandbox
        .command("bash")
        .unwrap()
        .args(["-c", "cat <(echo through-a-pipe)"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .unwrap();

    assert!(output.status.success());
    assert_eq!(output.stdout, b"through-a-pipe\n");
    fixture.enforcer.end_call(sandbox).unwrap();
}

// The edges of "however the request is made". Each test asks
// for a file by a road that is not an ordinary open of an ordinary path.

/// A name of 200 bytes, the length of one directory in the long paths below.
fn long_name() -> String {
    "d".repeat(200)
}

/// A path longer than the 248 bytes a rule can hold is judged by the rule in front of it.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn a_path_longer_than_a_rule_can_be_is_judged_by_the_rule_above_it() {
    let mut fixture = Fixture::new("long", |_| {});
    let granted = fixture.directory("granted");
    let other = fixture.directory("other");
    let deep = Path::new(&long_name()).join(long_name());
    for dir in [&granted, &other] {
        fs::create_dir_all(dir.join(&deep)).unwrap();
    }
    let inside = fixture.file(&format!("granted/{}/file.txt", deep.display()), "inside\n");
    let outside = fixture.file(&format!("other/{}/file.txt", deep.display()), "outside\n");
    assert!(inside.as_os_str().len() > 400);
    fixture.grant(subtree(&granted), Rights::READ);
    let sandbox = fixture.begin();

    assert!(can_read(&sandbox, &inside));
    assert!(!can_read(&sandbox, &outside));
    assert!(!can_write(&sandbox, &inside));

    fixture.enforcer.end_call(sandbox).unwrap();
}

/// Makes 25 directories of 200 bytes inside each other under the directory given, and a file
/// in the last. No path of that length can be written down: each step is relative.
const DIG: &str = "import os, sys\nos.chdir(sys.argv[1])\nfor _ in range(25):\n    \
                   os.mkdir('d' * 200)\n    os.chdir('d' * 200)\nopen('deep.txt', \
                   'w').write('deep\\n')\n";

/// What the kernel answers when asked to write out a path longer than its limit
/// (`-ENAMETOOLONG`).
const NAME_TOO_LONG: i32 = -36;

/// Walks down the same directories and opens the file.
const DESCEND: &str = "import os, sys\nos.chdir(sys.argv[1])\nfor _ in range(25):\n    \
                       os.chdir('d' * 200)\nopen('deep.txt').read()\n";

/// A file whose path is longer than the kernel will write out (4096 bytes) can still be
/// opened, one step at a time. The program cannot learn its path, so nothing can cover it: the
/// open is refused, in a granted directory as anywhere else.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn a_file_whose_path_the_kernel_cannot_write_out_is_refused() {
    let mut fixture = Fixture::new("deep", |_| {});
    let granted = fixture.directory("granted");
    let dug = quiet(Command::new("python3").args(["-c", DIG]).arg(&granted))
        .status()
        .unwrap();
    assert!(dug.success());
    fixture.grant(subtree(&granted), Rights::READ);
    let sandbox = fixture.begin();

    // The same walk works outside the sandbox.
    let outside = quiet(Command::new("python3").args(["-c", DESCEND]).arg(&granted))
        .status()
        .unwrap();
    assert!(outside.success());
    assert!(!python(&sandbox, DESCEND, &[&granted]).success());

    // Not through `Fixture::events`: this refusal is one with an error, and is meant to be.
    let events = fixture.enforcer.take_events().unwrap().events;
    let failed: Vec<_> = events
        .iter()
        .filter(|event| event.event.error.is_some())
        .collect();
    // More than one: Python lists the directory it stands in when it looks for a module, and
    // that directory has such a path too.
    assert!(!failed.is_empty(), "{events:#?}");
    for refused in failed {
        assert_eq!(refused.event.hook, Hook::FileOpen);
        assert_eq!(refused.event.verdict, Verdict::Deny);
        assert_eq!(refused.event.error, Some(NAME_TOO_LONG), "{refused:?}");
    }
    fixture.enforcer.end_call(sandbox).unwrap();
}

/// Opens the file, deletes it, and opens it again by the name its descriptor has under
/// `/proc`. Exit code 0 if the second open works, 3 if it is refused.
const REOPEN_DELETED: &str = "import os, sys\nfd = os.open(sys.argv[1], os.O_RDONLY)\n\
                              os.unlink(sys.argv[1])\ntry:\n    open('/proc/self/fd/%d' % \
                              fd).read()\nexcept PermissionError:\n    sys.exit(3)\n";

/// The kernel gives a deleted file its old path with a mark behind it. Under a rule for the
/// directory that is still a path in the directory; a rule for the file alone no longer
/// matches, and the open is refused.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn a_deleted_file_is_judged_by_the_path_it_had() {
    let mut fixture = Fixture::new("deleted", |_| {});
    let dir = fixture.directory("dir");
    let in_subtree = fixture.file("dir/in-subtree.txt", "one\n");
    let single = fixture.directory("single");
    let by_name = fixture.file("single/by-name.txt", "two\n");
    fixture.grant(subtree(&dir), Rights::READ | Rights::WRITE);
    fixture.grant(exact(&by_name), Rights::READ);
    // Deleting needs the write right on the directory, and nothing else of it is granted.
    fixture.grant(exact(&single), Rights::WRITE);
    let sandbox = fixture.begin();

    assert_eq!(
        python(&sandbox, REOPEN_DELETED, &[&in_subtree]).code(),
        Some(0)
    );
    assert_eq!(
        python(&sandbox, REOPEN_DELETED, &[&by_name]).code(),
        Some(3)
    );
    assert!(!in_subtree.exists() && !by_name.exists());

    let events = fixture.events();
    let refused: Vec<_> = reported(&events, Hook::FileOpen)
        .into_iter()
        .filter(|(path, _)| path.starts_with(&single))
        .collect();
    let marked = PathBuf::from(format!("{} (deleted)", by_name.display()));
    assert_eq!(refused, [(marked.as_path(), Verdict::Deny)]);
    fixture.enforcer.end_call(sandbox).unwrap();
}

/// Takes a descriptor that stands for the file without opening it (`O_PATH`), then opens the
/// file through the descriptor's name under `/proc`. Exit code 3 if that open is refused.
const REOPEN_O_PATH: &str = "import os, sys\nfd = os.open(sys.argv[1], os.O_PATH)\ntry:\n    \
                             open('/proc/self/fd/%d' % fd).read()\nexcept PermissionError:\n    \
                             sys.exit(3)\n";

/// A descriptor taken with `O_PATH` is no open, and no hook is asked. Reading needs a real
/// open, and that one is judged by the file's path.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn a_file_reached_through_a_path_only_descriptor_is_judged_when_it_is_opened() {
    let mut fixture = Fixture::new("opath", |_| {});
    let secret = fixture.file("secret.txt", "secret\n");
    let allowed = fixture.file("allowed.txt", "allowed\n");
    fixture.grant(exact(&allowed), Rights::READ);
    let sandbox = fixture.begin();

    assert_eq!(python(&sandbox, REOPEN_O_PATH, &[&allowed]).code(), Some(0));
    assert_eq!(python(&sandbox, REOPEN_O_PATH, &[&secret]).code(), Some(3));

    let events = fixture.events();
    let about_secret: Vec<_> = reported(&events, Hook::FileOpen)
        .into_iter()
        .filter(|(path, _)| *path == secret)
        .collect();
    assert_eq!(about_secret, [(secret.as_path(), Verdict::Deny)]);
    fixture.enforcer.end_call(sandbox).unwrap();
}

/// Creates a file without a name in the directory given (`O_TMPFILE`), writes to it, and
/// gives it the name given with `linkat`. Exit code 3 if the file cannot be created, 4 if it
/// cannot be named.
const TMPFILE_AND_LINK: &str = "import os, sys\ntry:\n    fd = os.open(sys.argv[1], os.O_TMPFILE \
                                | os.O_WRONLY, 0o644)\nexcept PermissionError:\n    \
                                sys.exit(3)\nos.write(fd, b'smuggled')\ntry:\n    \
                                os.link('/proc/self/fd/%d' % fd, sys.argv[2], \
                                follow_symlinks=True)\nexcept PermissionError:\n    sys.exit(4)\n";

/// A file without a name can be made where the call may write, and nowhere else. Giving it a
/// name afterwards is a hard link, and those are refused.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn a_file_without_a_name_is_made_only_where_the_call_may_write_and_gets_no_name() {
    let mut fixture = Fixture::new("tmpfile", |_| {});
    let granted = fixture.directory("granted");
    let other = fixture.directory("other");
    fixture.grant(subtree(&granted), Rights::READ | Rights::WRITE);
    let sandbox = fixture.begin();

    let named = granted.join("named");
    assert_eq!(
        python(&sandbox, TMPFILE_AND_LINK, &[&other, &other.join("named")]).code(),
        Some(3)
    );
    assert_eq!(
        python(&sandbox, TMPFILE_AND_LINK, &[&granted, &named]).code(),
        Some(4)
    );
    assert!(!named.exists() && !other.join("named").exists());

    let events = fixture.events();
    assert_eq!(
        reported(&events, Hook::PathLink),
        [(Path::new(""), Verdict::Deny)]
    );
    fixture.enforcer.end_call(sandbox).unwrap();
}

/// Swaps two entries in one step: `renameat2` with `RENAME_EXCHANGE`. Exit code 3 if refused.
const EXCHANGE: &str = "import ctypes, os, sys\nlibc = ctypes.CDLL(None, use_errno=True)\nr = \
                        libc.renameat2(-100, os.fsencode(sys.argv[1]), -100, \
                        os.fsencode(sys.argv[2]), 2)\nsys.exit(0 if r == 0 else 3)\n";

/// An exchange moves an entry out of each directory and into the other. It needs the write
/// right on both, like a rename.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn exchanging_two_entries_needs_the_write_right_on_both_directories() {
    let mut fixture = Fixture::new("exchange", |_| {});
    let granted = fixture.directory("granted");
    fixture.directory("other");
    let mine = fixture.file("granted/mine.txt", "mine\n");
    let also_mine = fixture.file("granted/also-mine.txt", "also mine\n");
    let theirs = fixture.file("other/theirs.txt", "theirs\n");
    fixture.grant(subtree(&granted), Rights::READ | Rights::WRITE);
    let sandbox = fixture.begin();

    assert_eq!(
        python(&sandbox, EXCHANGE, &[&mine, &theirs]).code(),
        Some(3)
    );
    assert_eq!(fs::read_to_string(&mine).unwrap(), "mine\n");
    assert_eq!(fs::read_to_string(&theirs).unwrap(), "theirs\n");
    // Inside the granted directory the same call works.
    assert_eq!(
        python(&sandbox, EXCHANGE, &[&mine, &also_mine]).code(),
        Some(0)
    );
    assert_eq!(fs::read_to_string(&mine).unwrap(), "also mine\n");

    let refused: Vec<Verdict> = reported(&fixture.events(), Hook::PathRename)
        .into_iter()
        .map(|(_, verdict)| verdict)
        .filter(|verdict| *verdict == Verdict::Deny)
        .collect();
    assert_eq!(refused.len(), 1);
    fixture.enforcer.end_call(sandbox).unwrap();
}

/// Asks to write into the memory of the process given with `process_vm_writev`. The address is
/// one no process has, so the call fails either way: with "no permission" (exit code 3) if the
/// kernel refuses the access, with "bad address" (exit code 0) if it got as far as trying.
const WRITE_MEMORY: &str = "import ctypes, sys\nclass Piece(ctypes.Structure):\n    _fields_ = \
                            [('base', ctypes.c_void_p), ('len', ctypes.c_size_t)]\nbuffer = \
                            ctypes.create_string_buffer(8)\nlocal = \
                            Piece(ctypes.addressof(buffer), 8)\nremote = Piece(8, 8)\nlibc = \
                            ctypes.CDLL(None, use_errno=True)\nlibc.process_vm_writev(int(sys.\
                            argv[1]), ctypes.byref(local), 1, ctypes.byref(remote), 1, \
                            0)\nsys.exit(3 if ctypes.get_errno() == 1 else 0)\n";

/// Opens the memory of the process given through `/proc/<pid>/mem`. Exit code 3 if refused.
const OPEN_MEMORY: &str = "import sys\ntry:\n    open('/proc/%s/mem' % sys.argv[1], \
                           'rb')\nexcept PermissionError:\n    sys.exit(3)\n";

/// The two other roads into the memory of a process, beside `ptrace` itself. The kernel asks
/// the same question on both, and the answer is the same: no, even for root, and even where
/// the call may open everything under `/proc`.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn the_memory_of_a_process_outside_the_sandbox_is_out_of_reach_even_for_root() {
    let mut fixture = Fixture::new("memory", |config| config.user = None);
    fixture.grant(subtree("/proc"), Rights::READ | Rights::WRITE);
    let bystander = Bystander::start();
    let pid = bystander.pid();

    // Root outside the sandbox gets past the question on both roads.
    for code in [WRITE_MEMORY, OPEN_MEMORY] {
        let outside = quiet(Command::new("python3").args(["-c", code]).arg(&pid))
            .status()
            .unwrap();
        assert_eq!(outside.code(), Some(0));
    }

    let sandbox = fixture.begin();
    assert_eq!(python(&sandbox, WRITE_MEMORY, &[&pid]).code(), Some(3));
    assert_eq!(python(&sandbox, OPEN_MEMORY, &[&pid]).code(), Some(3));

    // Both are requests for control, reported with no right.
    assert_eq!(looks_and_attaches(&fixture.events()), [0, 0]);
    fixture.enforcer.end_call(sandbox).unwrap();
}

/// Opens every path it was given in four ways, once for each line it reads, and answers with a
/// line that has four digits for each path: reading, writing, both, and execution. A one is an
/// open the kernel let through.
///
/// The files are no programs. An `execve` of one fails either way, and how it fails is the
/// answer: the kernel opens the file to execute it before it looks at what is in it, so "not
/// permitted" is the refusal of the hook and "not a program" comes after the hook allowed it.
/// Any other error ends the probe, and with it the test.
const PROBE: &str = r#"
import errno, os, sys

def opens(path, flags):
    try:
        os.close(os.open(path, flags))
        return "1"
    except PermissionError:
        return "0"

def runs(path):
    try:
        os.execv(path, [path])
    except PermissionError:
        return "0"
    except OSError as error:
        if error.errno != errno.ENOEXEC:
            raise
        return "1"

for _ in sys.stdin:
    answers = []
    for path in sys.argv[1:]:
        answers.append(
            opens(path, os.O_RDONLY) + opens(path, os.O_WRONLY) + opens(path, os.O_RDWR) + runs(path)
        )
    print(" ".join(answers), flush=True)
"#;

/// The rights the four opens of [`PROBE`] need, in its order.
fn probed() -> [Rights; 4] {
    [
        Rights::READ,
        Rights::WRITE,
        Rights::READ | Rights::WRITE,
        Rights::EXEC,
    ]
}

/// A [`PROBE`] running in a sandbox.
struct Probe {
    child: Child,
    ask: ChildStdin,
    answers: BufReader<ChildStdout>,
}

impl Probe {
    fn start(sandbox: &Sandbox, paths: &[PathBuf]) -> Self {
        let mut child = sandbox
            .command("python3")
            .unwrap()
            .args(["-c", PROBE])
            .args(paths)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let ask = child.stdin.take().unwrap();
        let answers = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            ask,
            answers,
        }
    }

    /// What the kernel lets through right now: for each path, in the order of [`probed`].
    fn ask(&mut self) -> Vec<Vec<bool>> {
        self.ask.write_all(b"\n").unwrap();
        let mut line = String::new();
        self.answers.read_line(&mut line).unwrap();
        assert!(!line.is_empty(), "the probe ended without an answer");
        line.split_whitespace()
            .map(|path| path.chars().map(|digit| digit == '1').collect())
            .collect()
    }

    fn stop(self) {
        drop(self.ask);
        assert!(wait(self.child).success());
    }
}

/// Numbers that look random and are the same on every run (the `SplitMix64` generator), so that a
/// history that fails can be run again.
struct Dice(u64);

impl Dice {
    /// A number below `sides`.
    fn roll(&mut self, sides: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        mixed ^= mixed >> 31;
        usize::try_from(mixed % u64::try_from(sides).unwrap()).unwrap()
    }

    fn pick<'a, T>(&mut self, from: &'a [T]) -> &'a T {
        &from[self.roll(from.len())]
    }

    /// Some of the rights on files, never none.
    fn rights(&mut self) -> Rights {
        let bits = 1 + self.roll(usize::from(Rights::FILE.bits()));
        Rights::from_bits(u8::try_from(bits).unwrap()).unwrap()
    }

    fn scope(&mut self) -> PathScope {
        *self.pick(&[PathScope::Exact, PathScope::Subtree])
    }
}

/// A tree of directories and files whose names are easy to take for one another when paths are
/// compared as bytes (`a`, `ab`, `a-b`; `f`, `fa`), with a branch whose paths are longer than
/// the kernel side can match in full.
struct Tree {
    /// Every file: what the probe opens.
    files: Vec<PathBuf>,
    /// Every file and directory a capability can name.
    nameable: Vec<PathBuf>,
}

impl Tree {
    fn plant(fixture: &Fixture) -> Self {
        let root = fixture.directory("tree");
        let mut directories = vec![root.clone()];
        for first in ["a", "ab", "a-b"] {
            directories.push(root.join(first));
            for second in ["a", "ab", "a-b"] {
                directories.push(root.join(first).join(second));
            }
        }
        // 120 bytes each: the first directory can be named, the one inside it cannot.
        let long = root.join("l".repeat(120));
        directories.push(long.clone());
        directories.push(long.join("m".repeat(120)));

        let mut files = Vec::new();
        for directory in &directories {
            fs::create_dir_all(directory).unwrap();
            files.push(directory.join("f"));
            files.push(directory.join("fa"));
        }
        // A file whose own name takes the path over the limit.
        files.push(root.join("a").join("n".repeat(240)));
        for path in directories.iter().chain(&files) {
            if path.is_dir() {
                continue;
            }
            fs::write(path, "no program\n").unwrap();
        }
        // The tool user may read, write and execute every file as far as permissions go, so
        // that what refuses can only be the kernel side.
        for path in directories.iter().chain(&files) {
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
            chown(path, Some(NOBODY.uid()), Some(NOBODY.gid())).unwrap();
        }

        let nameable = directories
            .iter()
            .chain(&files)
            .filter(|path| AbsPath::new(path).is_ok())
            .cloned()
            .collect();
        Self { files, nameable }
    }
}

/// One step in the history of the call's capabilities: a new one, one derived from another, or
/// a revocation, which takes what was derived from it along.
fn change_something(
    fixture: &mut Fixture,
    tree: &Tree,
    base: &BTreeSet<CapabilityId>,
    dice: &mut Dice,
) {
    let own: Vec<Capability> = fixture
        .capabilities()
        .into_iter()
        .filter(|capability| !base.contains(&capability.id))
        .collect();
    let step = if own.len() > 10 { 9 } else { dice.roll(10) };
    match step {
        0..=4 => {
            let path = AbsPath::new(dice.pick(&tree.nameable)).unwrap();
            let scope = dice.scope();
            let rights = dice.rights();
            fixture.grant(Resource::File { path, scope }, rights);
        }
        5..=7 if !own.is_empty() => {
            let parent = dice.pick(&own);
            let Resource::File {
                path,
                scope: PathScope::Subtree,
            } = &parent.resource
            else {
                return;
            };
            let inside: Vec<&PathBuf> = tree
                .nameable
                .iter()
                .filter(|candidate| candidate.starts_with(path.as_path()))
                .collect();
            let path = AbsPath::new(dice.pick(&inside)).unwrap();
            let kept = Rights::from_bits(parent.rights.bits() & dice.rights().bits()).unwrap();
            let rights = if kept.is_empty() { parent.rights } else { kept };
            let resource = Resource::File {
                path,
                scope: dice.scope(),
            };
            fixture
                .store
                .attenuate(parent.id, HOLDER, resource, rights)
                .unwrap();
        }
        _ if !own.is_empty() => {
            fixture.store.revoke(dice.pick(&own).id).unwrap();
        }
        _ => {}
    }
}

/// Invariant 4, the kernel's half: what the kernel lets a process
/// open is what the model says the call may open. Not on a handful of chosen examples but on
/// every file of a tree of look-alike names, in four ways, after each step of a random history
/// of grants, attenuations and revocations. The process that asks is the same one throughout
/// a call, so every answer also shows a change reaching a running process; and a new call
/// starts every hundred steps, so the maps are also written from nothing.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn the_kernel_lets_through_exactly_what_the_model_allows_whatever_the_history() {
    let mut fixture = Fixture::new("differential", |_| {});
    let tree = Tree::plant(&fixture);
    let base: BTreeSet<CapabilityId> = fixture
        .store
        .iter()
        .map(|capability| capability.id)
        .collect();
    let (mut allowed, mut refused) = (0_u32, 0_u32);

    for seed in 1..=3 {
        let mut dice = Dice(seed);
        for call in 0..4 {
            let sandbox = fixture.begin();
            let mut probe = Probe::start(&sandbox, &tree.files);
            for step in 0..100 {
                if step > 0 {
                    for _ in 0..=dice.roll(3) {
                        change_something(&mut fixture, &tree, &base, &mut dice);
                    }
                    fixture.update();
                }

                let answers = probe.ask();
                assert_eq!(answers.len(), tree.files.len());
                for (path, answer) in tree.files.iter().zip(&answers) {
                    for (rights, let_through) in probed().iter().zip(answer) {
                        let access = Access::File {
                            path,
                            rights: *rights,
                        };
                        let may = fixture.store.check(HOLDER, &access);
                        assert_eq!(
                            *let_through,
                            may,
                            "seed {seed}, call {call}, step {step}: {rights} on {} with {:#?}",
                            path.display(),
                            fixture.capabilities()
                        );
                        if may {
                            allowed += 1;
                        } else {
                            refused += 1;
                        }
                    }
                }
                // No hook failed on the way, also not on the paths too long to match in full.
                fixture.events();
            }
            probe.stop();
            fixture.enforcer.end_call(sandbox).unwrap();
        }
    }

    // Both answers were given often: a history that grants nothing, or everything, would
    // agree with any kernel.
    assert!(allowed > 10_000 && refused > 10_000, "{allowed} {refused}");
}

/// Listens on a port of its own choosing, says which, and sends a word to whoever connects.
const LISTEN_AND_ANSWER: &str = "import socket\ns = socket.socket()\ns.bind(('127.0.0.1', \
                                 0))\ns.listen()\nprint(s.getsockname()[1], \
                                 flush=True)\nc, _ = s.accept()\nc.sendall(b'canary')\n";

/// A known gap, shown and not only stated: the kernel side judges where a tool connects and
/// where it sends, and nothing that comes in. No hook is on `bind`, `listen` or `accept`, and
/// a send on a connection that was accepted names no destination. A call with no capability
/// for the network can therefore answer whoever is able to reach the machine.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn a_call_without_any_network_capability_can_still_be_connected_to() {
    let fixture = Fixture::new("inbound", |_| {});
    let sandbox = fixture.begin();
    let mut child = sandbox
        .command("python3")
        .unwrap()
        .args(["-c", LISTEN_AND_ANSWER])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut port = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut port)
        .unwrap();
    let port: u16 = port.trim().parse().unwrap();

    let mut heard = String::new();
    TcpStream::connect((Ipv4Addr::LOCALHOST, port))
        .unwrap()
        .read_to_string(&mut heard)
        .unwrap();

    assert_eq!(heard, "canary");
    assert!(wait(child).success());
    // Nothing was asked, so nothing was reported.
    // Nothing about the network was asked, so nothing about it was reported. What is reported
    // are files Python looks for when it starts.
    let events = fixture.events();
    assert!(
        events
            .iter()
            .all(|event| event.event.hook == Hook::FileOpen)
    );
    fixture.enforcer.end_call(sandbox).unwrap();
}

/// A process of the tool user with a mount layout of its own, in which another file has the
/// path of `granted`. Killed when dropped.
struct OtherLayout(Child);

impl OtherLayout {
    /// Starts it and waits until its layout is in place: it says so on its output.
    fn start(directory: &Path, granted: &Path) -> Self {
        let script = "mount -t tmpfs none \"$0\" && echo other > \"$1\" && chmod 644 \"$1\" && \
                      echo ready && exec setpriv --reuid 65534 --regid 65534 --clear-groups sleep 600";
        let mut child = Command::new("unshare")
            .args(["--mount", "--propagation", "private", "sh", "-c", script])
            .arg(directory)
            .arg(granted)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let mut said = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut said)
            .unwrap();
        let layout = Self(child);
        assert_eq!(said, "ready\n");
        // Root outside the sandbox sees the other file under the granted path.
        let seen = fs::read_to_string(layout.sees(granted)).unwrap();
        assert_eq!(seen, "other\n");
        layout
    }

    /// The name under which every process may ask for `path` as this process sees it.
    fn sees(&self, path: &Path) -> PathBuf {
        let root = PathBuf::from(format!("/proc/{}/root", self.0.id()));
        root.join(path.strip_prefix("/").unwrap())
    }
}

impl Drop for OtherLayout {
    fn drop(&mut self) {
        self.0.kill().ok();
        self.0.wait().ok();
    }
}

/// Files are named by path, and a path means a file only within one mount layout. Through
/// `/proc/<pid>/root` a process asks for a file as another process sees it. If the kernel side
/// named that file by its path in the other layout, a file there with the path of a granted
/// file would pass for it. It does not come to that: before the kernel follows the link it
/// asks whether the caller may look at the other process, and for a process outside the call
/// the answer is no. Also when the process is the tool user's own, as here, so that ordinary
/// permissions would let the look through, and also with `/proc` granted.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn a_file_with_a_granted_path_in_another_mount_layout_is_out_of_reach() {
    let mut fixture = Fixture::new("layout", |_| {});
    let directory = fixture.directory("shared");
    let granted = directory.join("notes.txt");
    fs::write(&granted, "granted\n").unwrap();
    fixture.grant(exact(&granted), Rights::READ);
    fixture.grant(subtree("/proc"), Rights::READ);
    let other = OtherLayout::start(&directory, &granted);
    let alias = other.sees(&granted);

    let sandbox = fixture.begin();
    assert!(can_read(&sandbox, &granted));
    assert!(!can_read(&sandbox, &alias));

    // The refusal is the look at the other process, not an open: no path was ever judged.
    let events = fixture.events();
    assert_eq!(looks_and_attaches(&events).len(), 1);
    assert_eq!(
        reported(&events, Hook::FileOpen)
            .iter()
            .filter(|(_, verdict)| *verdict == Verdict::Deny)
            .count(),
        0
    );
    fixture.enforcer.end_call(sandbox).unwrap();
}
