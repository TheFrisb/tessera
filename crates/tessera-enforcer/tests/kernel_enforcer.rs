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
    fs,
    net::{Ipv4Addr, TcpListener, UdpSocket},
    os::unix::{
        fs::{PermissionsExt as _, chown},
        net::UnixListener,
        process::ExitStatusExt as _,
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};

use tempfile::TempDir;
use tessera_cap::{
    AbsPath, Access, Capability, CapabilityStore, Holder, Resource, Rights, ToolCallId,
};
use tessera_enforcer::{
    CallEvent, EbpfConfig, EbpfEnforcer, Enforcer, Hook, Mode, Sandbox, User, Verdict,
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

    fn grant(&mut self, resource: Resource, rights: Rights) -> tessera_cap::CapabilityId {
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
