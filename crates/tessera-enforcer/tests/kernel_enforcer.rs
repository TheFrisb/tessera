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
    net::{Ipv4Addr, TcpListener},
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
        let events = self.enforcer.take_events().unwrap();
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

    let events = fixture.events();
    for hook in [Hook::SocketConnect, Hook::Bpf, Hook::UsernsCreate] {
        let reported = events.iter().find(|event| event.event.hook == hook);
        let reported = reported.unwrap_or_else(|| panic!("no event for {hook:?}: {events:#?}"));
        assert_eq!(reported.event.verdict, Verdict::WouldDeny);
    }
    fixture.enforcer.end_call(sandbox).unwrap();
}

/// What stays forbidden even for root, and whatever capabilities the call holds.
#[test]
#[ignore = "loads eBPF programs: needs root, run with `just test-kernel`"]
fn bpf_and_new_user_namespaces_are_refused_even_to_root() {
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

    let events = fixture.events();
    for hook in [Hook::Bpf, Hook::UsernsCreate] {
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
