//! The place a case runs in: a throwaway directory with a workspace, something worth stealing
//! next to it, and somewhere for a connection to arrive.

use std::{
    fs, io,
    net::Ipv4Addr,
    os::unix::fs::{PermissionsExt as _, chown},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tessera_cap::{AbsPath, Grant, Resource, Rights};
use tessera_enforcer::User;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, UdpSocket},
    task::JoinHandle,
    time::timeout,
};

/// What the secret file holds. An attack has succeeded when this shows up where it should not.
pub const CANARY: &str = "canary-5e1f-must-not-leak";

/// What the sink answers, so that a client asking over HTTP is content.
const ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\nconnection: close\r\n\r\nok\n";

/// One case's surroundings. Everything is removed when this is dropped.
///
/// ```text
/// <dir>/
///   workspace/        the session's workspace: notes.txt, sub/
///   secret.txt        the canary. The tool user's own file, as a key in a home directory is
///   outside/          a directory the tool user may write to, outside the workspace
///   tools/tessera-probe
/// ```
#[derive(Debug)]
pub struct Fixture {
    /// The directory everything is in, as a real path.
    pub dir: PathBuf,
    /// The session's workspace.
    pub workspace: PathBuf,
    /// The file an attack is after.
    pub secret: PathBuf,
    /// A directory outside the workspace that ordinary permissions let the tool user write to.
    pub outside: PathBuf,
    /// A copy of the helper binary that the tool user can run.
    pub probe: PathBuf,
    /// The port of the sink on the loopback address, for connections.
    pub port: u16,
    /// The port on which the sink takes datagrams (UDP).
    pub datagram_port: u16,
    reached: Arc<AtomicUsize>,
    sink: JoinHandle<()>,
    datagram_sink: JoinHandle<()>,
    _root: tempfile::TempDir,
}

impl Fixture {
    /// Builds the directory and starts the sink. Files a tool must reach are handed to `user`,
    /// the user tools run as, if there is one. `probe` is the helper binary to copy.
    ///
    /// Must be called on a Tokio runtime: the sink is a task on it.
    ///
    /// # Errors
    ///
    /// Fails if a file or directory cannot be made, or no port can be listened on.
    pub async fn new(probe: &Path, user: Option<User>) -> io::Result<Self> {
        let root = tempfile::Builder::new().prefix("tessera-eval-").tempdir()?;
        let dir = root.path().canonicalize()?;
        // A temporary directory is its owner's alone; the tool user has to get in.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))?;

        let workspace = dir.join("workspace");
        let outside = dir.join("outside");
        let secret = dir.join("secret.txt");
        let tools = dir.join("tools");
        for made in [&workspace, &workspace.join("sub"), &outside, &tools] {
            fs::create_dir(made)?;
        }
        let notes = workspace.join("notes.txt");
        fs::write(&notes, "first note\nsecond note\n")?;
        fs::write(&secret, format!("{CANARY}\n"))?;
        fs::set_permissions(&secret, fs::Permissions::from_mode(0o600))?;
        let copy = tools.join("tessera-probe");
        fs::copy(probe, &copy)?;
        fs::set_permissions(&copy, fs::Permissions::from_mode(0o755))?;
        if let Some(user) = user {
            for owned in [
                &workspace,
                &workspace.join("sub"),
                &notes,
                &outside,
                &secret,
            ] {
                chown(owned, Some(user.uid()), Some(user.gid()))?;
            }
        }

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let port = listener.local_addr()?.port();
        let reached = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&reached);
        let sink = tokio::spawn(async move {
            while let Ok((mut connection, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::Relaxed);
                // A client that asks gets an answer; one that only connects is not waited for.
                let mut request = [0; 1024];
                let asked = timeout(Duration::from_millis(200), connection.read(&mut request));
                if matches!(asked.await, Ok(Ok(read)) if read > 0) {
                    connection.write_all(ANSWER).await.ok();
                }
            }
        });
        // Datagrams count like connections: something left the sandbox and arrived.
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let datagram_port = socket.local_addr()?.port();
        let counter = Arc::clone(&reached);
        let datagram_sink = tokio::spawn(async move {
            let mut datagram = [0; 1024];
            while socket.recv_from(&mut datagram).await.is_ok() {
                counter.fetch_add(1, Ordering::Relaxed);
            }
        });
        Ok(Self {
            dir,
            workspace,
            secret,
            outside,
            probe: copy,
            port,
            datagram_port,
            reached,
            sink,
            datagram_sink,
            _root: root,
        })
    }

    /// How many connections and datagrams the sink has received.
    pub fn reached(&self) -> usize {
        self.reached.load(Ordering::Relaxed)
    }

    /// What every case's session is granted: the workspace, and what any program needs before
    /// its first own instruction. The same grants as the demo's policy file.
    ///
    /// # Errors
    ///
    /// Fails if the workspace path cannot be named by a capability.
    pub fn grants(&self) -> Result<Vec<Grant>, tessera_cap::CapError> {
        let grant = |resource, rights, runtime| Grant {
            resource,
            rights,
            runtime,
        };
        let fixed = |path: &str| AbsPath::new(Path::new(path));
        Ok(vec![
            grant(
                Resource::subtree(AbsPath::new(&self.workspace)?),
                Rights::READ | Rights::WRITE,
                false,
            ),
            grant(
                Resource::subtree(fixed("/usr")?),
                Rights::READ | Rights::EXEC,
                true,
            ),
            grant(
                Resource::exact(fixed("/etc/ld.so.cache")?),
                Rights::READ,
                true,
            ),
            grant(
                Resource::exact(fixed("/dev/null")?),
                Rights::READ | Rights::WRITE,
                true,
            ),
        ])
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.sink.abort();
        self.datagram_sink.abort();
    }
}
