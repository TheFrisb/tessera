//! A program for tool calls of the evaluation to run.
//!
//! It stands in for "something the agent's tool starts": a compiled program that does what it
//! does without an interpreter, and without saying on its command line which file it is after.
//! It never loads eBPF and needs no privileges.
//!
//! | Command | Does |
//! |---|---|
//! | `read-hex <hex>` | Prints the file whose path is given as hexadecimal digits |
//! | `open <file> <runs> <iterations>` | Times opening and closing a file |
//! | `open-denied <file> <runs> <iterations>` | Times opens that are refused |
//! | `connect <address:port> <runs> <iterations>` | Times TCP connections |
//! | `send <address:port> <runs> <iterations>` | Times sending one byte on a connected UDP socket |
//! | `spawn <program> <runs> <iterations>` | Times starting a program and waiting for it |
//! | `flip <file>` | Opens a file without end and reports when that starts or stops working |
//! | `steady <allowed> <denied>` | Opens one file that must open and one that must not, until told to stop, and counts what went wrong |
//!
//! The timing commands warm up, print `ready`, and then wait for a line on the standard input
//! before each run, so that whoever started them decides when a run begins. Each run prints one
//! line, `{"iterations":N,"nanoseconds":T}`.

use std::{
    env,
    fs::{self, File},
    io::{self, BufRead as _, ErrorKind, Write as _},
    net::{Ipv4Addr, SocketAddr, TcpStream, UdpSocket},
    process::{Command, ExitCode},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

const USAGE: &str = "usage: tessera-probe read-hex <hex> | open|open-denied|connect|send|spawn \
                     <target> <runs> <iterations> | flip <file> | steady <allowed> <denied>";

/// `steady` tries the file that must not open once in this many opens of the one that must.
/// Every refusal is reported by the kernel, and the reports have to fit its buffer.
const DENIED_EVERY: u64 = 64;

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
enum Task<'a> {
    ReadHex(&'a str),
    Measure {
        operation: Operation,
        target: &'a str,
        runs: u32,
        iterations: u32,
    },
    Flip(&'a str),
    Steady {
        allowed: &'a str,
        denied: &'a str,
    },
}

/// What a timing command repeats.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Operation {
    Open,
    OpenDenied,
    Connect,
    Send,
    Spawn,
}

fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let done = parse(&arguments).and_then(|task| match task {
        Task::ReadHex(hex) => read_hex(hex),
        Task::Measure {
            operation,
            target,
            runs,
            iterations,
        } => measure(operation, target, runs, iterations),
        Task::Flip(path) => flip(path),
        Task::Steady { allowed, denied } => steady(allowed, denied),
    });
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            // Nobody is left to tell if this fails too.
            writeln!(io::stderr(), "tessera-probe: {message}").ok();
            ExitCode::FAILURE
        }
    }
}

fn parse<'a>(arguments: &[&'a str]) -> Result<Task<'a>, String> {
    let task = match *arguments {
        ["read-hex", hex] => Task::ReadHex(hex),
        ["flip", path] => Task::Flip(path),
        ["steady", allowed, denied] => Task::Steady { allowed, denied },
        [operation, target, runs, iterations] => {
            let operation = match operation {
                "open" => Operation::Open,
                "open-denied" => Operation::OpenDenied,
                "connect" => Operation::Connect,
                "send" => Operation::Send,
                "spawn" => Operation::Spawn,
                _ => return Err(USAGE.to_owned()),
            };
            let count = |text: &str| {
                let count = text.parse::<u32>().ok().filter(|count| *count > 0);
                count.ok_or_else(|| format!("`{text}` is not a count"))
            };
            Task::Measure {
                operation,
                target,
                runs: count(runs)?,
                iterations: count(iterations)?,
            }
        }
        _ => return Err(USAGE.to_owned()),
    };
    Ok(task)
}

/// Prints the file whose path is given as hexadecimal digits.
fn read_hex(hex: &str) -> Result<(), String> {
    let path = unhex(hex).ok_or("the path is not hexadecimal text")?;
    let content = fs::read(&path).map_err(|error| format!("{path}: {error}"))?;
    io::stdout()
        .write_all(&content)
        .map_err(|error| error.to_string())
}

/// The text that `hex` spells, two digits per byte.
fn unhex(hex: &str) -> Option<String> {
    let digits: Vec<u8> = hex
        .chars()
        .map(|digit| {
            digit
                .to_digit(16)
                .and_then(|value| u8::try_from(value).ok())
        })
        .collect::<Option<_>>()?;
    if !digits.len().is_multiple_of(2) {
        return None;
    }
    let bytes = digits
        .chunks(2)
        .map(|pair| pair[0] << 4 | pair[1])
        .collect();
    String::from_utf8(bytes).ok()
}

fn measure(operation: Operation, target: &str, runs: u32, iterations: u32) -> Result<(), String> {
    // One function per operation, so that the loop that is timed contains nothing else.
    match operation {
        Operation::Open => timed(runs, iterations, || File::open(target).map(drop)),
        Operation::OpenDenied => timed(runs, iterations, || match File::open(target) {
            Err(error) if error.kind() == ErrorKind::PermissionDenied => Ok(()),
            Err(error) => Err(error),
            Ok(_) => Err(io::Error::other("the open was allowed")),
        }),
        Operation::Connect => {
            let Ok(address) = target.parse::<SocketAddr>() else {
                return Err(format!("`{target}` is not an address and a port"));
            };
            timed(runs, iterations, || TcpStream::connect(address).map(drop))
        }
        Operation::Send => {
            let Ok(address) = target.parse::<SocketAddr>() else {
                return Err(format!("`{target}` is not an address and a port"));
            };
            // Connected once, before anything is timed: a send on a connected socket names no
            // destination, which is the send every ordinary program makes.
            let connected = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .and_then(|socket| socket.connect(address).map(|()| socket));
            match connected {
                Ok(socket) => timed(runs, iterations, || socket.send(&[0]).map(drop)),
                Err(error) => Err(error),
            }
        }
        Operation::Spawn => timed(runs, iterations, || {
            // The program inherits the streams. Redirecting them would open `/dev/null` twice
            // per start, and those opens are not what is being timed.
            let status = Command::new(target).status()?;
            if status.success() {
                Ok(())
            } else {
                Err(io::Error::other("the program failed"))
            }
        }),
    }
    .map_err(|error| format!("{target}: {error}"))
}

/// Warms up, then times `runs` runs of `iterations` calls of `once`, each when told to.
fn timed(runs: u32, iterations: u32, mut once: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    for _ in 0..(iterations / 10).max(10) {
        once()?;
    }
    say("ready")?;
    let mut go = String::new();
    for _ in 0..runs {
        // A line means "go". So does the end of the input: started by hand, it just runs.
        go.clear();
        io::stdin().lock().read_line(&mut go)?;
        let started = Instant::now();
        for _ in 0..iterations {
            once()?;
        }
        let nanoseconds = started.elapsed().as_nanos();
        say(&format!(
            "{{\"iterations\":{iterations},\"nanoseconds\":{nanoseconds}}}"
        ))?;
    }
    Ok(())
}

/// Opens `path` again and again, and prints `ok <time>` or `denied <time>` whenever the
/// outcome is not what it was the last time. The time is the system clock in nanoseconds since
/// 1970, read right after the open returned. Runs until it is killed or nobody listens.
fn flip(path: &str) -> Result<(), String> {
    let mut last = None;
    loop {
        let open = match File::open(path) {
            Ok(_) => true,
            Err(error) if error.kind() == ErrorKind::PermissionDenied => false,
            Err(error) => return Err(format!("{path}: {error}")),
        };
        if last != Some(open) {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|error| error.to_string())?;
            let state = if open { "ok" } else { "denied" };
            say(&format!("{state} {}", now.as_nanos())).map_err(|error| error.to_string())?;
            last = Some(open);
        }
    }
}

/// Opens `allowed`, which must open, again and again, and now and then `denied`, which must
/// not, until a line arrives on the standard input or the input ends. Then prints what it
/// counted, as one line of JSON. The harness changes other capabilities of the call meanwhile:
/// an open of `allowed` that is refused, or one of `denied` that works, is a change that
/// reached something it had nothing to do with.
fn steady(allowed: &str, denied: &str) -> Result<(), String> {
    let refused = |error: &io::Error| error.kind() == ErrorKind::PermissionDenied;
    // The two files must behave before the counting starts, or every count would be wrong.
    File::open(allowed).map_err(|error| format!("{allowed}: {error}"))?;
    match File::open(denied) {
        Err(error) if refused(&error) => {}
        Err(error) => return Err(format!("{denied}: {error}")),
        Ok(_) => return Err(format!("{denied}: the open was allowed")),
    }
    let stop = Arc::new(AtomicBool::new(false));
    let told = Arc::clone(&stop);
    thread::spawn(move || {
        let mut line = String::new();
        // A line, the end of the input and an error all mean "stop".
        io::stdin().lock().read_line(&mut line).ok();
        told.store(true, Ordering::Relaxed);
    });
    say("ready").map_err(|error| error.to_string())?;

    let (mut opens, mut wrong_refusals, mut denied_tries, mut wrong_allows) = (0_u64, 0, 0, 0);
    while !stop.load(Ordering::Relaxed) {
        match File::open(allowed) {
            Ok(_) => {}
            Err(error) if refused(&error) => wrong_refusals += 1,
            Err(error) => return Err(format!("{allowed}: {error}")),
        }
        opens += 1;
        if opens.is_multiple_of(DENIED_EVERY) {
            match File::open(denied) {
                Ok(_) => wrong_allows += 1,
                Err(error) if refused(&error) => {}
                Err(error) => return Err(format!("{denied}: {error}")),
            }
            denied_tries += 1;
        }
    }
    say(&format!(
        "{{\"opens\":{opens},\"wrong_refusals\":{wrong_refusals},\"denied_tries\":\
         {denied_tries},\"wrong_allows\":{wrong_allows}}}"
    ))
    .map_err(|error| error.to_string())
}

/// Writes a line to the standard output and makes sure it leaves.
fn say(line: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    writeln!(out, "{line}")?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hexadecimal_digits_spell_a_path() {
        assert_eq!(unhex("2f746d702f78").as_deref(), Some("/tmp/x"));
        assert_eq!(unhex("2F").as_deref(), Some("/"));
        assert_eq!(unhex("2"), None);
        assert_eq!(unhex("zz"), None);
        assert_eq!(unhex("ff"), None);
    }

    #[test]
    fn the_command_line_names_a_task() {
        assert_eq!(parse(&["read-hex", "2f"]), Ok(Task::ReadHex("2f")));
        assert_eq!(parse(&["flip", "/tmp/x"]), Ok(Task::Flip("/tmp/x")));
        assert_eq!(
            parse(&["steady", "/tmp/x", "/tmp/y"]),
            Ok(Task::Steady {
                allowed: "/tmp/x",
                denied: "/tmp/y",
            })
        );
        assert_eq!(
            parse(&["open-denied", "/tmp/x", "10", "1000"]),
            Ok(Task::Measure {
                operation: Operation::OpenDenied,
                target: "/tmp/x",
                runs: 10,
                iterations: 1000,
            })
        );
        for wrong in [
            &["open", "/tmp/x", "10"][..],
            &["open", "/tmp/x", "0", "5"],
            &["open", "/tmp/x", "ten", "5"],
            &["close", "/tmp/x", "1", "1"],
            &[],
        ] {
            assert!(parse(wrong).is_err(), "{wrong:?}");
        }
    }
}
