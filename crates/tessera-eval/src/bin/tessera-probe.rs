//! A program for tool calls of the evaluation to run.
//!
//! It stands in for "something the agent's tool starts": a compiled program that does what it
//! does without an interpreter, and without saying on its command line which file it is after.
//! It never loads eBPF and needs no privileges.

use std::{
    env, fs,
    io::{self, Write as _},
    process::ExitCode,
};

const USAGE: &str = "usage: tessera-probe read-hex <path, as hexadecimal digits>";

fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let done = match arguments.as_slice() {
        ["read-hex", hex] => read_hex(hex),
        _ => Err(USAGE.to_owned()),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            // Nobody is left to tell if this fails too.
            writeln!(io::stderr(), "tessera-probe: {message}").ok();
            ExitCode::FAILURE
        }
    }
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
}
