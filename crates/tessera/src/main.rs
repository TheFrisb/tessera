//! `tessera`: an agent harness whose tools can do only what their capabilities say, with the
//! kernel as the judge.
//!
//! This crate is the command line and the wiring. The logic is in `tessera-agent` and below.
//!
//! This is the one place that owns the terminal: `main` hands the standard output to whatever
//! is to write on it, and reports the final error by returning it.

mod cli;
mod config;
mod exec;
mod lines;

use clap::Parser as _;

use crate::cli::{Cli, Command};

fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Exec(arguments) => exec::exec(&arguments, std::io::stdout()),
    }
}
