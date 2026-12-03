//! `tessera`: an agent harness whose tools can do only what their capabilities say, with the
//! kernel as the judge.
//!
//! This crate is the command line and the wiring. The logic is in `tessera-agent` and below.
//!
//! This is the one place that owns the terminal: `main` hands the standard output to whatever
//! is to write on it, and reports the final error by returning it.

mod attack;
mod bench;
mod cli;
mod config;
mod doctor;
mod e2e;
mod exec;
mod lines;
mod run;
mod setup;
mod stop;
mod tui;

use std::io::Write as _;

use clap::Parser as _;

use crate::cli::{Cli, Command};

fn main() -> anyhow::Result<()> {
    match Cli::parse().command {
        Command::Exec(arguments) => exec::exec(&arguments, std::io::stdout()),
        Command::Run(arguments) => {
            let log = run::run(&arguments)?;
            // The UI has given the terminal back: this is the one line the command prints.
            writeln!(std::io::stdout(), "log       {}", log.display())?;
            Ok(())
        }
        Command::Attack(arguments) => attack::attack(&arguments, std::io::stdout()),
        Command::Bench(arguments) => bench::bench(&arguments, std::io::stdout()),
        Command::E2e(arguments) => e2e::e2e(&arguments, std::io::stdout()),
        Command::Doctor(arguments) => doctor::doctor(&arguments, std::io::stdout()),
    }
}
