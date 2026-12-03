//! `tessera`: the command line and the wiring. The one place that owns the terminal.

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
