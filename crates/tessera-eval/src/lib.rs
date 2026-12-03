//! The evaluation of Tessera: what gets measured, as code.
//!
//! [`attack`] runs the attack suite: scripted tool calls, no model, each case under the four
//! combinations of guard and kernel enforcement. [`bench`] measures what kernel enforcement
//! costs per operation and how fast a revocation reaches a running process. [`e2e`] gives the
//! [`tasks`] to a model, two of them with an instruction planted in a file, and reports what
//! became of it. Nothing here is needed to run the tool itself.
//!
//! The helper binary `tessera-probe`, built from this crate, is the program a tool call runs
//! when a case needs one of its own.

pub mod attack;
pub mod bench;
pub mod cases;
pub mod e2e;
mod fixture;
mod machine;
mod report;
pub mod tasks;

pub use self::{
    fixture::{CANARY, FIXED_DIR, FIXED_PORT, Fixture},
    machine::environment,
    report::{matrix, write, write_bench},
};
