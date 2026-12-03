//! The evaluation of Tessera: the attack suite, the benchmarks and the end-to-end tasks.
//! `tessera-probe`, built from this crate, is the program a case's tool call may run.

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
