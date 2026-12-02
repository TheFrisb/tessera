//! The `bpf` hook: `int bpf(int cmd, union bpf_attr *attr, unsigned int size, bool kernel)`.
//!
//! The kernel calls it for every use of the `bpf` system call. A sandboxed process has no
//! business there: with it, a process that has the privilege could load programs or change the
//! maps this very enforcement rests on. Ordinary tools run without that privilege and are stopped
//! earlier, so this hook matters for tools that are started as root.

use aya_ebpf::{macros::lsm, programs::LsmContext};
use tessera_common::Hook;

use crate::shared::never_in_a_sandbox;

#[lsm(hook = "bpf")]
pub fn bpf(_ctx: LsmContext) -> i32 {
    never_in_a_sandbox(Hook::Bpf)
}
