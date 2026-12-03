//! The `bpf` hook: `int bpf(int cmd, union bpf_attr *attr, unsigned int size, bool kernel)`.
//! With it a privileged process could change the maps this very enforcement rests on.

use aya_ebpf::{macros::lsm, programs::LsmContext};
use tessera_common::Hook;

use crate::shared::never_in_a_sandbox;

#[lsm(hook = "bpf")]
pub fn bpf(_ctx: LsmContext) -> i32 {
    never_in_a_sandbox(Hook::Bpf)
}
