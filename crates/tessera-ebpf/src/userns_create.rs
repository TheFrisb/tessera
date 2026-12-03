//! The `userns_create` hook: `int userns_create(const struct cred *cred)`. With a user and a
//! mount namespace a process could make a forbidden file appear under a path it may open.

use aya_ebpf::{macros::lsm, programs::LsmContext};
use tessera_common::Hook;

use crate::shared::never_in_a_sandbox;

#[lsm(hook = "userns_create")]
pub fn userns_create(_ctx: LsmContext) -> i32 {
    never_in_a_sandbox(Hook::UsernsCreate)
}
