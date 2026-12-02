//! The `userns_create` hook: `int userns_create(const struct cred *cred)`.
//!
//! The kernel calls it when a process asks for a new user namespace. Inside one, an unprivileged
//! process is root over the namespaces it creates next, and with a mount namespace of its own it
//! can rearrange the file tree so that a forbidden file appears under a path it may open. Paths
//! are what capabilities name, so a sandboxed process must not get there.

use aya_ebpf::{macros::lsm, programs::LsmContext};
use tessera_common::Hook;

use crate::shared::never_in_a_sandbox;

#[lsm(hook = "userns_create")]
pub fn userns_create(_ctx: LsmContext) -> i32 {
    never_in_a_sandbox(Hook::UsernsCreate)
}
