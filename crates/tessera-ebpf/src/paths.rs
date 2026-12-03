//! The `path_*` hooks: changing a directory's entries needs the write right on the directory.
//! None for creating a file: `path_mknod` is not a hook where a program may resolve a path.

use aya_ebpf::{bindings::path, macros::lsm, programs::LsmContext};
use tessera_common::{Hook, rights};

use crate::{
    lookup,
    shared::{ALLOW, Report, Subject, never_in_a_sandbox},
};

#[lsm(hook = "path_unlink")]
pub fn path_unlink(ctx: LsmContext) -> i32 {
    let Some(subject) = Subject::current() else {
        return ALLOW;
    };
    needs_write(Hook::PathUnlink, ctx.arg(0), &subject)
}

#[lsm(hook = "path_rmdir")]
pub fn path_rmdir(ctx: LsmContext) -> i32 {
    let Some(subject) = Subject::current() else {
        return ALLOW;
    };
    needs_write(Hook::PathRmdir, ctx.arg(0), &subject)
}

#[lsm(hook = "path_mkdir")]
pub fn path_mkdir(ctx: LsmContext) -> i32 {
    let Some(subject) = Subject::current() else {
        return ALLOW;
    };
    needs_write(Hook::PathMkdir, ctx.arg(0), &subject)
}

#[lsm(hook = "path_symlink")]
pub fn path_symlink(ctx: LsmContext) -> i32 {
    let Some(subject) = Subject::current() else {
        return ALLOW;
    };
    needs_write(Hook::PathSymlink, ctx.arg(0), &subject)
}

#[lsm(hook = "path_rename")]
pub fn path_rename(ctx: LsmContext) -> i32 {
    let Some(subject) = Subject::current() else {
        return ALLOW;
    };
    // The directory the entry leaves, then the one it arrives in. In audit mode the first
    // check lets the operation proceed, so the second is made and reported too.
    let leaving = needs_write(Hook::PathRename, ctx.arg(0), &subject);
    if leaving != ALLOW {
        return leaving;
    }
    needs_write(Hook::PathRename, ctx.arg(2), &subject)
}

#[lsm(hook = "path_truncate")]
pub fn path_truncate(ctx: LsmContext) -> i32 {
    let Some(subject) = Subject::current() else {
        return ALLOW;
    };
    needs_write(Hook::PathTruncate, ctx.arg(0), &subject)
}

// A hard link gives a file a second name, and capabilities name files by path. The linked file
// is only a `dentry`, so a harmless link cannot be told from one that leads out of the workspace.
#[lsm(hook = "path_link")]
pub fn path_link(_ctx: LsmContext) -> i32 {
    never_in_a_sandbox(Hook::PathLink)
}

/// `target` is a directory whose entries are about to change (the entry itself is a `dentry`
/// with no path of its own), or a file about to be cut.
fn needs_write(hook: Hook, target: *mut path, subject: &Subject) -> i32 {
    let mut report = Report::new(hook, rights::WRITE, subject);
    lookup::judge(target, subject, &mut report)
}
