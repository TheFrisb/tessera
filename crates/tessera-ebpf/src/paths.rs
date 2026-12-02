//! The `path_*` hooks: changes to a directory, and cutting a file short by its path.
//!
//! `file_open` sees opens and nothing else. Deleting a file, renaming it, creating a directory
//! or a symbolic link and `truncate(2)` open nothing, so without these hooks a sandboxed process
//! could delete a file it may not even read. The kernel calls each of them from the system call,
//! after it has found the directory concerned and before anything changes.
//!
//! | Hook | Arguments | Needs |
//! |---|---|---|
//! | `path_unlink` | `(const struct path *dir, struct dentry *dentry)` | write on `dir` |
//! | `path_rmdir` | `(const struct path *dir, struct dentry *dentry)` | write on `dir` |
//! | `path_mkdir` | `(const struct path *dir, struct dentry *dentry, umode_t mode)` | write on `dir` |
//! | `path_symlink` | `(const struct path *dir, struct dentry *dentry, const char *old_name)` | write on `dir` |
//! | `path_rename` | `(const struct path *old_dir, struct dentry *old_dentry, const struct path *new_dir, struct dentry *new_dentry, unsigned int flags)` | write on both directories |
//! | `path_truncate` | `(const struct path *path)` | write on the file |
//! | `path_link` | `(struct dentry *old_dentry, const struct path *new_dir, struct dentry *new_dentry)` | never permitted |
//!
//! The rule for a directory is the one ordinary permissions have: who may write to a directory
//! may add, remove and rename its entries. The entry itself is a `struct dentry`, which has a
//! name but no path of its own, so the directory is what is looked up and what the event shows.
//!
//! A hard link is refused outright. It gives an existing file a second name, and capabilities
//! name files by path: a link inside the workspace to a file outside it would make that file
//! readable under the workspace's capability. The file being linked is again only a `dentry`,
//! so the hook cannot tell a harmless link from that one.
//!
//! There is no hook here for creating a file: `path_mknod` is not among the hooks in which the
//! kernel lets a program resolve a path.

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

#[lsm(hook = "path_link")]
pub fn path_link(_ctx: LsmContext) -> i32 {
    never_in_a_sandbox(Hook::PathLink)
}

/// Judges an operation that needs the write right on `target`: a directory whose entries are
/// about to change, or a file about to be cut.
fn needs_write(hook: Hook, target: *mut path, subject: &Subject) -> i32 {
    let mut report = Report::new(hook, rights::WRITE, subject);
    lookup::judge(target, subject, &mut report)
}
