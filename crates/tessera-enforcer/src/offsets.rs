//! Field offsets of kernel structures, read from the kernel's type information (BTF) at
//! startup and handed to the programs: the Rust compiler cannot emit CO-RE relocations yet.

use std::path::Path;

use btf_rs::{Btf, Struct, Type};
use tessera_common::Hook;

use crate::EnforcerError;

pub(crate) const VMLINUX_BTF: &str = "/sys/kernel/btf/vmlinux";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelOffsets {
    pub file_f_path: u64,
    pub file_f_flags: u64,
    pub path_mnt: u64,
    /// The embedded `mnt` in `struct mount`, the kernel's private view of a mount.
    pub mount_mnt: u64,
    pub mount_mnt_ns: u64,
    pub vfsmount_mnt_sb: u64,
    pub super_block_s_flags: u64,
    pub msghdr_msg_name: u64,
    pub msghdr_msg_namelen: u64,
    pub task_struct_cgroups: u64,
    pub css_set_dfl_cgrp: u64,
    pub cgroup_kn: u64,
    /// The number of the cgroup's directory, which is the cgroup id.
    pub kernfs_node_id: u64,
}

impl KernelOffsets {
    /// Needs no privileges. Fails on a kernel built without `CONFIG_DEBUG_INFO_BTF`.
    pub fn from_running_kernel() -> Result<Self, EnforcerError> {
        Self::from_btf_file(VMLINUX_BTF)
    }

    pub fn from_btf_file(path: impl AsRef<Path>) -> Result<Self, EnforcerError> {
        let path = path.as_ref();
        Self::from_btf(&open(path)?, path)
    }

    pub(crate) fn from_btf(btf: &Btf, path: &Path) -> Result<Self, EnforcerError> {
        let offset = |structure, field| {
            field_offset(btf, structure, field)
                .map_err(|source| btf_error(path, source))?
                .ok_or(EnforcerError::MissingField { structure, field })
        };
        Ok(Self {
            file_f_path: offset("file", "f_path")?,
            file_f_flags: offset("file", "f_flags")?,
            path_mnt: offset("path", "mnt")?,
            mount_mnt: offset("mount", "mnt")?,
            mount_mnt_ns: offset("mount", "mnt_ns")?,
            vfsmount_mnt_sb: offset("vfsmount", "mnt_sb")?,
            super_block_s_flags: offset("super_block", "s_flags")?,
            msghdr_msg_name: offset("msghdr", "msg_name")?,
            msghdr_msg_namelen: offset("msghdr", "msg_namelen")?,
            task_struct_cgroups: offset("task_struct", "cgroups")?,
            css_set_dfl_cgrp: offset("css_set", "dfl_cgrp")?,
            cgroup_kn: offset("cgroup", "kn")?,
            kernfs_node_id: offset("kernfs_node", "id")?,
        })
    }
}

pub(crate) fn open(path: &Path) -> Result<Btf, EnforcerError> {
    Btf::from_file(path).map_err(|source| btf_error(path, source))
}

fn btf_error(path: &Path, source: btf_rs::Error) -> EnforcerError {
    EnforcerError::Btf {
        path: path.to_path_buf(),
        source,
    }
}

/// The hooks the kernel lacks: each is a function `bpf_lsm_<hook>`, the name the loader looks
/// up. A kernel built without `CONFIG_SECURITY_PATH` has no `path_*` hooks.
pub(crate) fn missing_hooks(btf: &Btf) -> Result<Vec<Hook>, btf_rs::Error> {
    let mut missing = Vec::new();
    for hook in Hook::ALL {
        if !has_function(btf, &format!("bpf_lsm_{}", hook.name()))? {
            missing.push(hook);
        }
    }
    Ok(missing)
}

fn has_function(btf: &Btf, name: &str) -> Result<bool, btf_rs::Error> {
    let types = btf.resolve_types_by_name(name)?;
    Ok(types
        .iter()
        .any(|candidate| matches!(candidate, Type::Func(_))))
}

/// `None` if no such structure has that field.
fn field_offset(btf: &Btf, structure: &str, field: &str) -> Result<Option<u64>, btf_rs::Error> {
    for candidate in btf.resolve_types_by_name(structure)? {
        let Type::Struct(candidate) = candidate else {
            continue;
        };
        if let Some(bits) = member_bit_offset(btf, &candidate, field)? {
            // A field that does not start on a byte boundary is a bit field, which the programs
            // cannot address.
            return Ok((bits % 8 == 0).then_some(u64::from(bits / 8)));
        }
    }
    Ok(None)
}

/// Searches anonymous structs and unions too: in C their members belong to the enclosing
/// structure, and on current kernels `f_path` itself sits in one.
fn member_bit_offset(
    btf: &Btf,
    structure: &Struct,
    field: &str,
) -> Result<Option<u32>, btf_rs::Error> {
    for member in &structure.members {
        let name = btf.resolve_name(member)?;
        if name == field {
            return Ok(Some(member.bit_offset()));
        }
        if !name.is_empty() {
            continue;
        }
        if let Type::Struct(inner) | Type::Union(inner) = btf.resolve_chained_type(member)?
            && let Some(bits) = member_bit_offset(btf, &inner, field)?
        {
            return Ok(Some(member.bit_offset() + bits));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn running_kernel_has_every_field() {
        let offsets = KernelOffsets::from_running_kernel().unwrap();
        assert_ne!(offsets.file_f_path, offsets.file_f_flags);
        assert_ne!(offsets.mount_mnt, offsets.mount_mnt_ns);
        // `f_flags` and `msg_namelen` are 4-byte integers; every other field is or starts with
        // a pointer.
        assert_eq!(offsets.file_f_flags % 4, 0);
        assert_eq!(offsets.msghdr_msg_namelen % 4, 0);
        for pointer_aligned in [
            offsets.file_f_path,
            offsets.path_mnt,
            offsets.mount_mnt,
            offsets.mount_mnt_ns,
            offsets.vfsmount_mnt_sb,
            offsets.super_block_s_flags,
            offsets.msghdr_msg_name,
            offsets.task_struct_cgroups,
            offsets.css_set_dfl_cgrp,
            offsets.cgroup_kn,
            offsets.kernfs_node_id,
        ] {
            assert_eq!(pointer_aligned % 8, 0);
        }
    }

    #[test]
    fn a_field_that_does_not_exist_is_reported_as_missing() {
        let btf = Btf::from_file(VMLINUX_BTF).unwrap();
        assert_eq!(field_offset(&btf, "file", "no_such_field").unwrap(), None);
        assert_eq!(
            field_offset(&btf, "no_such_struct", "f_path").unwrap(),
            None
        );
    }

    #[test]
    fn the_running_kernel_has_every_hook() {
        let btf = Btf::from_file(VMLINUX_BTF).unwrap();
        assert_eq!(missing_hooks(&btf).unwrap(), []);
        // A structure of that name is not a hook, and neither is a name nothing has.
        assert!(!has_function(&btf, "file").unwrap());
        assert!(!has_function(&btf, "bpf_lsm_no_such_hook").unwrap());
    }

    #[test]
    fn a_file_that_is_not_btf_is_an_error() {
        let not_btf = tempfile::NamedTempFile::new().unwrap();
        let error = KernelOffsets::from_btf_file(not_btf.path()).unwrap_err();
        assert!(matches!(error, EnforcerError::Btf { .. }));
    }
}
