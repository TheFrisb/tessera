//! Field offsets read from the running kernel.
//!
//! The eBPF programs read a handful of fields of kernel structures. Where those fields sit differs
//! between kernel versions and configurations. C programs solve this with CO-RE relocations, which
//! the Rust compiler cannot emit yet. Instead, the harness looks the offsets up in the kernel's own
//! type information (BTF) at startup and hands them to the programs before they are loaded.

use std::path::Path;

use btf_rs::{Btf, Struct, Type};
use tessera_common::Hook;

use crate::EnforcerError;

/// Where the running kernel publishes its type information.
pub(crate) const VMLINUX_BTF: &str = "/sys/kernel/btf/vmlinux";

/// Byte offsets of the kernel structure fields the eBPF programs read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelOffsets {
    /// Offset of `f_path` in `struct file`: the mount and directory entry the file was opened by.
    pub file_f_path: u64,
    /// Offset of `f_flags` in `struct file`: the flags the file was opened with.
    pub file_f_flags: u64,
    /// Offset of `mnt` in `struct path`: the mount the path is on.
    pub path_mnt: u64,
    /// Offset of the embedded `mnt` in `struct mount`, the kernel's private view of a mount.
    pub mount_mnt: u64,
    /// Offset of `mnt_ns` in `struct mount`: the mount namespace the mount belongs to, if any.
    pub mount_mnt_ns: u64,
}

impl KernelOffsets {
    /// Reads the offsets from the running kernel. Needs no privileges.
    ///
    /// # Errors
    ///
    /// Fails if the kernel does not publish type information (it was built without
    /// `CONFIG_DEBUG_INFO_BTF`) or if one of the structures lacks its field.
    pub fn from_running_kernel() -> Result<Self, EnforcerError> {
        Self::from_btf_file(VMLINUX_BTF)
    }

    /// Reads the offsets from a BTF file, for example one saved from another machine.
    ///
    /// # Errors
    ///
    /// Fails if the file cannot be parsed as BTF or if one of the structures lacks its field.
    pub fn from_btf_file(path: impl AsRef<Path>) -> Result<Self, EnforcerError> {
        let path = path.as_ref();
        Self::from_btf(&open(path)?, path)
    }

    /// Reads the offsets from type information that was read from `path`.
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
        })
    }
}

/// Reads a file of type information.
pub(crate) fn open(path: &Path) -> Result<Btf, EnforcerError> {
    Btf::from_file(path).map_err(|source| btf_error(path, source))
}

fn btf_error(path: &Path, source: btf_rs::Error) -> EnforcerError {
    EnforcerError::Btf {
        path: path.to_path_buf(),
        source,
    }
}

/// The hooks the programs attach to that the kernel described by `btf` does not have.
///
/// A kernel offers a hook to BPF programs as a function `bpf_lsm_<hook>`, and that is the name
/// the loader looks up when it attaches a program. A kernel built without
/// `CONFIG_SECURITY_PATH` has no `path_*` hooks, and so none of those functions.
pub(crate) fn missing_hooks(btf: &Btf) -> Result<Vec<Hook>, btf_rs::Error> {
    let mut missing = Vec::new();
    for hook in Hook::ALL {
        if !has_function(btf, &format!("bpf_lsm_{}", hook.name()))? {
            missing.push(hook);
        }
    }
    Ok(missing)
}

/// Whether the kernel has a function called `name`.
fn has_function(btf: &Btf, name: &str) -> Result<bool, btf_rs::Error> {
    let types = btf.resolve_types_by_name(name)?;
    Ok(types
        .iter()
        .any(|candidate| matches!(candidate, Type::Func(_))))
}

/// Byte offset of `field` in `struct structure`, or `None` if no such structure has that field.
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

/// Bit offset of the member called `field`, searching anonymous structs and unions as well.
///
/// The kernel wraps members in anonymous unions freely: on current kernels `f_path` itself sits in
/// one. In C the members of an anonymous struct or union belong to the enclosing structure, so the
/// search has to look inside them.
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
        // `f_flags` is a 4-byte integer; every other field is or starts with a pointer.
        assert_eq!(offsets.file_f_flags % 4, 0);
        for pointer_aligned in [
            offsets.file_f_path,
            offsets.path_mnt,
            offsets.mount_mnt,
            offsets.mount_mnt_ns,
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
