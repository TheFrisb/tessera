//! What the kernel side needs from the machine, asked without loading anything.
//!
//! [`EbpfEnforcer::start`](crate::EbpfEnforcer::start) finds a missing prerequisite the hard
//! way: it stops at the first one, and a kernel without one of the hooks shows only as a
//! program that will not attach. `tessera doctor` asks for all of them up front. Everything
//! here is read from files any user may read, so it works before `sudo` does.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use tessera_common::Hook;

use crate::{
    KernelOffsets,
    ebpf::LSM_LIST,
    offsets::{self, VMLINUX_BTF},
};

/// The oldest kernel the programs have run on (Debian 13).
const OLDEST_TESTED: (u32, u32) = (6, 12);

/// How one check ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// As it should be.
    Ok,
    /// Not as it should be, but nothing that stops the harness.
    Warning,
    /// The harness, or the part of it the check is about, cannot work like this.
    Failed,
}

/// One thing that was looked at, and what was found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    /// What was looked at, in a word or two.
    pub name: &'static str,
    /// How it ended.
    pub status: Status,
    /// What was found, in one line.
    pub detail: String,
    /// What to do about it, if it is not as it should be.
    pub fix: Option<String>,
}

impl Check {
    /// A check that found things as they should be.
    pub fn ok(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            status: Status::Ok,
            detail: detail.into(),
            fix: None,
        }
    }

    /// A check that found something worth knowing that does not stop the harness.
    pub fn warning(name: &'static str, detail: impl Into<String>, fix: impl Into<String>) -> Self {
        Self {
            name,
            status: Status::Warning,
            detail: detail.into(),
            fix: Some(fix.into()),
        }
    }

    /// A check that found something missing.
    pub fn failed(name: &'static str, detail: impl Into<String>, fix: impl Into<String>) -> Self {
        Self {
            name,
            status: Status::Failed,
            detail: detail.into(),
            fix: Some(fix.into()),
        }
    }
}

/// The files the checks read. They differ from the real ones only in tests.
struct Places {
    release: PathBuf,
    lsm_list: PathBuf,
    btf: PathBuf,
    cgroup_root: PathBuf,
}

/// Checks what the kernel side needs from this machine: the kernel's version, the BPF security
/// module, the kernel's type information, the hooks, and the cgroup hierarchy.
///
/// Loads nothing and needs no privileges. What it cannot tell is whether the kernel's verifier
/// accepts the programs: only loading them shows that.
pub fn prerequisites() -> Vec<Check> {
    prerequisites_at(&Places {
        release: PathBuf::from("/proc/sys/kernel/osrelease"),
        lsm_list: PathBuf::from(LSM_LIST),
        btf: PathBuf::from(VMLINUX_BTF),
        cgroup_root: PathBuf::from("/sys/fs/cgroup"),
    })
}

fn prerequisites_at(places: &Places) -> Vec<Check> {
    let mut checks = vec![kernel(&places.release), security_module(&places.lsm_list)];
    checks.extend(type_information(&places.btf));
    checks.push(cgroups(&places.cgroup_root));
    checks
}

/// The security modules the kernel calls, in its order.
pub(crate) fn lsm_modules(list: &Path) -> io::Result<Vec<String>> {
    let modules = fs::read_to_string(list)?;
    Ok(modules.trim().split(',').map(str::to_owned).collect())
}

fn kernel(release: &Path) -> Check {
    const NAME: &str = "kernel";
    let release = fs::read_to_string(release).unwrap_or_default();
    let release = release.trim();
    let mut numbers = release.split(['.', '-']).map(str::parse::<u32>);
    let (Some(Ok(major)), Some(Ok(minor))) = (numbers.next(), numbers.next()) else {
        return Check::warning(
            NAME,
            format!("the version `{release}` cannot be read"),
            "nothing to do if the other checks pass",
        );
    };
    let (oldest_major, oldest_minor) = OLDEST_TESTED;
    if (major, minor) < OLDEST_TESTED {
        Check::warning(
            NAME,
            format!(
                "{release}: older than {oldest_major}.{oldest_minor}, the oldest kernel the \
                 programs have run on"
            ),
            "use a newer kernel, or see whether the programs load: `sudo tessera doctor --load`",
        )
    } else {
        Check::ok(NAME, release)
    }
}

fn security_module(list: &Path) -> Check {
    const NAME: &str = "BPF LSM";
    match lsm_modules(list) {
        Ok(modules) if modules.iter().any(|module| module == "bpf") => {
            Check::ok(NAME, format!("active ({})", modules.join(",")))
        }
        Ok(modules) => Check::failed(
            NAME,
            format!("not active: the kernel calls {}", modules.join(",")),
            format!(
                "add `lsm={},bpf` to the kernel command line and boot again",
                modules.join(",")
            ),
        ),
        Err(error) => Check::failed(
            NAME,
            format!("{} cannot be read: {error}", list.display()),
            "mount securityfs there; in a container, share the machine's /sys/kernel/security",
        ),
    }
}

/// The checks that read the kernel's type information: one if it cannot be read, else one for
/// the structure fields and one for the hooks.
fn type_information(path: &Path) -> Vec<Check> {
    const NAME: &str = "kernel types";
    const HOOKS: &str = "hooks";
    let btf = match offsets::open(path) {
        Ok(btf) => btf,
        Err(error) => {
            return vec![Check::failed(
                NAME,
                with_source(&error),
                "the kernel must be built with CONFIG_DEBUG_INFO_BTF",
            )];
        }
    };
    let fields = match KernelOffsets::from_btf(&btf, path) {
        Ok(_) => Check::ok(
            NAME,
            format!("{} has the fields the programs read", path.display()),
        ),
        Err(error) => Check::failed(
            NAME,
            with_source(&error),
            "this kernel's structures differ from what the programs expect: it is not supported",
        ),
    };
    let hooks = match offsets::missing_hooks(&btf) {
        Ok(missing) if missing.is_empty() => Check::ok(
            HOOKS,
            format!(
                "the kernel has all {} the programs attach to",
                Hook::ALL.len()
            ),
        ),
        Ok(missing) => {
            let names: Vec<&str> = missing.into_iter().map(Hook::name).collect();
            Check::failed(
                HOOKS,
                format!("the kernel lacks {}", names.join(", ")),
                "the kernel must be built with CONFIG_BPF_LSM, and with CONFIG_SECURITY_PATH \
                 for the path_* hooks",
            )
        }
        Err(error) => Check::failed(
            HOOKS,
            format!("{} could not be searched: {error}", path.display()),
            "the kernel must be built with CONFIG_DEBUG_INFO_BTF",
        ),
    };
    vec![fields, hooks]
}

fn cgroups(root: &Path) -> Check {
    const NAME: &str = "cgroups";
    // Only the root of a version 2 hierarchy has this file.
    if root.join("cgroup.controllers").is_file() {
        Check::ok(NAME, format!("version 2 at {}", root.display()))
    } else {
        Check::failed(
            NAME,
            format!("no version 2 hierarchy at {}", root.display()),
            "boot with `systemd.unified_cgroup_hierarchy=1`: a tool call is confined by the \
             cgroup it runs in, and the programs know a cgroup by its version 2 id",
        )
    }
}

/// An error and what caused it, in one line.
fn with_source(error: &dyn std::error::Error) -> String {
    match error.source() {
        Some(source) => format!("{error}: {source}"),
        None => error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory that looks like a machine with everything, around the real type
    /// information of the kernel the tests run on.
    fn machine(release: &str, lsm: &str) -> (tempfile::TempDir, Places) {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        fs::write(at("osrelease"), release).unwrap();
        fs::write(at("lsm"), lsm).unwrap();
        fs::create_dir(at("cgroup")).unwrap();
        fs::write(at("cgroup/cgroup.controllers"), "cpu memory\n").unwrap();
        let places = Places {
            release: at("osrelease"),
            lsm_list: at("lsm"),
            btf: PathBuf::from(VMLINUX_BTF),
            cgroup_root: at("cgroup"),
        };
        (dir, places)
    }

    fn status_of(checks: &[Check], name: &str) -> Status {
        checks
            .iter()
            .find(|check| check.name == name)
            .unwrap()
            .status
    }

    #[test]
    fn a_machine_with_everything_passes_every_check() {
        let (_dir, places) = machine("6.12.115+deb13.1-cloud-amd64\n", "capability,yama,bpf\n");
        let checks = prerequisites_at(&places);
        let names: Vec<&str> = checks.iter().map(|check| check.name).collect();
        assert_eq!(
            names,
            ["kernel", "BPF LSM", "kernel types", "hooks", "cgroups"]
        );
        for check in &checks {
            assert_eq!(check.status, Status::Ok, "{check:?}");
            assert_eq!(check.fix, None);
        }
        assert_eq!(checks[1].detail, "active (capability,yama,bpf)");
    }

    #[test]
    fn a_missing_security_module_comes_with_the_command_line_that_adds_it() {
        let (_dir, places) = machine("7.3.4-arch1-1\n", "capability,landlock,yama\n");
        let checks = prerequisites_at(&places);
        assert_eq!(status_of(&checks, "BPF LSM"), Status::Failed);
        let fix = checks[1].fix.as_deref().unwrap();
        assert!(fix.contains("`lsm=capability,landlock,yama,bpf`"), "{fix}");
        // A module whose name only starts like it is not it.
        let (_dir, places) = machine("7.3.4\n", "capability,bpfilter\n");
        assert_eq!(
            status_of(&prerequisites_at(&places), "BPF LSM"),
            Status::Failed
        );
    }

    #[test]
    fn a_list_of_modules_that_is_not_there_is_named_with_the_reason() {
        let (dir, mut places) = machine("7.3.4\n", "bpf\n");
        places.lsm_list = dir.path().join("nothing-here");
        let checks = prerequisites_at(&places);
        assert_eq!(status_of(&checks, "BPF LSM"), Status::Failed);
        assert!(
            checks[1].detail.contains("nothing-here cannot be read"),
            "{:?}",
            checks[1]
        );
    }

    #[test]
    fn a_kernel_older_than_the_oldest_tested_is_a_warning() {
        for (release, status) in [
            ("6.11.9\n", Status::Warning),
            ("5.15.0-91-generic\n", Status::Warning),
            ("6.12.0\n", Status::Ok),
            ("6.12-rc3\n", Status::Ok),
            ("7.0.1\n", Status::Ok),
            ("mystery\n", Status::Warning),
        ] {
            let (_dir, places) = machine(release, "bpf\n");
            assert_eq!(
                status_of(&prerequisites_at(&places), "kernel"),
                status,
                "{release}"
            );
        }
    }

    #[test]
    fn without_type_information_the_hooks_are_not_asked_for() {
        let (dir, mut places) = machine("7.3.4\n", "bpf\n");
        places.btf = dir.path().join("lsm");
        let checks = prerequisites_at(&places);
        let names: Vec<&str> = checks.iter().map(|check| check.name).collect();
        assert_eq!(names, ["kernel", "BPF LSM", "kernel types", "cgroups"]);
        assert_eq!(status_of(&checks, "kernel types"), Status::Failed);
        assert!(
            checks[2]
                .detail
                .contains("failed to read kernel type information")
        );
    }

    #[test]
    fn a_hierarchy_that_is_not_version_two_fails() {
        let (dir, places) = machine("7.3.4\n", "bpf\n");
        fs::remove_file(dir.path().join("cgroup/cgroup.controllers")).unwrap();
        let checks = prerequisites_at(&places);
        assert_eq!(status_of(&checks, "cgroups"), Status::Failed);
    }

    #[test]
    fn this_machine_can_be_asked() {
        // Whatever this machine has, asking must not fail, and the kernel has a version.
        let checks = prerequisites();
        assert!(checks.len() >= 4, "{checks:?}");
    }
}
