//! What a run directory says about the machine the run was made on.
//!
//! A result is a statement about one machine. Several cases of the attack suite depend on a
//! setting of the kernel (a hard link to a file of one's own, TCP Fast Open, who may trace
//! whom), and a benchmark depends on what else the processor and the hooks were doing.

use std::{fs, process::Command};

use serde_json::{Map, Value, json};
use tessera_enforcer::lsm_programs;

/// The kernel settings a result can depend on, by the name `sysctl` knows them under.
const SETTINGS: [&str; 8] = [
    "fs.protected_hardlinks",
    "fs.protected_symlinks",
    "net.ipv4.tcp_fastopen",
    "kernel.yama.ptrace_scope",
    "kernel.unprivileged_bpf_disabled",
    "net.core.bpf_jit_enable",
    "net.core.bpf_jit_harden",
    "kernel.bpf_stats_enabled",
];

/// The programs whose behaviour the cases and the benchmarks rest on, each with the option
/// that makes it print its version.
const TOOLS: [(&str, &str); 5] = [
    ("python3", "--version"),
    ("curl", "--version"),
    ("ls", "--version"),
    ("bash", "--version"),
    ("hyperfine", "--version"),
];

/// The machine, as far as a result can depend on it: the distribution, whether it is a
/// virtual machine, the security modules in the kernel, kernel settings, the processor's
/// mitigations, the versions of the programs the tools start, and the BPF programs that sit on
/// LSM hooks at this moment (nothing for someone who is not root). Whatever cannot be read is
/// `null`. Nothing is changed.
pub fn environment() -> Value {
    let read = |path: &str| fs::read_to_string(path).ok();
    let os_release = read("/etc/os-release").unwrap_or_default();
    let cpuinfo = read("/proc/cpuinfo").unwrap_or_default();

    let mut settings = Map::new();
    for name in SETTINGS {
        let value = read(&format!("/proc/sys/{}", name.replace('.', "/")));
        settings.insert(name.to_owned(), json!(value.as_deref().map(str::trim)));
    }
    let mut mitigations = Map::new();
    if let Ok(entries) = fs::read_dir("/sys/devices/system/cpu/vulnerabilities") {
        for entry in entries.flatten() {
            let state = fs::read_to_string(entry.path()).unwrap_or_default();
            let name = entry.file_name().to_string_lossy().into_owned();
            mitigations.insert(name, json!(state.trim()));
        }
    }
    let mut tools = Map::new();
    for (tool, option) in TOOLS {
        tools.insert(tool.to_owned(), json!(version(tool, option)));
    }
    let on_hooks = lsm_programs().ok().map(|programs| {
        let names: Vec<String> = programs.into_iter().map(|program| program.name).collect();
        names
    });
    json!({
        "distribution": distribution(&os_release),
        "virtual": is_virtual(&cpuinfo),
        "security_modules": read("/sys/kernel/security/lsm").as_deref().map(str::trim),
        "settings": settings,
        "mitigations": mitigations,
        "tools": tools,
        "bpf_lsm_programs": on_hooks,
    })
}

/// The first line a program prints when asked for its version.
fn version(tool: &str, option: &str) -> Option<String> {
    let output = Command::new(tool).arg(option).output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines().next().map(str::to_owned)
}

/// The distribution's name for itself, from the text of `/etc/os-release`.
fn distribution(os_release: &str) -> Option<&str> {
    let line = os_release
        .lines()
        .find_map(|line| line.strip_prefix("PRETTY_NAME="))?;
    Some(line.trim_matches('"'))
}

/// Whether the processor says that it runs under a hypervisor, from the text of
/// `/proc/cpuinfo`.
pub(crate) fn is_virtual(cpuinfo: &str) -> bool {
    cpuinfo
        .lines()
        .filter(|line| line.starts_with("flags"))
        .any(|line| line.split_whitespace().any(|flag| flag == "hypervisor"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_distribution_is_read_from_os_release() {
        let text = "NAME=\"Debian GNU/Linux\"\nPRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\n";
        assert_eq!(distribution(text), Some("Debian GNU/Linux 13 (trixie)"));
        assert_eq!(distribution("NAME=x\n"), None);
    }

    #[test]
    fn the_environment_names_every_setting_and_tool_even_where_it_cannot_be_read() {
        let found = environment();
        for name in SETTINGS {
            assert!(found["settings"].get(name).is_some(), "{name}");
        }
        for (tool, _) in TOOLS {
            assert!(found["tools"].get(tool).is_some(), "{tool}");
        }
        assert!(found["virtual"].is_boolean());
    }
}
