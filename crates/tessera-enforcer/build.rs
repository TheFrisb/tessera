//! Builds the eBPF programs in `tessera-ebpf` for the BPF target and puts the resulting object
//! file into `OUT_DIR`, where `src/loader.rs` embeds it into this crate.
//!
//! The eBPF crate needs a nightly toolchain (`-Z build-std=core`). Which nightly is written in
//! `tessera-ebpf/rust-toolchain.toml` and nowhere else.

use std::{env, fs, path::PathBuf};

use anyhow::{Context as _, anyhow};
use aya_build::{Package, Toolchain};

fn main() -> anyhow::Result<()> {
    let manifest_dir = env::var_os("CARGO_MANIFEST_DIR").context("CARGO_MANIFEST_DIR not set")?;
    let crates_dir = PathBuf::from(manifest_dir)
        .parent()
        .context("crate directory has no parent")?
        .to_path_buf();
    let ebpf_dir = crates_dir.join("tessera-ebpf");

    // `aya-build` already watches the eBPF crate. The shared types are compiled into the eBPF
    // object as well, so a change there must also trigger a rebuild.
    println!(
        "cargo::rerun-if-changed={}",
        crates_dir.join("tessera-common").display()
    );

    let toolchain_file = ebpf_dir.join("rust-toolchain.toml");
    let toolchain_toml = fs::read_to_string(&toolchain_file)
        .with_context(|| format!("failed to read {}", toolchain_file.display()))?;
    let channel = pinned_channel(&toolchain_toml).ok_or_else(|| {
        anyhow!(
            "no `channel = \"...\"` line in {}",
            toolchain_file.display()
        )
    })?;

    let ebpf_dir = ebpf_dir
        .to_str()
        .context("path to tessera-ebpf is not valid UTF-8")?;
    aya_build::build_ebpf(
        [Package {
            name: "tessera-ebpf",
            root_dir: ebpf_dir,
            ..Default::default()
        }],
        Toolchain::Custom(channel),
    )
}

/// Returns the value of the `channel` key in a `rust-toolchain.toml`.
fn pinned_channel(toolchain_toml: &str) -> Option<&str> {
    toolchain_toml.lines().find_map(|line| {
        let value = line
            .trim()
            .strip_prefix("channel")?
            .trim_start()
            .strip_prefix('=')?;
        value.trim().strip_prefix('"')?.strip_suffix('"')
    })
}
