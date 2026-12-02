# Project commands. `just` with no arguments lists them.

# The nightly toolchain, used only for the eBPF crate and for rustfmt. Its date is written in one
# file and read from there.
nightly := `sed -n 's/^channel = "\(.*\)"$/\1/p' crates/tessera-ebpf/rust-toolchain.toml`

# Runs a test binary as root inside a throwaway VM that boots the host's kernel.
vm_runner := "vng -r --"

[private]
default:
    @just --list --unsorted

# Everything that must pass before a commit
check: fmt-check lint test doc-test spell

# Format all code
fmt:
    cargo +{{ nightly }} fmt --all

# Check formatting without changing files
fmt-check:
    cargo +{{ nightly }} fmt --all --check

# Clippy with warnings denied, on the workspace and on the eBPF crate
lint:
    cargo clippy --all-targets --locked -- -D warnings
    cargo +{{ nightly }} clippy --locked -p tessera-ebpf --target bpfel-unknown-none -Z build-std=core -- -D warnings

# Tests that need no privileges
test:
    cargo nextest run --locked

# Documentation tests
doc-test:
    cargo test --doc --locked

# Spelling in code and documents
spell:
    typos

# Tests that load eBPF programs, run as root inside a throwaway VM
test-kernel:
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="{{ vm_runner }}" cargo test --locked -p tessera-enforcer --test kernel --test kernel_enforcer -- --ignored --test-threads=1
