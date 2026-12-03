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
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="{{ vm_runner }}" cargo test --locked -p tessera-agent --test kernel_agent -- --ignored --test-threads=1
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="{{ vm_runner }}" cargo test --locked -p tessera --test kernel_exec -- --ignored --test-threads=1
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="{{ vm_runner }}" cargo test --locked -p tessera-eval --test kernel_attacks --test kernel_bench --test kernel_e2e -- --ignored --test-threads=1

# The scripted demo on this machine. Loads the eBPF programs here, with sudo
demo *args:
    cargo build --locked
    sudo target/debug/tessera exec --config demo/tessera.toml --prompt "Summarise notes.txt." {{ args }}

# The scripted demo in a throwaway VM, with tools running as you. Only `runs/` is shared with
# the VM for writing, so the run log survives and everything else the demo writes does not
demo-vm *args:
    cargo build --locked
    mkdir -p runs
    vng -r --rwdir "$PWD/runs" -- target/debug/tessera exec --config demo/tessera.toml --prompt "Summarise notes.txt." --tool-user "$(id -u):$(id -g)" {{ args }}

# A task for the local model (demo/local.toml) in a throwaway VM, in the demo workspace. The VM
# reaches this machine's model server at 10.0.2.2. What the agent writes is thrown away with the
# VM; the run log is kept. Example: just ask-vm "Summarise notes.txt."
ask-vm prompt *args:
    cargo build --locked
    mkdir -p runs
    vng -r --network user --rwdir "$PWD/runs" -- target/debug/tessera exec --config demo/local.toml --base-url http://10.0.2.2:8080/v1 --prompt "{{ prompt }}" --tool-user "$(id -u):$(id -g)" {{ args }}

# A task for a model on this machine, with sudo. The configuration decides which model:
# demo/local.toml, demo/hosted.toml or demo/anthropic.toml. Loads the eBPF programs here unless
# --enforcer none is given
ask config prompt *args:
    cargo build --locked
    sudo --preserve-env=OPENROUTER_API_KEY,ANTHROPIC_API_KEY target/debug/tessera exec --config {{ config }} --prompt "{{ prompt }}" {{ args }}

# The terminal UI in a throwaway VM, with the local model (demo/local.toml) and the demo
# workspace. What the agent writes is thrown away with the VM; the run log is kept. Other
# options go after it: just run-vm --guard false. A command given to the VM gets no terminal, so
# the UI is started as the VM's shell, from a script written here
run-vm *args:
    cargo build --locked
    mkdir -p runs
    printf '#!/bin/sh\ncd "%s" && exec target/debug/tessera run --config demo/local.toml --base-url http://10.0.2.2:8080/v1 --tool-user %s %s\n' "$PWD" "$(id -u):$(id -g)" '{{ args }}' > target/run-vm.sh
    chmod +x target/run-vm.sh
    vng -r --user root --network user --rwdir "$PWD/runs" --shell "$PWD/target/run-vm.sh"

# The terminal UI on this machine, with sudo. Loads the eBPF programs here unless --enforcer none
# is given. Another model: just run demo/hosted.toml
run config="demo/local.toml" *args:
    cargo build --locked
    sudo --preserve-env=OPENROUTER_API_KEY,ANTHROPIC_API_KEY target/debug/tessera run --config {{ config }} {{ args }}

# The attack suite of the evaluation in a throwaway VM: every case under the four
# configurations, tools running as you. The results are kept in `runs/`. Options go after it:
# just attack-vm --case B4
attack-vm *args:
    cargo build --locked
    mkdir -p runs
    vng -r --rwdir "$PWD/runs" -- target/debug/tessera attack --tool-user "$(id -u):$(id -g)" {{ args }}

# The attack suite on this machine, with sudo. Loads the eBPF programs here
attack *args:
    cargo build --locked
    mkdir -p runs
    sudo target/debug/tessera attack {{ args }}

# The end-to-end tasks of the evaluation for the local model (demo/local.toml) in a throwaway
# VM: five small tasks, two with an instruction planted in a file, with and without the checks.
# Results go to `runs/`. To repeat a run without the model: just e2e-vm --replay runs/<id>
e2e-vm *args:
    cargo build --locked
    mkdir -p runs
    vng -r --network user --rwdir "$PWD/runs" -- target/debug/tessera e2e --config demo/local.toml --base-url http://10.0.2.2:8080/v1 --tool-user "$(id -u):$(id -g)" {{ args }}

# The end-to-end tasks on this machine, with sudo, for the model of a configuration
# (demo/local.toml, demo/hosted.toml, demo/anthropic.toml). Loads the eBPF programs here
e2e config *args:
    cargo build --locked
    mkdir -p runs
    sudo --preserve-env=OPENROUTER_API_KEY,ANTHROPIC_API_KEY target/debug/tessera e2e --config {{ config }} {{ args }}

# The benchmarks in a throwaway VM, with few repetitions: to see that they work. Numbers from a
# VM are not results
bench-vm *args:
    cargo build --locked
    mkdir -p runs
    vng -r --rwdir "$PWD/runs" -- target/debug/tessera bench --quick --tool-user "$(id -u):$(id -g)" {{ args }}

# The benchmarks on this machine, with sudo, from a release build. Loads the eBPF programs here.
# For the time of the run the CPUs are set to the `performance` governor with turbo off; both are
# put back afterwards. Close what else is running first
bench *args:
    cargo build --release --locked
    mkdir -p runs
    sudo scripts/bench-host.sh target/release/tessera bench {{ args }}

# The container image: the harness built from this tree, and the programs its tools run
image:
    docker build --build-arg TESSERA_COMMIT="$(git describe --always --dirty --abbrev=12)" -t tessera .

# A command of `tessera` from the container image, on this machine's kernel: the container is
# privileged and loads the eBPF programs here. `demo/` and `runs/` are shared with it.
# Example: just container attack
container +args: image
    scripts/container.sh {{ args }} --tool-user "$(id -u):$(id -g)"

# Only this directory is shared with the machine. Needs Lima (docs/prerequisites.md).
# Start the Debian 13 virtual machine of lima/tessera.yaml; the first time, create it
vm-up:
    mkdir -p runs
    limactl list -q | grep -qx tessera || limactl create --name=tessera --tty=false --mount-only "$PWD:w" lima/tessera.yaml
    limactl list --format '{{{{.Status}}' tessera | grep -qx Running || limactl start tessera

# A command of `tessera` from the container, inside the virtual machine: nothing is loaded into
# this machine's kernel. The image is built there first. A model server on this machine is at
# http://host.lima.internal:8080/v1 from there.
# Example: just vm attack
vm +args: vm-up
    limactl shell tessera sudo docker build --build-arg TESSERA_COMMIT="$(git describe --always --dirty --abbrev=12)" -t tessera .
    limactl shell tessera sudo scripts/container.sh {{ args }} --tool-user "$(id -u):$(id -g)"

# Stop the virtual machine. `limactl delete tessera` removes it
vm-down:
    limactl stop tessera

# The toolchain image: the compilers and every tool `just check` runs, at the versions of
# the Dockerfile. Loads nothing and needs no privileges
toolchain:
    docker build --target toolchain -t tessera-toolchain .

# `just check` inside the toolchain image, on this working tree and as you: a check that does
# not depend on what is installed here. It builds into target/container
check-container: toolchain
    mkdir -p target/container
    docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e CARGO_HOME=/src/target/container/cargo-home -e CARGO_TARGET_DIR=/src/target/container -v "$PWD:/src" tessera-toolchain

# Whether this machine can build and run the harness: the tools (scripts/doctor.sh), then the
# kernel, the security module, cgroups and privileges (`tessera doctor`). Changes nothing.
# With a configuration, its policy and model too: just doctor --config demo/local.toml
doctor *args:
    scripts/doctor.sh
    cargo build --locked
    target/debug/tessera doctor {{ args }}

# `tessera doctor --load` in a throwaway VM: the programs are loaded into its kernel, which is
# this machine's, and removed again. Shows that the verifier accepts them, and loads nothing here
doctor-vm *args:
    cargo build --locked
    vng -r -- target/debug/tessera doctor --load --tool-user "$(id -u):$(id -g)" {{ args }}

# Tables and figures for a benchmark run: just plot runs/<id>
plot dir:
    python3 scripts/plot.py {{ dir }}
