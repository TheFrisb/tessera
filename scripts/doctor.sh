#!/bin/sh
# Checks that the tools this repository is built, tested and evaluated with are installed.
#
#   scripts/doctor.sh
#
# `just doctor` runs this first and `tessera doctor` after it. The two halves are separate
# because `tessera doctor` checks the machine (kernel, security module, cgroups) and has to be
# built before it can say anything; this half says why it cannot be built.
#
# A tool without which nothing builds or `just check` fails is FAILED when missing. A tool
# only some recipes need is a warning, with the recipes named.
set -u

failed=0
# rustup's `cargo` puts this directory on the path of everything it starts, the eBPF linker
# included, whether or not the shell has it there. Look where the build will look.
PATH="${CARGO_HOME:-$HOME/.cargo}/bin:$PATH"
nightly=$(sed -n 's/^channel = "\(.*\)"$/\1/p' crates/tessera-ebpf/rust-toolchain.toml)

# report <mark> <name> <what was found>
report() {
    printf '%-9s %-14s %s\n' "$1" "$2" "$3"
}

# check <mark if missing> <name> <command that prints a version> <what to do>
check() {
    if found=$(sh -c "$3" 2>/dev/null | head -n 1) && [ -n "$found" ]; then
        report ok "$2" "$found"
    else
        report "$1" "$2" "not found"
        printf '%-25sfix: %s\n' '' "$4"
        if [ "$1" = FAILED ]; then
            failed=$((failed + 1))
        fi
    fi
}

# Without these nothing builds.
check FAILED cargo "cargo --version" \
    "install rustup (docs/prerequisites.md, step 1); rust-toolchain.toml names the version"
check FAILED nightly "rustup run $nightly rustc --version" \
    "rustup toolchain install $nightly --profile minimal --component rust-src --component rustfmt --component clippy"
check FAILED rust-src "rustup component list --toolchain $nightly --installed | grep -x rust-src" \
    "rustup component add rust-src --toolchain $nightly: the eBPF crate builds the core library itself"
check FAILED bpf-linker "bpf-linker --version" \
    "cargo binstall bpf-linker"

# Without these `just check` fails.
check FAILED cargo-nextest "cargo nextest --version" \
    "cargo binstall cargo-nextest"
check FAILED typos "typos --version" \
    "cargo binstall typos-cli"
check FAILED python3 "python3 -c 'import matplotlib, numpy; print(\"matplotlib\", matplotlib.__version__, \"numpy\", numpy.__version__)'" \
    "install python3 with matplotlib and numpy: scripts/plot.py needs them, and a test runs it"

# Only some recipes need these.
check warning virtme-ng "vng --version" \
    "install virtme-ng and QEMU: \`just test-kernel\` and every recipe ending in -vm run in it"
check warning hyperfine "hyperfine --version" \
    "install hyperfine: \`tessera bench --only macro\` times whole programs with it"
check warning docker "docker --version" \
    "install Docker: \`just image\`, \`just container\` and \`just check-container\` need it"
check warning limactl "limactl --version" \
    "install Lima (docs/prerequisites.md, step 6): \`just vm\` needs it"

if [ "$failed" -gt 0 ]; then
    printf '\n%s tools are missing: the build or `just check` will not work\n' "$failed"
    exit 1
fi
