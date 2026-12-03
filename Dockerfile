# Tessera in a container: the harness built from this tree, and the programs its tools run.
#
# A container has no kernel of its own. Started with `--privileged --pid=host --cgroupns=host`
# (scripts/container.sh), this one loads the eBPF programs into the kernel of the machine it
# runs on, which must have BPF LSM active (docs/architecture.md, section 10).
#
#   just image              builds it
#   just container attack   runs a command of `tessera` from it, on this machine's kernel
#   just vm attack          the same inside a Debian 13 virtual machine (lima/tessera.yaml)

# The toolchain: the pinned stable, the pinned nightly for the eBPF crate, the eBPF linker.
FROM rust:1.100.1-slim-trixie AS build

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl zstd \
    && rm -rf /var/lib/apt/lists/*

# The eBPF linker as a prebuilt binary, at a pinned version.
RUN curl -fsSL https://github.com/aya-rs/bpf-linker/releases/download/v0.13.0/bpf-linker-x86_64-unknown-linux-musl.tar.zst \
    | tar --zstd -x -C /usr/local/cargo/bin \
    && bpf-linker --version

WORKDIR /src

# The nightly's date is written in one file. Read it from there, as the justfile does.
COPY crates/tessera-ebpf/rust-toolchain.toml crates/tessera-ebpf/rust-toolchain.toml
RUN rustup toolchain install \
        "$(sed -n 's/^channel = "\(.*\)"$/\1/p' crates/tessera-ebpf/rust-toolchain.toml)" \
        --profile minimal --component rust-src

COPY . .

# There is no repository in here to ask, so the commit comes from whoever builds the image.
ARG TESSERA_COMMIT=unknown
RUN TESSERA_COMMIT="$TESSERA_COMMIT" cargo build --release --locked

# What runs: the two binaries, and the programs a tool call may start. The demo's policy and
# the attack suite grant `/usr/**`, so this list is what an agent in the container has to
# work with. `bpftool` and `unshare` are there because attack cases try them.
FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        bpftool ca-certificates curl findutils grep procps python3 sed tar util-linux \
    && rm -rf /var/lib/apt/lists/* \
    # Tools look for programs in /usr/local/bin and /usr/bin. Debian keeps this one in
    # /usr/sbin.
    && ln -s /usr/sbin/bpftool /usr/local/bin/bpftool

COPY --from=build /src/target/release/tessera /src/target/release/tessera-probe /usr/local/bin/

WORKDIR /work
ENTRYPOINT ["tessera"]
