# Two images: the one that runs (`just image`) and the toolchain (`just toolchain`).
# The one that runs loads the eBPF programs into the host's kernel (scripts/container.sh).

# The compilers: the pinned stable, the pinned nightly for the eBPF crate, the eBPF linker.
FROM rust:1.100.1-slim-trixie AS compilers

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

# The toolchain image: the compilers and everything `just check` runs. The source is not in
# it; `just check-container` shares the working tree with it.
FROM compilers AS toolchain

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        git procps python3 python3-matplotlib python3-numpy util-linux \
    && rm -rf /var/lib/apt/lists/*

RUN rustup component add rustfmt clippy \
    && rustup component add rustfmt clippy \
        --toolchain "$(sed -n 's/^channel = "\(.*\)"$/\1/p' crates/tessera-ebpf/rust-toolchain.toml)"

# The project's tools as prebuilt binaries, at pinned versions.
RUN curl -fsSL https://github.com/cargo-bins/cargo-binstall/releases/download/v1.27.0/cargo-binstall-x86_64-unknown-linux-musl.tgz \
    | tar -xz -C /usr/local/cargo/bin \
    && cargo binstall --no-confirm \
        just@1.59.0 cargo-nextest@0.9.151 typos-cli@1.52.2 hyperfine@2.0.0

CMD ["just", "check"]

FROM compilers AS build

COPY . .

# There is no repository in here to ask, so the commit comes from whoever builds the image.
ARG TESSERA_COMMIT=unknown
RUN TESSERA_COMMIT="$TESSERA_COMMIT" cargo build --release --locked

# What runs: the binaries and the programs a tool call may start (the policies grant `/usr/**`).
# `bpftool` and `unshare` are there because attack cases try them.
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
