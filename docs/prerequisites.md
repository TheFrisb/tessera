# Prerequisites

What to install on the Arch machine, in the order it is needed. Package names and versions were
checked against the Arch package database on 2026-12-02.

## What is already in place

Checked on this machine on 2026-12-02:

| Item | State |
|---|---|
| Kernel | 7.3.4-arch1-1 |
| BPF LSM | **Active.** `/sys/kernel/security/lsm` reads `capability,landlock,lockdown,yama,bpf` |
| Kernel type information (BTF) | Present at `/sys/kernel/btf/vmlinux` |
| cgroup v2 | Mounted (`cgroup2fs`) |
| Every hook the design uses | Present in this kernel (`file_open`, `socket_connect`, `path_*`, `bpf`, `userns_create`, `ptrace_access_check`, and the stretch ones) |
| `kernel.unprivileged_bpf_disabled` | `2` (unprivileged processes cannot use `bpf()`) |
| `fs.protected_hardlinks`, `fs.protected_symlinks` | `1`, `1` |
| GPU | RTX 2080, 8 GB, driver 620.70.06 |
| Docker | 29.9.3 |
| bubblewrap, Python 3.14, matplotlib, Chromium, LibreOffice | Installed |
| Free disk space | About 115 GB |
| `/dev/kvm` | Present and usable by every user |

Not installed: Rust, bpftool, QEMU, any model runtime.

## Step 1. Core toolchain (needed on day 1)

```bash
sudo pacman -S --needed base-devel git rustup bpf just \
    cargo-nextest cargo-deny cargo-binstall typos
```

Use the `rustup` package, not `rust`. The `rust` package ships stable only, and the eBPF crate
needs a nightly toolchain.

```bash
# Stable, for everything except the eBPF crate
rustup toolchain install 1.100.1 --profile minimal --component rustfmt --component clippy
rustup default 1.100.1

# One dated nightly, for the eBPF crate and for rustfmt
rustup toolchain install nightly-2026-12-02 --profile minimal \
    --component rust-src --component rustfmt --component clippy

# The eBPF linker, as a prebuilt binary
cargo binstall bpf-linker
```

`cargo binstall` installs into `~/.cargo/bin`. Make sure that directory is on your `PATH`:

```bash
echo 'export PATH="$HOME/.cargo/bin:$PATH"' >> ~/.bashrc    # or the equivalent for your shell
```

Optional, for editor support: `rustup component add rust-analyzer`.

### Check

```bash
rustc --version                      # rustc 1.100.1
cargo +nightly-2026-12-02 --version  # a nightly version string
bpf-linker --version                 # bpf-linker 0.13.0
bpftool version
just --version
```

If `bpf-linker` and the nightly disagree about LLVM versions at the first eBPF build, move the
nightly date a few days in either direction. That is the one compatibility point nobody has
tested for this exact date.

## Step 2. Confirm the kernel prerequisites

```bash
just doctor
```

It prints a line per tool of step 1 and then a line per thing the kernel side needs: the
kernel's version, `bpf` in the list of security modules, the kernel's type information, the
thirteen hooks, cgroup v2, who tools would run as. Each line that is not `ok` comes with what to
do. It changes nothing and needs no root. Run it again after a kernel update.

Whether the kernel's verifier accepts the programs only shows when they are loaded:

```bash
just doctor-vm                     # in a throwaway VM with this machine's kernel (step 6)
sudo target/debug/tessera doctor --load      # on this machine itself
```

By hand, the same four facts:

```bash
grep -o bpf /sys/kernel/security/lsm           # prints: bpf
test -r /sys/kernel/btf/vmlinux && echo BTF ok
stat -fc %T /sys/fs/cgroup                     # prints: cgroup2fs
sudo -v                                        # the harness runs as root
```

## Step 3. A local model (needed around day 5; the download is large, so start it early)

Recommended: llama.cpp's server. It constrains tool calls to valid output and takes the context
size as a flag.

```bash
sudo pacman -S --needed llama-cpp ggml-cuda
```

This pulls in the CUDA runtime, which is several gigabytes.

```bash
llama-server -hf unsloth/Qwen3.5-9B-GGUF:Q4_K_M --no-mmproj \
    -c 16384 -np 1 -ngl 99 --host 127.0.0.1 --port 8080
```

The first start downloads the model (5.7 GB). The server accepted these flags
with the `llama-cpp` 0.9.0 package on 2026-12-02.

### Check

```bash
curl -s http://127.0.0.1:8080/v1/models        # lists the model
nvidia-smi                                     # memory used should be about 6 to 6.5 GB
```

If the model does not fit or is too slow, use the 4B variant
(`unsloth/Qwen3.5-4B-GGUF:Q4_K_M`). Expect roughly 35 to 55 tokens per second on this card; that
figure is an estimate from similar cards.

Alternative runtime, same client code:

```bash
sudo pacman -S --needed ollama-cuda
sudo systemctl start ollama
ollama pull qwen3.5:9b-q4_K_M
```

Ollama's default context is 4,096 tokens, too small for an agent. Set
`OLLAMA_CONTEXT_LENGTH=16384` in its service environment. Its OpenAI-compatible endpoint is
`http://127.0.0.1:11434/v1`.

## Step 4. A hosted model (needed around day 6)

Have at least one key ready, exported in your shell and never committed:

| Provider | Variable | Notes |
|---|---|---|
| OpenRouter | `OPENROUTER_API_KEY` | One key, many models, OpenAI-compatible. The whole evaluation costs a few dollars with a small model |
| Anthropic | `ANTHROPIC_API_KEY` | For the native adapter. API usage is billed separately from a chat subscription |

If you keep keys in a file, name it `.env`; that name is already in `.gitignore`.

## Step 5. Evaluation tools (needed around day 7; `hyperfine` also by `just check`)

```bash
sudo pacman -S --needed hyperfine perf strace asciinema
```

`asciinema` records a terminal session. A recording of the demo is cheap insurance for the
defence.

## Step 6. Virtual machines (recommended for kernel tests; optional otherwise)

```bash
sudo pacman -S --needed virtme-ng qemu-base
```

`virtme-ng` boots a throwaway VM that uses your running kernel and a copy-on-write view of your
file system, in a few seconds. Kernel integration tests run inside it, so a mistake in a hook
freezes the VM and not your desktop.

For the reproduction VM (Debian 13), Lima is the simplest tool but is only in the AUR:

```bash
# with an AUR helper, for example:
yay -S lima-bin
```

`just vm-up` then creates the machine from `lima/tessera.yaml` (a download of about 400 MB the
first time) and `just vm attack` builds the container image in it and runs the attack suite
there. Docker on this machine is only needed for `just image` and `just container`, which use
this machine's own kernel, and for `just check-container`, which runs `just check` in an image
that holds the tools of step 1 at their pinned versions and loads nothing.

## Not needed

- `clang`, `llvm`, `libbpf`: only if the C-shim fallback in `architecture.md` section 11 becomes
  necessary.
- `nvidia-container-toolkit`: only if you want the model server in a container. Running it
  directly on the host is simpler.
- Vagrant, a custom kernel, GPU passthrough.

## A warning before the first eBPF program is loaded

A security hook runs for every process on the machine. A program that denies by mistake, without
first checking that the process belongs to this harness, can make the desktop unusable until
reboot. Three habits prevent that:

1. Run kernel tests inside `virtme-ng` until a hook has proven itself.
2. Load every new hook in audit mode first (it logs what it would deny, and denies nothing).
3. Save your work before the first load on the real machine.

Nothing is pinned, so a reboot always returns the machine to normal.
