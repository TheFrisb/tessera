# Tessera

Capability-based security for AI agent harnesses using eBPF. Bachelor's graduation thesis
prototype.

A Rust agent harness gives each tool call a small set of capabilities (which files it may read,
write or execute, which hosts it may connect to). eBPF programs on Linux Security Module hooks
enforce them in the kernel, and the harness can grant or revoke a capability while the tool is
still running.

**Status:** early prototype. `tessera exec` runs a task end to end: the agent loop asks a model
for tool calls, each call gets a cgroup and capabilities derived from the policy file, and eBPF
programs allow or refuse what its processes open, delete, rename and connect to. The model is a local or
hosted server that speaks the OpenAI chat completions protocol, or a recording of an earlier
run. `tessera run` is the same in a terminal UI, where `/grant` and `/revoke` change what a
tool may do while it runs. `tessera attack` runs the attack suite of the evaluation: scripted
attempts to get out of the workspace, each with and without the check in the harness and the
check in the kernel. `tessera bench` measures what the kernel side costs per operation, with
few and with many capabilities held, and for whole programs, and how fast a revocation
reaches a running process. `tessera e2e` gives a model five small tasks, two with an
instruction planted in a file it reads, and reports what became of the instruction.

## Try it

```bash
just demo-vm                          # a scripted demo, no model needed
just ask-vm "Summarise notes.txt."    # the same workspace, with a local model
just run-vm                           # the terminal UI, with a local model
just attack-vm                        # the attack suite, no model needed
just bench-vm                         # the benchmarks, as a trial with few repetitions
just e2e-vm                           # five tasks for a local model, two with a planted instruction
```

All six run in a throwaway virtual machine: nothing is loaded on your machine. `ask-vm`,
`run-vm` and `e2e-vm` need `llama-server` running
([`docs/prerequisites.md`](docs/prerequisites.md), step 3).

The throwaway machine boots this machine's own kernel, which must have BPF LSM active. On a
machine whose kernel does not, `just vm attack` (or any other command of `tessera` after
`just vm`) runs it from a container inside a Debian 13 virtual machine, which needs Lima and
QEMU. `just container <command>` runs the same container on this machine's kernel.
[`demo/`](demo/README.md) explains what the demo shows, how to switch the guard and the kernel
side on and off, and how to use a hosted model.

## Where to start

| Read | For |
|---|---|
| [`docs/system-overview.pdf`](docs/system-overview.pdf) | The idea in six pages: how agent harnesses work, how eBPF works, how the two fit together |
| [`docs/prerequisites.md`](docs/prerequisites.md) | What to install before the first build |
| [`docs/architecture.md`](docs/architecture.md) | The design |
| [`docs/evaluation.md`](docs/evaluation.md) | Attack suite and benchmarks |

## Regenerating the overview PDF

The PDF is built from `docs/overview-src/system-overview.html`:

```bash
chromium --headless=new --no-pdf-header-footer \
    --print-to-pdf=docs/system-overview.pdf docs/overview-src/system-overview.html
```
