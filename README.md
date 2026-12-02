# Tessera

Capability-based security for AI agent harnesses using eBPF. Bachelor's graduation thesis
prototype.

A Rust agent harness gives each tool call a small set of capabilities (which files it may read,
write or execute, which hosts it may connect to). eBPF programs on Linux Security Module hooks
enforce them in the kernel, and the harness can grant or revoke a capability while the tool is
still running.

**Status:** early prototype. `tessera exec` runs a task end to end: the agent loop asks a model
for tool calls, each call gets a cgroup and capabilities derived from the policy file, and eBPF
programs allow or refuse what its processes open and connect to. So far the model is a
recording; a live model and the terminal UI come next.

## Try it

```bash
just demo-vm          # the scripted demo, in a throwaway virtual machine
```

[`demo/`](demo/README.md) explains what it shows and how to switch the guard and the kernel side
on and off. Nothing is loaded on your machine: the eBPF programs run in the VM.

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
