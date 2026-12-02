# Tessera

Capability-based security for AI agent harnesses using eBPF. Bachelor's graduation thesis
prototype.

A Rust agent harness gives each tool call a small set of capabilities (which files it may read,
write or execute, which hosts it may connect to). eBPF programs on Linux Security Module hooks
enforce them in the kernel, and the harness can grant or revoke a capability while the tool is
still running.

**Status:** early prototype. An eBPF program on the `file_open` hook allows or denies file opens
made by processes in a managed cgroup according to path capabilities, and the capability model
exists as a library. The two are not connected yet, and there is no agent.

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
