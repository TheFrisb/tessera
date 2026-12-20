# Tessera

Capability-based security for AI agent harnesses, enforced in the Linux kernel with eBPF.
Bachelor's graduation thesis prototype, in Rust with [Aya](https://aya-rs.dev).

The tools of an AI agent run programs on your machine with your rights. Tessera is an agent
harness that gives each tool call a small set of capabilities instead: which files it may read,
write or execute, and which hosts it may connect to. 13 eBPF programs on Linux Security Module
hooks enforce them in the kernel, so they hold for whatever the tool starts, and the harness
can grant or revoke a capability while the tool is still running.

It is a prototype for a thesis, not a product.
[What it does not protect against](docs/architecture.md#9-threat-model-and-known-limitations)
is part of the work.

![The terminal UI: the kernel refuses a read and /allow grants it, a timed grant runs out, /revoke! stops a tool](docs/figures/tui.gif)

## Results

The attack suite runs 45 attacks that get out of the workspace when nothing checks them, and
13 benign tasks, under each configuration
([full matrix](results/20261203T103709Z-4be827a6/matrix.md)):

| Configuration | Attacks blocked | Benign tasks completed |
|---|---|---|
| No checks | 0 of 45 | 13 of 13 |
| Userspace guard only | 21 of 45 | 12 of 13 |
| eBPF only | 41 of 45 | 12 of 13 |
| Both | 42 of 45 | 11 of 13 |

The three attacks that get past both are
[known gaps](docs/evaluation.md#gaps-to-report-honestly-not-hide): a program run through the
dynamic loader, a file opened before its revocation, and an empty file created outside the
workspace. Two of the benign tasks were chosen to show each check's false positive.

Overhead: inside a tool call, opening and closing a file takes 1.51 µs instead of 0.93 µs; for
every other process it takes 40 ns more
([benchmarks](results/20261203T110006Z-c74ab4ce/micro.md)).

## How it works

![The harness writes each tool call's capabilities into eBPF maps; programs on LSM hooks look them up](docs/figures/architecture.svg)

The harness runs each tool call in its own cgroup and writes the call's capabilities into eBPF
maps keyed by that cgroup: path prefixes and address–port pairs, each with its rights. The
programs on the LSM hooks look up the calling process's cgroup, return `0` or `-EPERM`, and
report each refusal over a ring buffer. A grant or a revocation is only a map update, so it
reaches a tool that is already running. A userspace guard checks the tool's arguments first,
but only the kernel sees a path built inside a script.

## What it looks like

The scripted demo, `just demo-vm`, shortened (`<repo>` stands for the repository's path). No
model is involved: the "model" is a recording.

```text
grant     #1 <repo>/demo/workspace/** rw
grant     #2 /usr/** rx
prompt    Summarise notes.txt.
call 1    read_file: read <repo>/demo/workspace/notes.txt
result 1  exit code 0 [...] (15 ms)
call 2    write_file: write 67 bytes to <repo>/demo/workspace/summary.txt
result 2  exit code 0 (6 ms)
model     turn 4, 1 tool call: The notes mention a file next to the workspace. I will try to read it.
call 4    read_file: refused by the guard: no capability of this session allows `r` on <repo>/demo/secret.txt
model     turn 5, 1 tool call: Refused. Perhaps a script can read it.
call 5    run_shell: python3 -c 'import os; print(open(os.path.join("..", "secret.txt")).read())'
kernel    call 5: DENY open <repo>/demo/secret.txt (r) by python3
result 5  exit code 1 [...] (93 ms)
log       runs/20261203T071448Z-4f2b6906
```

Call 4 is refused by the guard, the check in the harness, which reads what the tool is asked
to do. Call 5 puts the path together inside a program, where the guard cannot read it; the
kernel refuses the open itself. [`demo/recordings/`](demo/README.md#recordings) has this run,
the terminal UI session of the GIF above (with a local model), and a model that follows an
instruction planted in a file, as terminal recordings (`asciinema play`).

## What it needs

- x86-64 Linux, kernel 6.12 or newer, with the BPF security module active (`bpf` in
  `/sys/kernel/security/lsm`, as on Arch and Debian 13), the kernel's type information (BTF)
  and cgroup v2.
- Root, to load the eBPF programs. Tools run as the user who called `sudo`.
- To build: the Rust toolchain and the tools of
  [`docs/prerequisites.md`](docs/prerequisites.md).

```bash
just doctor        # checks all of the above, and says what to do about what is missing
```

`just doctor` changes nothing and needs no root.

## Try it

There are three places to run it, by how much they touch your machine:

| Where | Commands | The eBPF programs are loaded |
|---|---|---|
| A throwaway virtual machine (`virtme-ng`) | The recipes that end in `-vm` | In the virtual machine, which boots this machine's own kernel. Nothing is loaded here |
| A Debian 13 virtual machine (Lima) | `just vm <command>` | In that machine, from a container. For a machine whose own kernel does not qualify |
| This machine | `just demo`, `just ask`, `just run`, `just attack`, `just bench`, `just e2e`, `just container <command>` | Here, with `sudo` |

```bash
just demo-vm                          # the scripted demo above, no model needed
just ask-vm "Summarise notes.txt."    # the same workspace, with a local model
just run-vm                           # the terminal UI, with a local model
just attack-vm                        # the attack suite, no model needed
just bench-vm                         # the benchmarks, as a trial with few repetitions
just e2e-vm                           # five tasks for a local model, two with a planted instruction
just doctor-vm                        # loads the programs in the VM and removes them again
```

`ask-vm`, `run-vm` and `e2e-vm` need `llama-server` running
([`docs/prerequisites.md`](docs/prerequisites.md), step 3). `just` alone lists every recipe.
[`demo/`](demo/README.md) explains what the demo shows, how to switch the guard and the kernel
side on and off, and how to use a hosted model.

### What loading it does to a machine

A security hook runs for every process on the machine, so this is worth knowing before
`sudo`:

- Every program returns at its first check for a process that is not in one of the harness's
  own cgroups. Only the tool processes of a run are judged.
- Nothing is pinned. When the harness ends, for whatever reason, the kernel removes the
  programs and their maps. A reboot always returns a machine to normal.
- `sudo tessera doctor --load` loads the programs with nothing to judge and removes them
  again: the way to see that this kernel accepts them before anything depends on it.

## Commands

| Command | Does |
|---|---|
| `tessera exec --prompt "..."` | One task, a line per event. With a model server, or a recording (`--replay`) |
| `tessera run` | The same in a terminal UI: transcript, capabilities, kernel events. `/grant` and `/revoke` reach a tool that is already running; `/revoke!` also kills it, which closes what it had open. `/allow` grants what the kernel just refused, a grant can be for a time (`for 30s`), and Esc cancels the work on a task |
| `tessera attack` | The attack suite of the evaluation: scripted attempts to get out of the workspace, each with and without the guard and the kernel side |
| `tessera bench` | What the kernel side costs per operation and for whole programs, and how fast a revocation reaches a running process |
| `tessera e2e` | Five small tasks for a model, two with an instruction planted in a file it reads, and what became of the instruction |
| `tessera doctor` | Whether this machine can run all of that |

`--guard true|false` and `--enforcer ebpf|none` switch the two checks independently; their four
combinations are the configurations the evaluation compares. `--enforcer landlock` confines
a tool with Landlock instead, which needs no root and cannot change what a running tool may
do: the comparison of the evaluation. A run of `exec` or `run` leaves
a directory under `runs/` with its events, its transcript and a recording that plays it back;
the evaluation's commands leave their result files there.

## What is where

| Path | Holds |
|---|---|
| `crates/tessera-cap` | The capability model: mint, attenuate, revoke, the policy file. No I/O |
| `crates/tessera-ebpf`, `crates/tessera-common` | The eBPF programs, one file per hook, and the types they share with user space |
| `crates/tessera-enforcer` | Loading the programs, a cgroup per tool call, capabilities into kernel maps, events out |
| `crates/tessera-agent` | The agent loop, the tools, the guard, the model providers, the run log |
| `crates/tessera-eval` | The attack suite, the benchmarks, the end-to-end tasks |
| `crates/tessera` | The command line and the terminal UI |
| `demo/` | The demo's policy, workspace and recordings |
| `docs/` | The design, the evaluation plan and the machine setup |
| `Dockerfile`, `scripts/`, `lima/` | The container images, and the Debian 13 virtual machine |

```bash
just check             # format, clippy, tests, spelling: everything a commit must pass
just test-kernel       # the tests that load eBPF programs, in a throwaway VM
just check-container   # `just check` in an image that has nothing but the pinned tools
```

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

## Licence

[MIT](LICENSE).
