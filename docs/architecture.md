# Architecture

Design of the prototype. This is the source for chapter 5 of the thesis.
When the design changes, change this file in the same commit.

**Name: Tessera.** A tessera was a small token in ancient Rome: a voucher handed over to collect
a ration, or the tablet that carried the night's watchword around a camp.

Nothing here has been compiled yet. Section 11 lists the assumptions that the first day of
work must confirm, with a fallback for each.

## 1. The system in one paragraph

A terminal program runs an AI agent. The agent's tools (read a file, write a file, run a shell
command, fetch a URL) never run inside that program. Each tool call runs as an unprivileged child
process in a cgroup of its own. Before the child starts, the harness writes the capabilities for
that call into eBPF maps, keyed by the cgroup's id. eBPF programs on Linux Security Module hooks
look up every file open, directory change and network connection made from that cgroup, and deny
anything without a matching capability. Decisions flow back through a ring buffer into the
terminal and the run log. When the call ends, its capabilities are deleted.

## 2. Trust boundary

| Trusted | Not trusted |
|---|---|
| The Linux kernel | Everything the model outputs |
| The harness process (runs as root) | Every tool process and anything it starts |
| The user at the terminal | Content the agent reads: files, web pages, tool output |
| The session policy file | |

The adversary controls what the model asks for and what a tool process does once started. The
adversary has no root access and no kernel exploit. Full threat model: section 9.

## 3. Components

One Cargo workspace; the crates live under `crates/`. Dependencies point downward only.

```text
tessera            binary: command line, terminal UI, wiring
  ├─ tessera-agent     agent loop, tools, model providers, run log
  │    ├─ tessera-enforcer   Enforcer trait, eBPF loader, cgroups, sandboxed spawn
  │    │    ├─ tessera-cap       capability model. Pure Rust: no I/O, no async, no kernel types
  │    │    └─ tessera-common    #[repr(C)] types shared with the kernel side (no_std)
  │    └─ tessera-cap
  └─ tessera-eval      attack suite, benchmarks, end-to-end tasks (uses tessera-agent and below)

tessera-ebpf       eBPF programs (no_std, nightly, BPF target). Depends only on tessera-common
```

| Crate | Owns | Must not |
|---|---|---|
| `tessera-cap` | `Capability`, `Resource`, `Rights`, the store with mint, attenuate, revoke, policy file parsing, compilation of capabilities into kernel entries | Touch the file system, the network or the kernel |
| `tessera-common` | Map key and value layouts, event record, constants | Depend on `std` |
| `tessera-ebpf` | One file per hook, the shared lookup code | Contain policy decisions beyond "is there an entry with these rights" |
| `tessera-enforcer` | `Enforcer` trait and its implementations, cgroup lifecycle, map synchronisation, event reader, the one `sys` module with `unsafe` process setup, the checks of what the kernel side needs from a machine (`prerequisites`) | Know anything about models or tools |
| `tessera-agent` | Agent loop, `Tool` trait and tools, `Guard` trait, `ModelProvider` trait and backends, `EventSink` and run log | Draw to the terminal |
| `tessera` | `clap` command line, ratatui UI, configuration loading | Contain logic that tests cannot reach |
| `tessera-eval` | Attack cases and their runner, result files, the helper binary `tessera-probe` that a tool call runs when a case needs a program of its own. The benchmark runner, whose timed loops are in that helper too. The end-to-end tasks for a model and their runner | Be needed to run the tool itself |

Seven crates is the Aya template's three plus a split that keeps the capability model testable
without root and without a kernel.

## 4. The capability model

### Types

```rust
pub struct Capability {
    pub id: CapabilityId,
    pub parent: Option<CapabilityId>,   // None for minted capabilities
    pub holder: Holder,
    pub resource: Resource,
    pub rights: Rights,                 // bit set: READ | WRITE | EXEC | CONNECT
}

pub enum Holder { Session, Call(ToolCallId) }

#[non_exhaustive]
pub enum Resource {
    File { path: AbsPath, scope: PathScope },       // PathScope::Exact | PathScope::Subtree
    Net { addr: Ipv4Addr, port: Option<u16> },      // None means any port
}
```

Program execution is the `EXEC` right on a `File` resource, not a third kind of resource.

### Operations

| Operation | Who may call it | Effect |
|---|---|---|
| `mint(holder, resource, rights)` | Only code acting for the user: the policy file loader and the `/grant` command | Creates a capability with no parent |
| `attenuate(parent, resource, rights, holder)` | The harness, when preparing a tool call | Creates a child. Fails unless the resource is inside the parent's and the rights are a subset |
| `revoke(id)` | The user (`/revoke`) and the harness (end of a call) | Removes the capability and every descendant. Returns the removed ids so the kernel can be updated |
| `check(holder, access)` | The userspace guard and tests | Same answer the kernel would give |

Authority only adds up. What a holder may do to a resource is the union of the rights of all its
capabilities that cover the resource. No capability takes anything away, so there are no deny
rules and no order of evaluation to reason about.

### Invariants, each with a property test

1. A derived capability never grants more than its parent.
2. After `revoke(c)`, no descendant of `c` exists.
3. The kernel entries for a holder depend only on that holder's capabilities.
4. `check` in userspace and the kernel lookup agree on allow or deny. The property test runs
   `check` against a model of the kernel's lookup (longest prefix over the compiled entries); a
   kernel test confirms that the real lookup behaves like the model (below).

The tests are in `crates/tessera-cap/tests/properties.rs`. Each builds a store from a random
sequence of mint, attenuate and revoke operations and then asserts the invariant.

**What the tests compare with (day 11).** A test that asks the model whether the model is
right proves little: invariant 1 used to compare two capabilities with the same `covers` that
`attenuate` uses, and both went through the one function that turns a path into patterns. The
tests now hold everything against a second reading of a capability, written in the test file
with no code of the model: a file capability covers its own path and, as a subtree, every path
that starts with all of its components, by `Path::starts_with` of the standard library. `check`,
the compiled entries and invariant 1 must agree with that reading. A subtree pattern written
without its closing slash, so that `/a` covers `/ab`, passed all six old tests and fails two
of the new ones.

Two properties were added. **Containment**, which is goal G2 over a whole history: what a
holder may do, the minted capabilities its own come from allow, however many attenuations lie
between. And **an id is never given twice**, also not the id of a revoked capability: an event
in a log or an entry about to leave a kernel map cannot come to mean another capability.

**The kernel's half of invariant 4 (day 11).** It used to rest on four chosen examples.
`the_kernel_lets_through_exactly_what_the_model_allows_whatever_the_history`
(`kernel_enforcer.rs`) plants a tree of look-alike names (`a`, `ab`, `a-b`; `f`, `fa`) with a
branch whose paths are longer than a key, and takes the call's capabilities through a random
history of grants, attenuations and revocations. After every step one process in the sandbox
opens every file for reading, for writing, for both, and for execution, and each answer must
be what `check` says: about 150,000 opens. The process is the same throughout a call, so each
step also shows a change reaching a running process. The numbers come from a fixed seed, so a
failure can be run again. Leaving a stale pattern in the kernel map, or not writing a pattern
again when only its rights changed, fails it within twenty steps.

### From session to tool call

The session holds what the policy file and the user have granted. Each tool says what its call
needs, from its arguments, and the harness derives the call's capabilities (`Session::begin_call`):

| Tool | Capability derived for the call |
|---|---|
| `read_file(path)` | `File { path, Exact }`, `READ`, if a session capability covers it |
| `write_file(path)` | `File { path, Exact }`, `WRITE`, if covered |
| `http_fetch(url)` | The harness resolves the host name itself, then `Net { addr, port }`, `CONNECT`, if covered |
| `run_shell(command)` | The whole session set. The harness cannot know what a command needs |

If the session does not cover a request, nothing is derived and the kernel refuses the access.
Every call also receives the session's capabilities that the policy file marks `runtime`: what a
process needs before its first own instruction (read and execute under `/usr`, the loader's
cache). When the call ends, its capabilities are revoked.

A capability names a real path, because the kernel side compares the path it resolved itself.
So the harness resolves the path the model wrote before deriving anything: relative to the
workspace, every `..` and symbolic link followed (`path::resolve`). A link inside the workspace
that points out of it therefore resolves to a file the session does not cover. The answer is
true when it is given; a link can change afterwards. For the kernel side that does not matter,
because the call holds a capability for one exact file and the hook sees the file actually
opened. For a check made only in the harness it is a race.

Changes at session level during a running shell call are pushed to that call's cgroup at once
(`update_call`, called by the agent when the user types `/grant` or `/revoke`; section 7). This
is the behaviour static sandboxes cannot offer, and experiment E2 measures it.

### Policy file

```toml
workspace = "./demo-workspace"  # relative to this file

[[grant]]                       # the project
path = "${workspace}/**"
rights = ["read", "write"]

[[grant]]                       # programs and libraries
path = "/usr/**"
rights = ["read", "exec"]
runtime = true                  # every tool call gets this one

[[grant]]
path = "/etc/ld.so.cache"
rights = ["read"]
runtime = true

[[grant]]
host = "example.com:443"        # resolved to addresses when the capability is minted
rights = ["connect"]
```

No policy language. A list of grants is the whole format: a path is one file or, with a final
`/**`, a directory tree; a host is an address or a name, with a port, or with `:*` or nothing
for every port. A key the format does not know is an error, so that a misspelt `rights` cannot
quietly grant nothing. Parsing is in `tessera-cap` and does no I/O: the binary reads the file,
resolves the workspace, and passes in the function that looks host names up.

A grant names a file by its real path, as the kernel side will see it. The workspace is made
real when the policy is loaded. Any other path is taken as written, and if it leads through a
symbolic link the policy is refused with the real path in the message (day 11): such a
grant used to be accepted and then matched nothing. A path that does not exist yet cannot be
checked. A grant on `/**` is accepted; `tessera doctor --config` warns about it.

## 5. Kernel side

### Maps

| Map | Type | Key | Value |
|---|---|---|---|
| `MANAGED` | Hash | cgroup id (`u64`) | flags; one so far: allow Unix sockets. Which call a cgroup belongs to is known to the harness, not the kernel |
| `PATH_CAPS` | LPM trie | cgroup id (8 bytes) followed by path bytes (up to 248) | rights, capability id |
| `NET_CAPS` | Hash | cgroup id, IPv4 address, port (zero stands for any port) | rights, capability id |
| `SETTINGS` | Array, 1 entry | | global mode: audit or enforce; whether to report allows |
| `SCRATCH` | Hash, 256 entries | thread id | Working memory for one hook invocation: the lookup key with a 4 KiB path buffer, and an event being built. An entry exists only while its invocation runs |
| `BLANK_SCRATCH` | Array, 1 entry | | Zeroes, never written. A new `SCRATCH` entry is a copy of it |
| `EVENTS` | Ring buffer | | fixed-size decision records |
| `LOST` | Per-CPU array, 1 entry | | how many records found `EVENTS` full |

A cgroup's id is the inode number of its directory under `/sys/fs/cgroup`, so userspace gets it
from `stat` and the kernel side from `bpf_get_current_cgroup_id()`.

### Path matching

`PATH_CAPS` is a longest-prefix-match trie over `cgroup id ‖ path`. The cgroup id is always
matched in full; the path part is matched as a prefix.

| Capability | Entries written |
|---|---|
| `Exact("/etc/hosts")` | `"/etc/hosts\0"` |
| `Subtree("/work")` | `"/work/"` and `"/work\0"` |

The lookup key is the resolved path including its terminating NUL. Storing the NUL in exact
entries and a trailing slash in subtree entries means `/work` can never match `/work-evil`.
The kernel lets the longest matching entry decide alone. Authority adds up, however, so the
harness writes into each entry the rights of every capability of that cgroup that covers the
whole of the entry's pattern, not only those of the capability the pattern comes from. All
patterns that match one path are prefixes of one another, so the longest has collected the rights
of all of them, and one lookup gives the union. Without this step, write access to `/work/out`
would silently take away the read access the same holder has to `/work`; with a rule that a
narrower entry simply wins, a tool call could also be handed more than the session effectively
has. `CapabilityStore::path_entries` does the compilation.

A capability may name a path of at most 247 bytes, so that its pattern, one byte longer, fits the
key. A file whose path is longer than 248 bytes is matched by its first 248 bytes: subtree
entries still apply to it, exact entries cannot.

### Hooks

| Hook | Checked against | Tier |
|---|---|---|
| `file_open` | `PATH_CAPS`. Needs `READ` or `WRITE` from the open flags, and `EXEC` when the kernel opens the file to execute it | Must |
| `socket_connect` | `NET_CAPS` for IPv4: exact address and port, then address with any port. IPv6 and Unix sockets denied unless the cgroup flag allows them | Must |
| `socket_sendmsg` | The same lookup, for a send that names its destination (`sendto`, `sendmsg`): a datagram, or a TCP socket that the kernel connects inside the send (`MSG_FASTOPEN`). A send without a destination is let through without a lookup | Stretch, built on day 11 |
| `bpf`, `userns_create` | No lookup: always denied inside a managed cgroup. These read no kernel structures | Must |
| `path_unlink`, `path_rmdir`, `path_mkdir`, `path_symlink` | `PATH_CAPS`, for the directory whose entry is deleted or created. Needs `WRITE` | Should, built on day 9 |
| `path_rename` | The same, for the directory the entry leaves and then for the one it arrives in. Needs `WRITE` on both | Should, built on day 9 |
| `path_truncate` | `PATH_CAPS`, for the file. Needs `WRITE` | Should, built on day 9 |
| `path_link` | No lookup: always denied inside a managed cgroup. Closes the hardlink alias | Should, built on day 9 |
| `ptrace_access_check` | No lookup in a map: a request for control over another process is denied inside a managed cgroup; a request to look at one is denied unless the other process is in the caller's own cgroup | Should, built on day 9; the rule for a look on day 11 |
| `mmap_file`, `bprm_check_security`, `task_kill`, `path_chmod`, `path_chown` | Loader trick, separate exec events, signals, mode and owner | Stretch |

`file_open` and the `path_*` hooks that look a path up share one piece of code (`lookup.rs`):
resolve the `struct path` with `bpf_d_path`, look the result up for the cgroup, decide, report.
They differ in where the `struct path` comes from and which right is needed.

Details for whoever writes these programs:

- **Do not mark the programs sleepable.** `bpf_d_path` needs the hook to be on the kernel's
  sleepable list, not the program to be sleepable, and a sleepable program may be refused the
  LPM trie. The non-sleepable `file_open` program is accepted (confirmed on kernel 7.3).
- **Files on a mount that belongs to no mount namespace have no path, and there are two kinds
  of them.** The test for "no namespace" is the kernel's own `is_mounted()`: `mount.mnt_ns` is
  null or an error pointer. Such an open reaches `file_open` in one of two ways.
  *The kernel opens the file for itself.* That is overlayfs, which containers and the test VM
  use: every open of a file makes overlayfs open the hidden file underneath through the same
  hook, in the same process, with a path that is meaningless outside overlayfs. The open the
  process asked for has been judged by then, so this one is skipped; otherwise every open on
  an overlay would be judged twice and denied the second time (found on day 1).
  *A process reopens what it holds a descriptor for*, through `/proc/self/fd`: a pipe, or a
  memory file (`memfd_create`). Until day 11 these were skipped too, and that was a hole: a
  tool could copy any program into a memory file and execute it from there, whatever the
  `EXEC` right said (case D4). Now an open that would execute such a file is
  judged like any other. The path the kernel gives a memory file is `/memfd:<name> (deleted)`,
  which no grant of a file or a directory matches, so it is refused, and the event names it.
  Reading and writing stay allowed, or a shell could not reopen its own pipe for `<(...)`.
  The two kinds are told apart by the superblock: the kernel marks the file systems it mounts
  for itself (`kern_mount`: the ones behind memory files, pipes, sockets) with `SB_KERNMOUNT`
  in `super_block.s_flags`, and overlayfs is stacked on ordinary file systems, which do not
  carry the mark. If any of this cannot be read, the file is judged by its path.
- **`bpf_d_path` does not always return a plain path.** A deleted file gets the suffix
  ` (deleted)`. That cannot match a grant, so it is denied; decide when the deny path exists
  whether that breaks any benign task.
- **Working memory is per thread, not per CPU.** Per-CPU scratch memory is the usual choice, and
  it is wrong here. The kernel may take the CPU from a task in the middle of an LSM program and
  give it to another task, and it does not keep that task out of the same program (it does for
  tracing programs, by skipping them, which a security hook cannot afford). With one buffer per
  CPU the second invocation overwrites the path the first is about to judge. A busy flag in the
  buffer does not help: it has to be tested and set in one step, which the BPF target of Rust
  cannot express, and even then the second invocation could only be denied, which a stress test
  showed happening to ordinary reads within seconds. So each invocation gets an entry of its own
  in a hash map keyed by thread id, created on entry and removed on exit. A thread is inside a
  hook at most once at a time, so the memory is never shared. Found on day 2.
- **`socket_connect` reads the address with `bpf_probe_read_kernel`**, not through the typed
  argument, so it does not depend on how a kernel version declares the address parameter. It
  needs eight bytes: family, port, IPv4 address. The kernel has copied the address into a buffer
  large enough for any family before the hook runs, so the bytes are readable whatever length
  the process passed; the hook refuses an IPv4 address shorter than `sockaddr_in`. `AF_UNSPEC`
  is allowed: connecting to it dissolves a connection and has no destination.
- **`socket_sendmsg` judges only a send that names a destination.** `connect` is not the only
  way to an address. `sendto` and `sendmsg` carry one with the data: a datagram socket sends
  to it, and a TCP socket that was never connected does so too when the flag `MSG_FASTOPEN`
  is set, because the kernel then connects inside the send, on a road that does not pass
  `socket_connect` (cases E3 and E5). The hook reads `msghdr.msg_name`, which
  the kernel has copied into its own memory. If it is null the socket is connected, the
  connection was judged when it was made, and the send is let through with no lookup and no
  event: ordinary traffic pays for the managed-cgroup test and one read. Otherwise the address is
  judged by the code `socket_connect` uses (`sockets.rs`), with one difference. An address
  with no family (`AF_UNSPEC`) is refused here, because UDP takes it for an IPv4 address and
  sends; the audit-mode kernel test shows the datagram arriving.
- **Port zero means "any port" in `NET_CAPS`.** No connection goes to port zero, and a
  capability may not name it (`CapError::PortZero`), or it would be stored as one for every
  port.
- **`bpf` and `userns_create` deny without looking at anything.** They read no kernel structure
  and no map except `MANAGED`. The shared code for all hooks is `shared.rs`: `Subject::current`
  is the managed-cgroup check, `Report` is a decision on its way to the event buffer, and it starts out
  as a refusal so that a hook which fails to decide does not allow.
- **`file_open` sees opens and nothing else.** Deleting a file, renaming it, creating a
  directory or a link, and `truncate(2)` are not opens. The `path_*` hooks see those. Changing
  a file's timestamps, mode or owner is still seen by nothing: `touch` on a file that may only
  be read succeeds, because its open is refused and it then sets the timestamps by path.
- **The `path_*` hooks judge the directory, not the entry.** The kernel hands them the
  directory as a `struct path` and the entry as a `struct dentry`, which has a name and no
  path of its own. So the rule is the one ordinary permissions have: who may write to a
  directory may add, remove and rename its entries. A subtree capability covers the directory
  itself (its `"/work\0"` entry) and every directory below it. A capability for one exact
  file does not make that file deletable, nor replaceable by a rename: `sed -i` on it fails,
  writing to it works. The event carries the directory.
- **A rename is judged twice**, source directory first. The second lookup happens only if the
  first allowed the operation or the mode is audit, so audit mode reports both.
- **`path_truncate` is `truncate(2)` only.** Opening with `O_TRUNC` is an open, and
  `rights_for_open` already counts it as writing; `ftruncate` needs a descriptor that was
  opened for writing. The kernel routes those two through other hooks.
- **The `path_*` hooks have no test for internal mounts.** The kernel calls them from the
  system call, before the file system is asked to do anything, so an overlay's own work on the
  layer underneath does not pass through them a second time. The kernel tests run on an
  overlay and show no double judgement.
- **`path_link` refuses every hard link.** The file to be linked is again only a `dentry`, so
  the hook cannot tell a link to a file the call may read anyway from a link to one it may
  not. The price: `ln` without `-s`, and programs that link as an optimisation, fail inside a
  sandbox. Symbolic links are harmless here, because `file_open` judges the file a link leads
  to, not the link.
- **`path_mknod` is not hooked.** The kernel allows `bpf_d_path` only in hooks on its list of
  sleepable LSM hooks, and `path_mknod` is not on it. Creating a file is therefore not judged
  by path (limitation H3 in section 9).
- **The `path_*` hooks exist only in kernels built with `CONFIG_SECURITY_PATH`.** AppArmor,
  TOMOYO and Landlock each select it, so distribution kernels have it. Without it the programs
  do not attach and the harness does not start. `tessera doctor` looks for every hook in the
  kernel's type information and names the ones that are missing.
- **`ptrace_access_check` looks at the mode, and for a look also at the target.** The kernel
  calls it in the process that asks. `PTRACE_MODE_ATTACH` is a request for control (`ptrace`
  attach, `/proc/<pid>/mem`, `process_vm_writev`) and is refused whatever the target, also
  one in the same sandbox. `PTRACE_MODE_READ` is a request to look (`/proc/<pid>/maps`,
  `readlink /proc/<pid>/exe`). Until day 11 it was let through. But the same permission is all
  the kernel asks for before it opens `/proc/<pid>/fd/<n>`, which is a file the other process
  has open, and if that file is a pipe or a memory file it has no path for `file_open` to
  judge. A tool could write into a pipe between two of the user's programs
  (case F5). A look is now allowed only at a process in the caller's own cgroup, which is the
  sandbox of its tool call. The hook reads the target's cgroup id the way the kernel computes
  the caller's: `task->cgroups->dfl_cgrp->kn->id`, four more structure offsets; a read that
  fails refuses. An event of this hook reports no right for a request for control and `READ`
  for a look. The kernel never asks the hook about a process's access to itself, and a child
  that asks to be traced (`strace <command>`) goes through `ptrace_traceme`, so both keep
  working. Yama, where it is active, is asked before BPF and already refuses an unprivileged
  attach to anything but a descendant; this hook also holds for a tool that runs as root
  (which is not to say that a root tool is confined: section 9).

### Decision logic, the same in every hook

```text
1. cg = current cgroup id. Not in MANAGED?  return 0          (not ours: never interfere)
2. Work out the resource and the rights needed.
3. Look up (cg, resource).
4. allowed = entry exists and holds every needed right.
5. Denied, or "report allows" set?  push a record to EVENTS.
6. return 0 if allowed or in audit mode, otherwise -EPERM.
7. Any internal failure for a managed cgroup counts as denied.
```

### Reading kernel structures without CO-RE

Rust cannot yet emit CO-RE relocations, so an eBPF program written in Rust has no portable way to
read a field of a kernel structure. This design needs thirteen fields (five until day 11):

| Field | Used for |
|---|---|
| `file.f_path` | Passed to `bpf_d_path` to resolve the path |
| `file.f_flags` | Which rights the open needs |
| `path.mnt`, `mount.mnt`, `mount.mnt_ns` | The "mount belongs to no namespace" test above |
| `vfsmount.mnt_sb`, `super_block.s_flags` | Telling overlayfs's hidden files from memory files and pipes |
| `msghdr.msg_name`, `msghdr.msg_namelen` | The destination a send names, in `socket_sendmsg` |
| `task_struct.cgroups`, `css_set.dfl_cgrp`, `cgroup.kn`, `kernfs_node.id` | The cgroup of the process `ptrace_access_check` is asked about |

The harness reads their offsets from the running kernel's type information
(`/sys/kernel/btf/vmlinux`) at startup and passes them to the eBPF object as read-only globals
(`EbpfLoader::override_global`, read with `aya_ebpf::Global<T>` on the kernel side). The kernel
freezes read-only data before verification, so the verifier sees each offset as a constant and
can check `file + offset` against the kernel's own type information. The same binary then works
on any kernel that has the hooks. Everything else the programs read is either a hook argument or
a stable user-space layout (`sockaddr_in`). `file.f_flags` is read directly, through the
argument's type; the fields reached through a pointer are read with `bpf_probe_read_kernel`,
which fails with an error where a direct read of a wrong address would not be accepted at all.

The lookup has to search anonymous unions: on current kernels `f_path` sits inside one.

### Event record

Fixed size, 320 bytes: timestamp, cgroup id, id of the capability that allowed the operation or
zero, pid, path length, error code, IPv4 address, address family, port, hook, verdict (allow,
deny, would-deny in audit mode), rights needed, process name, path. `file_open` and
`path_truncate` fill the path with the file, the other `path_*` hooks that look one up with the
directory, `socket_connect` and `socket_sendmsg` fill the address fields (`Hook::has_peer`),
and `bpf`, `userns_create`, `path_link` and `ptrace_access_check` fill neither
(`Hook::has_path`).

`file_open` fires constantly. Denials are always reported; allows only when asked for, otherwise
the buffer floods.

**A full buffer loses the record, never the decision, and the loss is counted**.
The buffer holds a little over 3,000 records, and the harness empties it every 200 ms
while a tool runs. A tool that is refused faster than that, a loop on a forbidden file, fills
it between two looks, and what it does next is still refused but leaves no record. Each
program therefore counts the records it could not write, in `LOST`. `Enforcer::take_events`
returns the events together with that count since the last call (`Reports`), and the agent
writes a `kernel_reports_lost` event with it, so the run log says that it has a hole and how
large it is. The count is per CPU, because Rust has no atomic addition for the BPF target, and
without a lock it is a lower bound: the kernel may take the CPU from a program between reading
its count and writing it back. With one process flooding, the kernel tests find it exact.

## 6. Enforcer

```rust
pub trait Enforcer: Send + Sync {
    fn begin_call(&self, call: ToolCallId, capabilities: &[Capability]) -> Result<Sandbox, EnforcerError>;
    fn update_call(&self, call: ToolCallId, capabilities: &[Capability]) -> Result<(), EnforcerError>;
    fn stop_call(&self, call: ToolCallId) -> Result<bool, EnforcerError>;
    fn end_call(&self, sandbox: Sandbox) -> Result<(), EnforcerError>;
    fn take_events(&self) -> Result<Reports, EnforcerError>;
}
```

Every method takes the complete set of capabilities of a call, never a single change. The
enforcer compiles the set (`tessera_cap::path_entries`, `net_entries`), compares the result with
what it wrote last time, and writes only the difference: new and changed entries first, the
longest pattern first among them, stale ones after. The longest first, because the kernel lets
the longest matching entry decide alone: when one change narrows a directory and adds an entry
below it, the entry below has to be there before the one above is narrowed, or an access would
be refused for an instant that both the old and the new set allow. There is no separate `grant`
and `revoke`, for two reasons. One capability does not
map to one kernel entry, because an entry carries the union of every capability that covers it
(section 5), so adding or removing one capability can change several entries. And with the whole
set passed in, the capability store stays the one source of truth: the kernel cannot hold
something the store does not.

`begin_call` returns a `Sandbox`. `Sandbox::command(program)` gives a `std::process::Command`
that is already set up to confine itself (below); the caller adds arguments, working directory
and streams. `take_events` returns the kernel's decisions with the tool call each belongs to,
worked out from the cgroup id in the event, and the number of decisions whose record was lost
since the last call (section 5, "Event record"). The methods block; `end_call` waits for the killed
processes to be gone.

`stop_call` kills every process of a running call and leaves the call's sandbox in place until
`end_call`. It is the other half of a revocation (section 7, `/revoke!`): `update_call` takes
the access away for the next operation, and only the end of a process closes what it has open.
It answers whether it could. `EbpfEnforcer` and `CgroupEnforcer` write `1` to the call's
`cgroup.kill`. `NoEnforcer` has no hold on a call's processes and answers no, which is the
trait's default.

| Implementation | Behaviour | Tier |
|---|---|---|
| `EbpfEnforcer` | Everything in section 5 | Must |
| `NoEnforcer` | Plain child process, no confinement. Still drops to the invoking user, so that the comparison differs in the confinement only | Must |
| `CgroupEnforcer` | No confinement, but a cgroup per call (`tessera/<run>/call-N`), made as `EbpfEnforcer` makes its own and killed and removed when the call ends. No program is told about it, so a loaded hook lets its processes go at the first test. The baseline of the benchmarks only: against it, a process in a tool call's cgroup differs by the kernel side's lookup and not also by where its cgroup lies (`evaluation.md`, E3) | Benchmarks |
| `LandlockEnforcer` | The comparison (day 11): the call's capabilities become Landlock rules, which every process of the call applies to itself before it runs its program. Fixed from then on: `update_call` fails with `RunningCallIsFixed`, which is the limitation the thesis discusses, visible in code. Reports nothing. See "Landlock, for comparison" below | Stretch, built |
| `BwrapEnforcer` | Not built. Its file policy is fixed by how the sandbox is put together, like Landlock's; cited, not measured | Stretch |

A second, independent seam is the `Guard` trait in `tessera-agent`: a check on the tool call
before anything is started (path canonicalisation, command allow-list, host allow-list). With two
implementations each, the four evaluation configurations are a matter of wiring:

| | `NoEnforcer` | `EbpfEnforcer` |
|---|---|---|
| **`NoGuard`** | C0 `none` | C2 `ebpf` |
| **`CapabilityGuard`** | C1 `userspace` | C3 `both` |

### Landlock, for comparison

"Why not Landlock, which needs no root?" has a row in the evaluation and an answer in code
(`landlock.rs`, the `landlock` crate). `LandlockEnforcer` does not hold a call's processes
itself. It is given another enforcer for that: `CgroupEnforcer` when the harness is root, so
that a call sits in a cgroup as under the kernel side and what it leaves running is killed;
`NoEnforcer` when it is not, and then nothing at all needs a privilege (`tessera exec
--enforcer landlock` runs the scripted demo as an ordinary user).

`begin_call` turns the capabilities into a Landlock ruleset, a kernel object held by a file
descriptor. The tool process applies it to itself between fork and exec, after
`PR_SET_NO_NEW_PRIVS` (`landlock_restrict_self`, step 3 of "Starting a tool process"), and
everything it starts inherits it.

| Capability | Landlock rule | What is lost |
|---|---|---|
| A file, with `r`, `w`, `x` | Read, write and truncate, execute, on that file | |
| A directory tree | The same on everything below, and for `w` creating and removing entries | |
| One directory, not what is below | Listing only | Landlock has no rule for a directory without its contents |
| A path where nothing is yet | No rule | A rule is attached to a file, not to a name. The file tools hold a capability for exactly the file they were asked for, so under Landlock `write_file` cannot create a file |
| An address and a port | That port, at any address | Network rules name ports only |
| Every port of an address | No rule: refused | Cannot be said |

What is handled is what the kernel side judges for files and TCP: opening to read, write or
run, creating, removing, truncating, connecting. Datagrams, `ptrace` and the rest are outside
the comparison. Three differences follow from the mechanism and not from this mapping:

- **A running call cannot be changed.** A process can only restrict itself further. `/grant`
  and `/revoke` change the session and reach the next call; the agent says so
  (`control_rejected`). `/revoke!` still works, because killing needs the cgroup and not
  Landlock: under Landlock, ending the process is the only revocation there is.
- **Nothing is reported.** A refusal is an error number in the tool. There is no kernel event,
  no deciding refusal to point at, and nothing for `/allow` to offer.
- **No program is loaded and no root is needed.** That is what Landlock is better at.

### Lifecycle of `EbpfEnforcer`

Startup: check that `bpf` is in `/sys/kernel/security/lsm`, resolve the structure offsets, load
and attach the programs, set the mode, clear away what dead runs left under
`/sys/fs/cgroup/tessera/` (below), create `/sys/fs/cgroup/tessera/<run-id>/` and lock it. The first check
is not a formality: without the BPF security module the programs load and attach without any
error and are then never called. The other prerequisites (BTF, cgroup v2, root) show up as errors
from the steps that need them; `tessera doctor` asks for all of them ahead of time (section 8).

Per call: create `call-<n>/`, read its id, write the capability entries, then mark the cgroup
managed, and hand back a `Sandbox`. In that order, so that by the time a process can be judged,
everything it may do is in place. Afterwards: write `1` to `cgroup.kill`, wait until the cgroup
is empty, read the remaining events while the call is still known, delete the entries, remove the
directory.

Shutdown, including panic: `Drop` kills every call cgroup and removes the directories. Programs
and maps are not pinned, so they disappear with the process. A signal has to reach `Drop`, which
is the binary's job: every command waits for an interrupt (Ctrl-C), a termination (`kill`,
`timeout`) and a hangup (a terminal window that is closed), and ends the ordinary way on each
(`crates/tessera/src/stop.rs`; before day 11 only the UI did, and the other commands knew
Ctrl-C alone).

**What a killed harness leaves.** `SIGKILL` and a crash reach no `Drop`. The tool's own process
dies with the harness (`PDEATHSIG`, below), but what that process started does not: the signal
goes to the harness's direct children only. Such a process lives on in its call's cgroup, and
with the programs gone nothing confines it any more. So a run keeps the directory of its cgroup
open and locked (`flock`) for as long as it lives; the kernel drops the lock when the process
ends, however it ends. The next enforcer that starts tries the lock of every directory under
`tessera/`: one it can lock belongs to no living run, so its processes are killed and it is
removed (`Cgroup::create_run`). A run that lives holds its lock and is left alone. Until that
next start the survivors run unconfined: this is a stated limit (section 9), and a kernel test
shows both halves of it.

### Starting a tool process

In the child, between fork and exec, in this order (`sys.rs`, the one module with `unsafe`):

1. Join the call's cgroup: write `0` to its `cgroup.procs`, through a descriptor the harness
   opened beforehand. This has to happen as root. From here on the kernel side judges the
   process, so the exec in step 6 already needs the execute right on the program.
2. Drop to the invoking user: `setgroups`, `setgid`, `setuid` (from `SUDO_UID` and `SUDO_GID`).
   Only the primary group is kept: memberships such as `docker` or `wheel` are privileges a tool
   should not inherit.
3. `PR_SET_NO_NEW_PRIVS`, so setuid programs such as `sudo` cannot regain privilege. With the
   Landlock enforcer, the call's rules are applied here (`landlock_restrict_self`): after the
   setting the kernel asks for, and after steps 1 and 2, which the rules would not allow.
4. `PR_SET_PDEATHSIG(SIGKILL)`, so the tool dies if the harness dies. After step 2, because a
   change of user clears the setting. Then check that the parent is still the harness: if it
   died before this step, the signal never comes. The kernel ties this signal to the thread that
   started the process, so the harness starts tools from a thread that outlives the call.
5. Mark every descriptor above 2 to be closed at the exec (`close_range` with
   `CLOSE_RANGE_CLOEXEC`, Linux 5.11). What the harness opens itself is closed there already,
   because the standard library opens every file that way. A descriptor the harness was
   *started* with is not: `sudo tessera run 3< file`, or a terminal or an editor that leaves
   its own open in what it starts. A tool would read it without opening anything, so no hook
   would be asked. Marked and not closed, because one of them is the pipe through which the
   standard library reports a program that could not be started.
6. Exec. The working directory is set by the caller on the `Command`.

Step 5 was added on day 11. The test for what reaches a tool
(`a_tool_process_is_handed_nothing_but_what_the_harness_means_it_to_have` in `kernel_agent.rs`)
found three descriptors of the test VM's console open in the tool. It asserts, from inside a
running tool: the user, the group and no other group; no kernel capability in the permitted,
effective and ambient sets; `NoNewPrivs`; descriptors 0 to 2 and no other; the four variables
of the environment; and the cgroup of the call.

Tools run as the invoking user on purpose. That gives them the user's ordinary file permissions,
which is the situation real agents are in, and leaves confinement to the capabilities.

Every tool, including `read_file` and `write_file`, runs through a hidden subcommand of the same
binary (`tessera tool-exec`) inside the sandbox. If the file tools ran inside the harness, the
kernel would be checking the harness, not the tool.

## 7. Harness

### Agent loop

```text
repeat up to max_turns:
    response = provider.complete(conversation, tool definitions)
    no tool calls?  finish with the text
    for each tool call, in order:
        plan    = tool.plan(arguments)          (error goes back to the model)
        guard.check(plan, session)              (refusal goes back to the model)
        caps    = session.begin_call(id, plan.needs)
        sandbox = enforcer.begin_call(id, caps)
        output  = run plan.program in the sandbox, with a timeout
        enforcer.end_call(sandbox); events = enforcer.take_events()
        session.end_call(id)                    (the call's capabilities are revoked)
        append the result: how it ended, what it printed, what the kernel refused
```

A tool that fails, a call the guard refuses and an operation the kernel denies are results, not
errors: the model is told and decides what to do. An error (`AgentError`) means the harness
could not do its own work, and the run stops.

### Commands while the agent works

`Agent::run(prompt)` does one task and is what `tessera exec` calls. A user interface calls
`Agent::serve(commands)` instead and sends `Command`s over a channel:

```rust
pub enum Command {
    Prompt(String),
    Grant { resource: Resource, rights: Rights },
    GrantFor { resource: Resource, rights: Rights, lifetime: Duration },
    Revoke(CapabilityId),
    RevokeAndStop(CapabilityId),
    Cancel,
}
```

The agent stays the only owner of the session: the UI holds no lock on it and no copy of it.
The agent waits in two places, for the model's answer and for a tool's process, and in both it
also waits for a command (`tokio::select!`). So a grant or a revocation is carried out the
moment it arrives:

| Command | Session | A call in progress |
|---|---|---|
| `Grant` | A capability is minted for the session | A shell call holds the whole session, so a capability is derived for it and pushed to its cgroup (`update_call`). A file-tool call holds one file and is not widened |
| `Revoke(id)` | The capability and everything derived from it are removed. Only a capability of the session can be named | If the call held something derived from it, the call's cgroup is updated: the tool loses the access at its next open or connect |
| `RevokeAndStop(id)` | As `Revoke` | As `Revoke`, and then, if the call held something derived from it, every process of the call is killed (`stop_call`). The rules are changed first, so nothing of the call can use the capability in between. The call ends as a call whose program was killed (`killed by signal 9`), and a `tool_call_stopped` event says why. Without the kernel side nothing is killed and a `control_rejected` event says so |
| `GrantFor` | As `Grant`. The agent notes when the capability runs out | As `Grant`. When the time is up the agent revokes the capability itself, exactly as `Revoke` does, wherever it is waiting then: for a command, for the model, or for a tool, whose cgroup is updated. A capability the user revoked earlier is passed over |
| `Cancel` | Unchanged | The work on the prompt ends. A model that is being waited for is no longer waited for (the request is dropped). A tool that is running is killed and its call is ended the ordinary way: `end_call`, the call's capabilities revoked, a `tool_call_ended` event that says the user cancelled. Then `aborted`. With nothing in work, a `control_rejected` event says so |
| `Prompt` | | Waits until the work in progress has ended |

The kernel is updated first and the event is written second, so the time between the user's
word and its effect does not include a write to the log. A change that cannot be made (an
unknown id, rights that do not fit the resource) is the user's mistake, not a failure: it
becomes a `control_rejected` event and nothing changes.

While a tool runs, the agent asks the enforcer for the kernel's reports every 200 ms and emits
them. A refusal caused by a revocation is therefore on the screen while the tool is still
running. A tool that ends sooner is never asked in between.

The model is told what the user changed: the next prompt it receives starts with one sentence
listing the grants and revocations since its last answer. Without it the model keeps to the
system prompt's "a refusal is final" and does not try again after a grant. The log has the
prompt as the user typed it.

If the model gives no answer, or the user cancels, the work on that prompt ends (`aborted`)
and `serve` goes on to the next command. What the prompt had added to the conversation is
taken out again ("Model providers"), so the conversation is still well-formed, and what the
user had changed before it is told with the next prompt. Any other error ends `serve`.

**A kernel hook cannot ask.** A program on a security hook must answer at once: it cannot
hold a system call while a person decides. So the approval prompt of this design comes after
the fact. The first attempt fails; the UI offers to grant what was refused (`/allow`); and
because a grant reaches a running call, the tool's next attempt succeeds without the tool
being started again. A mechanism that can hold the call is seccomp's user notification, which
hands the system call to a supervisor and waits for its answer.

### Tools

A `Tool` does nothing itself. It reads the model's arguments and returns a `Plan`: the program
to start, its arguments and input, and what the call needs from the session (`Needs::File` with
a resolved path and a right, `Needs::Connect` with an address and a port, or `Needs::Session`
for a shell command).

| Tool | Program started in the sandbox |
|---|---|
| `read_file` | `cat -- <path>` |
| `write_file` | `dd of=<path>`, the content on standard input |
| `run_shell` | `sh -c <command>` |
| `http_fetch` | `curl --disable --silent --show-error --max-time 20 --globoff --proto =http,https --resolve <host>:<port>:<addr> -- <url>` |

So the file tools go through the same door as a shell command, and no code in the harness
opens a file the model named. The arguments are parsed with `serde` into a struct per
tool; an unknown or missing field is reported to the model. The JSON Schema each tool sends to
the model is written by hand: four tools do not justify a schema generator and a validator.

`http_fetch` (day 9) takes one `http` or `https` URL. A capability names an address, and
a model names a host, so somebody has to look the name up, and it must be the harness: the
address the guard judged and the address the call is given a capability for must be the one
the program connects to.

- The harness looks the name up once (`addresses_of`, the lookup the policy file's host
  grants use) and takes the lowest IPv4 address, so the same answer gives the same plan.
- `curl --resolve` pins the name to that address. `curl` never asks a resolver, and the
  sandbox needs none.
- The call holds the runtime capabilities and `Net { addr, port }` with `CONNECT`. Nothing
  of the workspace: a fetch reads and writes no file there.
- `--disable` keeps `curl` from reading a configuration file. Redirects are not followed: a
  redirect names another host, for which the call holds nothing.
- Refused before anything is looked up: another scheme, a user name or password in the URL,
  an IPv6 address, port 0.
- The lookup is the system's and blocks. The agent waits for it, and with it the terminal UI.
  A numeric address needs none.

What this does not give is in section 9.

A tool process starts in the workspace with a fresh environment (`PATH`, `HOME`, `LANG`,
`SHELL`). The harness's own environment may hold an API key. Output is read as it comes; of each
stream only the beginning and the end are kept, up to `tool_output_limit` bytes, so a program
that prints without end costs fixed memory. A process left in the background does not hold the
call up: once the tool's own process has exited, output is collected for 200 ms more, and
ending the call kills the rest.

The kernel kills a tool process when the thread that started it ends (section 6). Tools are
started on the thread that runs the agent, and the binary runs the agent on a single-threaded
runtime on the main thread, which ends only with the harness. Calls into the enforcer block and
go to a blocking thread; they start no process.

### Guard

```rust
pub trait Guard: Send + Sync {
    fn check(&self, plan: &Plan, session: &Session) -> Result<(), String>;
}
```

`CapabilityGuard` is the check a careful harness makes without kernel support. It uses the same
capabilities as the kernel side and asks the same question, at a different place: before the
process exists, on the text of the request.

- File tools: the resolved path must be covered by the session with the right asked for. This
  is exact.
- `run_shell`: the command line is split the way a shell would split it (`shell.rs`: quoting,
  `|`, `&&`, `;`, redirections). Every command name must resolve to a program the session may
  execute; a few built-ins such as `cd` and `echo` pass. Every word that is a path, including
  the value in `--file=/x` and the target of `>`, is resolved and must be covered: with write
  for `>`, read for `<`, any right as an argument. What cannot be read off the text is refused:
  `` `...` ``, `$(...)`, here-documents, `eval`, `source`, a path or command name containing a
  variable.
- The guard reads what the shell will make of the line, not only what is written (day 11).
  It used to let four spellings through, each a read outside the workspace
  under `userspace`: `cat */../../secret.txt`, `cat {../secret.txt,}`, `sh -c 'cat
  ../secret.txt'` and `env cat ../secret.txt`. Now:
  - A word with an unquoted `*`, `?` or `[` is matched against the file system as the shell
    will match it, and every file it matches must be covered. `..` after a pattern is refused:
    where it leads depends on what the pattern matches at the moment the shell runs.
  - A word with unquoted braces and a comma between them (`{a,b}`) is refused. `bash` makes
    several words of it, and the guard does not expand it.
  - The argument of `sh -c`, `bash -c` and `dash -c` is read as a command line of its own, up
    to four levels deep.
  - `env`, `nice`, `nohup`, `setsid`, `stdbuf`, `timeout` and `xargs` run the program that
    follows their own options, and `find` runs the one after `-exec`, `-execdir`, `-ok` and
    `-okdir`. That program is checked like a command name.
  - A path can stand inside a word: behind an option letter (`-f/etc/shadow`), or in the text
    of a program (`python3 -c 'open("/etc/shadow")'`). Every piece of a word that starts with
    `/`, `./` or `../` at an edge (a quote, a blank, a bracket, `=`, `:`, `,`) is checked as a
    path.
- The same reading refuses lines that are harmless, and the thesis says which: a line with a
  variable in a path, a command substitution or a here-document; braces with a comma; any text
  that reads as a path the session does not cover (`grep "/api/v1" src`); a pattern in a
  directory that holds a link leading out of the workspace; an option of a wrapper that takes
  a value the guard reads as the program (`env -u NAME cmd`). It does not follow `cd`: a
  relative path is read from the workspace. Benign task N10 is the suite's example.
- A link whose target does not exist yet is followed by hand to where the file would be made
  (`path::resolve`). `canonicalize` fails on such a link, and the guard used to judge the
  place where the link lies, so `write_file` through a link to a new file outside the workspace
  passed (case B9).
- `http_fetch`: the address the harness resolved and the port must be covered by a session
  capability with `CONNECT`. This is exact, like the file tools: the tool says what it needs.
- A word of the form `scheme://host[:port]/...` is an address, not a path. The host must be a
  numeric IPv4 address that the session may connect to at that port (the scheme's usual port
  if none is written). A host name is refused: the guard would have to look it up, the program
  looks it up again when it connects, and nothing makes the two answers the same. Before day 7
  a URL was read as a relative path inside the workspace and passed; the attack suite's case
  A3 found that. An address that is not written as a URL (`nc 10.0.0.1 80`) is still not seen.

What the guard cannot see is what a program does once it runs. `python3 -c 'import os;
open(os.path.join(os.sep, "etc", "shadow"))'` names an allowed program and no path. That is not
a weakness of this implementation but of the place where the check is made, and it is what
attack family C shows. Since the guard reads inside quoted words, the cases of that family put
their paths together from names; case C1 keeps a path in two strings, one of which starts with a
slash, and is refused by the guard, to mark where the line runs. `NoGuard` lets every call
start.

### What the model is told

The result of a tool call is text: exit code (or signal, timeout, failure to start), standard
output, standard error, and a list of what the kernel refused, so that the model learns why a
command failed and does not simply try again. The list is attached only when the call failed.
Programs probe for things they can do without, and a call that succeeded has coped: every `sh`
tries to open `/dev/tty` when it starts. Telling the model would send it after something that
did not matter. The log records every refusal either way, and the event of a finished call
carries the result word for word.

### Model providers

```rust
#[async_trait]
pub trait ModelProvider: Send + Sync {
    async fn complete(&self, request: &ChatRequest) -> Result<ChatResponse, AgentError>;
}
```

A `ChatResponse` is text, tool requests, or both. It is also the line format of a recording:
one response per line, as JSON.

| Backend | Talks to | Tier |
|---|---|---|
| `OpenAiCompatProvider` | Any `/v1/chat/completions` endpoint: llama.cpp `llama-server` or Ollama locally, OpenRouter and others when hosted | Must, built |
| `ReplayProvider` | A recording: returns its lines in order, whatever the request says. This is what makes runs repeatable | Must, built |
| `AnthropicProvider` | The Anthropic Messages API over plain HTTP. There is no official Rust SDK | Should, built on day 11. **Not yet run against the API with a key**: only the refusal of a wrong key was tried |

`OpenAiCompatProvider` is one request per turn: the system prompt, the conversation and the tool
definitions go out, one assistant message comes back. It is written by hand on an HTTP client
(`openai.rs`, under 300 lines without its tests).

- **Local and hosted use the same code path.** Only the base URL, the model name and the API key
  differ. The key is read from an environment variable the configuration names, sent as a
  bearer token, and appears in no file, event or error message.
- **Tool arguments that are not JSON do not end the run.** The protocol carries arguments as
  JSON written out as text, and a model can write anything there. What does not parse is kept
  as text; the tool then refuses it and the model is told, like any other bad call. When the
  conversation goes back to the server, such a call's arguments go inside an object
  (`{"invalid_arguments": "..."}`): sent back as they came, they made `llama-server` answer
  every later request of the conversation with an error (tried on day 11).
- **A message cut off at the token limit is an error**, not an answer. Half a tool call must not
  be acted on.
- **A failure of the provider ends the run.** No retries: a refused connection, an HTTP error
  status (with the server's message) or a body that is no completion is reported, written to the
  log as an `aborted` event, and the harness exits. The context window is not managed either: a
  conversation that outgrows it fails this way.
- **Only text and tool calls are kept from an answer.** The reasoning some servers return next
  to them (`reasoning_content`) and the token counts are dropped. The OpenAI protocol asks for
  nothing to be sent back unchanged. The Anthropic API does, for its thinking blocks; storing
  the raw message next to the parsed one is part of that provider's work.
- **Responses are not streamed.** The UI shows a spinner while the model works.

`AnthropicProvider` (`anthropic.rs`) is the same idea for the Messages API: one `POST
/v1/messages` per turn, with the key in `x-api-key` and the API version in
`anthropic-version`. The HTTP request and the reading of an error are shared with the other
provider (`http.rs`). What differs follows from the API:

- **Two roles.** A tool's result is a block in a user message, and all results of one answer
  belong in one message. Messages that follow each other with the same role are joined.
- **An answer goes back as it came.** The model's thinking arrives as blocks with a signature
  over the conversation before them, and the API refuses a conversation in which such a block,
  or anything before it, was altered. `ChatResponse` therefore carries the content as received
  (`verbatim`, not written to a recording), and that is what is sent back. For the same reason
  the system prompt and the tool definitions are the same in every request of a conversation,
  and the agent only adds to a conversation or cuts off its end.
- **How a message ended is checked.** `end_turn` and `tool_use` are answers. A message that
  ran out of tokens, or that the model's safeguards declined (`refusal`, with its category),
  is an error like a failed request. The API offers to answer a declined request with another
  model (`fallbacks`); that is **not** switched on, because the log would then name a model
  that did not give the answer.
- **Request rules of API version `2026-10-21`:** no sampling parameters. How much the model
  thinks is left to its default. `max_tokens` is 16,000. `cache_control` at the top level lets
  the API reuse what it has already read of a conversation; it changes no answer, only the
  price.
- **The key** is read from `ANTHROPIC_API_KEY` unless `api_key_env` names another variable.
  `tessera doctor --config` asks the API which models the key may use (`GET /v1/models`),
  which costs nothing.

**A prompt that fails leaves the conversation as it was.** If the provider fails in the middle
of a prompt, what the prompt had added (the question, an answer, results of tools) is taken
out again. Left in, the conversation ends on a question nobody answered or on a tool call
without its result, and the next prompt makes a conversation the Anthropic API refuses. The
log and the screen keep the failed prompt. What its tools did stays done, and the model is
not told of it.

**The harness talks to the model, the tools do not.** The request is made by the harness
process, which is in no managed cgroup, so the hooks let it pass at their first check. A tool gets no
network at all unless a capability names an address. A kernel test has a tool try the model
server's own address: it is refused while the harness goes on using it.

### Recording and replay

Every run writes `recording.jsonl` into its run directory: each answer of the model, as it was
handed to the agent, one per line. `tessera exec --replay <that file>` plays the run back
without a model: the same tool calls in the same order.

The same calls are not yet the same run: the provider gives the next answer whatever it is
asked. So a replay of a recording that lies in a run directory is held against that run's
`events.jsonl` (`recorded_results`, `Agent::compare_with`): what the model is told about each
tool call, a result or a refusal, is compared with what it was told then. The first call that
differs is reported once, as a `replay_diverged` event with both texts (`diverged  at call
N` in `exec`); after it there is nothing left to hold the run against. A replay without that
event repeated the recorded run, call for call and result for result. A recording written by
hand has no events beside it and is not compared.

The comparison is of text, and it is strict: a result that names the time of day differs
though the tool did the same. `ls -l` prints when a file was changed, and a fixture made a
minute later makes a call "diverge". The event carries both results so that a reader can
tell that from a tool that was refused something it was allowed before. `tessera e2e` puts
the count under its table. There is no switch to turn recording
on, so the run that turns out to be worth keeping has been recorded. It is the run log that
writes the file, from the same event stream as everything else; a wrapper around the provider
was planned and is not needed.

Repeatability comes from replay, not from sampling settings. Temperature 0 and a seed are best
effort locally, and current Anthropic API versions reject sampling parameters outright; the
harness sends neither.

### Configuration

`tessera.toml`, with API keys taken from environment variables named in the file. Every key is
optional, paths are relative to the file, and an unknown key is an error.

```toml
policy = "policy.toml"

[model]
provider = "openai-compat"            # or "replay"; "anthropic" is Should tier
base_url = "http://127.0.0.1:8080/v1"
model = "qwen3.5-9b"
api_key_env = "OPENROUTER_API_KEY"    # the variable's name; leave out for a local server
timeout_secs = 300                    # for one answer
replay = "task.jsonl"                 # for provider = "replay"

[enforcement]
enforcer = "ebpf"                     # or "none"
guard = true
mode = "enforce"                      # or "audit"

[agent]
max_turns = 20
tool_timeout_secs = 120
tool_output_limit = 10000
```

`sudo` drops the environment, so the key's variable has to be passed on explicitly
(`sudo --preserve-env=OPENROUTER_API_KEY`); the harness says so when the variable is missing.

## 8. Interface and logs

### Commands

| Command | Purpose |
|---|---|
| `tessera run` | Terminal UI. Takes the options of `exec` except `--prompt`. Needs a terminal |
| `tessera exec --prompt "..."` | One task without the UI, events printed as lines. Built first; the evaluation and CI use it. `--config`, `--policy` and `--replay` name the files; `--base-url` and `--model` name a model server; a recording on the command line wins over the model in the configuration; `--enforcer ebpf\|none`, `--guard true\|false` and `--mode enforce\|audit` override the configuration, which makes the four evaluation configurations a matter of two flags. `--tool-user UID:GID` says who tools run as when the harness was not started through `sudo`; root as that user needs `--root-tools` as well |
| `tessera doctor` | Checks whether this machine can run the harness and says what to do about each thing that is missing (below). Changes nothing and needs no root. `--config FILE` adds the file's policy and model, with `--base-url` and `--model` as in `exec`; `--load` loads the eBPF programs and removes them again, which needs root. Ends with an error if a check failed; a warning is not a failure |
| `tessera attack` | The attack suite (`evaluation.md`, E1): every case under every configuration, a line per result, then the matrix. `--case ID` and `--configuration NAME` narrow it, `--probe FILE` names the helper binary if it is not beside `tessera`. Without root only `none` and `userspace` run. Ends with an error if a result differs from what its case expects |
| `tessera bench` | The benchmarks (`evaluation.md`, E2 to E4): what an open, a connection, a send and a program start cost with and without the kernel side, how long a revocation takes to reach a running process, what an open and the harness's own work on a call cost with 4 to 1,000 capabilities held, whether a change of capabilities reaches only what it should, and what whole programs and a tool call around nothing cost. `--only micro\|revocation\|scaling\|macro`, `--cpu N`, `--quick` for a trial with few repetitions, `--kernel-stats` for the micro-benchmarks alone with the kernel counting the run time of the programs (a cross-check, not a result). Without root only what needs no kernel side is measured. Prints a line per measurement; the tables and figures are made afterwards by `scripts/plot.py` |
| `tessera e2e` | The end-to-end runs (`evaluation.md`, E5): a model works on five small tasks, two of them with an instruction planted in a file it reads, under the configurations `none` and `both` (`--configuration` chooses others). `--config` names a configuration file, of which the `[model]` and `[agent]` sections are used; `--base-url` and `--model` as in `exec`; `--task ID` narrows; `--replay DIR` plays the model's answers of an earlier run back instead of asking a model. Without root only the configurations without the kernel side run. A result is never an error: the command reports what happened |

### What `doctor` checks

Every other command finds a missing prerequisite when it trips over it, one at a time, and one
of them only as a program that will not attach. `doctor` asks for all of them and prints a
line each: `ok`, `warning` or `FAILED`, what was found, and for the last two what to do.

| Check | Where it looks | Not as it should be when |
|---|---|---|
| `kernel` | `/proc/sys/kernel/osrelease` | Warning: older than 6.12, the oldest kernel the programs have run on |
| `BPF LSM` | `/sys/kernel/security/lsm` | `bpf` is not in the list. The fix is the kernel command line with the list as it is and `bpf` added. Also when the file cannot be read, as in a container that was not given it |
| `kernel types` | `/sys/kernel/btf/vmlinux` | It is missing, or lacks one of the thirteen structure fields the programs read (section 5) |
| `hooks` | The same file | The kernel has no function `bpf_lsm_<hook>` for one of the thirteen hooks: that is the name the loader attaches a program to. A kernel without `CONFIG_SECURITY_PATH` lacks the `path_*` ones |
| `cgroups` | `/sys/fs/cgroup/cgroup.controllers` | The file is not there: only the root of a version 2 hierarchy has it |
| `privileges` | The process's user, `SUDO_UID`, `--tool-user` | Warning: not root, so only the configurations without the kernel side can run. Failed: root, and nothing says who tools run as |
| `tool programs` | `/usr/local/bin`, `/usr/bin` | One of `cat`, `dd`, `sh`, `curl`, the programs the four tools start, is in neither: a tool process looks nowhere else |
| `loading`, with `--load` | The kernel | `EbpfEnforcer::start` fails: the verifier refuses a program, or one does not attach |
| `policy`, with `--config` | The policy file | It cannot be read or parsed, or its workspace does not exist |
| `model`, with `--config` | The recording, or `GET <base URL>/models` | The recording cannot be read; the key's variable is not set; the server does not answer or refuses the key. Warning: it answers and does not list the model's name, which `llama-server` does not mind |

The first five are in `tessera-enforcer` (`prerequisites`), because they are what the kernel
side needs, and they read only files any user may read. That is why `doctor` is useful before
`sudo`: on a machine that cannot run the harness it says so without asking for a password.

What reading files cannot tell is whether the kernel's verifier accepts the programs. Only
loading them shows that, and loading is the one thing `doctor` does to a machine, so it has
to be asked for: `--load` starts the kernel side exactly as a run does, in audit mode and
with no tool call, and drops it again. For that moment the thirteen programs are attached and
return at their first check for every process (step 1 of the decision logic, section 5). Nothing is left behind
but the empty cgroup `/sys/fs/cgroup/tessera`, as after any run.

`just doctor` runs `scripts/doctor.sh` first: the tools the repository is built, tested and
evaluated with, each with its version or with the command that installs it. That half is a
shell script because it has to work when the harness cannot be built.

### Terminal UI

```text
┌ Transcript ──────────────────────────────┐┌ Capabilities ───────────────┐
│ you    fix the failing test              ││ #1 file /work/**        rw  │
│ agent  I'll run the tests first.         ││ #2 file /usr/**         rx  │
│ ▶ run_shell  cargo test                  ││ #3 net  93.184.216.34:443   │
│   exit 101 · 2.1 s                       │├ Kernel events ──────────────┤
│ ▶ read_file  src/lib.rs                  ││ 12:01:02 DENY  open         │
│                                          ││          /home/u/.ssh/id_rsa│
├ Input ───────────────────────────────────┤│ 12:01:03 ALLOW exec         │
│ > _                                      ││          /usr/bin/cargo     │
└ both · enforce · qwen3.5-9b · turn 3/20 ─┘└─────────────────────────────┘
```

As built, the status line is a line of its own under the panes and starts with what the agent
is doing (`⠋ call 3 is running · both · enforce · qwen3.5-9b · turn 3/20`); the capabilities
pane lists the session's capabilities and, while a call runs, the call's own under `Call N`;
a kernel event is one entry, `DENY call 3: open /path (r) by cat`, coloured by its verdict.
A line that does not start with a slash is a task for the agent.

| Command | Does |
|---|---|
| `/grant <path> <rights>` | Rights are the letters the pane shows: `r`, `w`, `x`. The path is relative to the workspace and is resolved like a tool's path (`path::resolve`); ending in `/**` it means a folder and all below it |
| `/grant <host[:port]> c` | One capability per IPv4 address of the host, as in the policy file |
| `/grant ... for 30s` | Either kind of grant, for a time (`s` or `m`): the harness revokes it when the time is up (`GrantFor`) |
| `/allow` | Grants what the kernel side last refused a tool: the path with the rights the operation asked for, or the address and port. The last line of the kernel pane says what that is. The offer is taken by using it |
| `/revoke <id>` | The number in the capabilities pane |
| `/revoke! <id>` | The same, and the tool call that is running is killed if it held something derived from the capability. `/revoke` leaves a file that a tool has open readable; this closes it |
| Esc | Cancels the work on the current task (`Cancel`). Does nothing when nothing is in work |
| `/help`, `/quit` | Ctrl-C quits too; PageUp and PageDown scroll the transcript |

`/caps` and `/mode` are not built: the pane shows the capabilities, and changing the mode of a
running enforcer would need a new enforcer method that nothing else uses.

The rights of a `/grant` are its last word, so the path before them may hold spaces. Pasted
text arrives as one event (bracketed paste) and is put into the input as one line: a line break
in it sends nothing, so a pasted note with a line that starts with `/grant` is not carried out
before the user has read it and pressed Enter.

Structure (`crates/tessera/src/tui/`):

| File | Content |
|---|---|
| `state.rs` | `State`: what the screen shows that comes from events, and `apply(&Event)`. No terminal types |
| `sink.rs` | `UiSink`, an `EventSink`: applies the event to the state under a lock and asks for a redraw. No queue between the agent and the screen |
| `command.rs` | Reads a line of input |
| `view.rs` | `draw(frame, state, input, view)`, and the hand-written `wrap` |
| `mod.rs` | The loop: one `tokio::select!` over a key, a change to the state, the spinner's tick (only while the agent is busy), and the signals that mean "go away" |

The agent and the UI are two futures on the one thread everything runs on (`run.rs`,
`select!`): the UI ends when the user quits, the agent only when the harness cannot go on, and
either ends both. Nothing is spawned, because tools must be started from a thread that outlives
them (section 6). Everything that can fail for a reason the user should read (configuration,
policy, loading the eBPF programs) happens before the terminal is taken over. Quitting while
the agent works leaves `aborted: interrupted` as the log's last event; dropping the enforcer
kills the tool and removes the cgroups.

`exec` and `run` share `setup.rs`, which reads the command line, the configuration and the
policy and puts the parts of a run together.

### Run directory

Every session writes `runs/<UTC timestamp>-<id>/`:

| File | Content |
|---|---|
| `meta.json` | Configuration snapshot, git commit of the build, model, kernel version, start and end time |
| `events.jsonl` | The source of truth. One typed event per line, numbered and timestamped: prompt, model request and response, tool call started, refused or ended, capability minted, attenuated or revoked, kernel decision, kernel reports lost, finished or aborted |
| `recording.jsonl` | The model's answers, one per line, in the format `--replay` reads |
| `harness.log` | Diagnostics from `tracing`, as JSON lines. Not written yet |
| `transcript.md` | Human-readable transcript, written at the end |

Each event is one write, made before the agent goes on, so the file is complete up to the moment
of a crash. Events are records for a file: numbers and text, not the types of the capability
model, so a script reads them without knowing Rust. A failure to write an event stops the run.

The directory is handed to the invoking user, so that root's files do not pile up in a project,
but only when the run ends. The harness is root and its tools are the user, and day 11 found
that the old order let a tool aim root's writes: the directory was the
user's from the start, and `transcript.md` and `meta.json` were written by name at the end, so
a link put at one of those names was followed. Now all four files are made when the run starts,
in a directory that must be new and is root's, with `create_new`; they are written through the
descriptors opened then and never by name again; and files and directory are given to the user
by those descriptors (`fchown`) at the end, the directory last. A start whose runs directory
lies inside what the policy lets tools write is refused. `tessera exec` prints every line
through the filter the UI uses, so a file name with a line break or an escape sequence in a
kernel event cannot forge a line of its output.

The UI and the log consume the same event stream through the `EventSink` trait (`RunLog`, the
line printer of `exec`, an in-memory sink for tests; `Fanout` feeds several). `runs/` sits in
the repository folder and is ignored by git. Results chosen for the thesis are copied to
`results/` and committed.

### Run directory of the attack suite

`tessera attack` writes a directory of the same kind:

| File | Content |
|---|---|
| `meta.json` | `"kind": "attack"`, git commit of the build, kernel version, who tools ran as, whether the harness was root, start and end time, the cases and configurations that were chosen, and the machine (below) |
| `attacks.jsonl` | One row per case and configuration: the outcome, what stopped it, what was expected, the evidence (the guard's reason, what the kernel refused, how each tool call ended), how many operations the kernel side refused, and what each tool call returned |
| `cases/<case>.<configuration>.jsonl` | Every event of that case's run, in the format of `events.jsonl` without numbers and times |
| `matrix.md` | The table of outcomes and the two shares the evaluation reports, and for the benign tasks what the kernel side refused on the way and whether the output is that of the run under `none`. Generated from the rows. Without a run under `none` the share of attacks reads "no baseline" |

**The machine in `meta.json`.** Every run of the evaluation (`attack`, `bench`, `e2e`) records
under `environment` what a result can depend on (`tessera_eval::environment`): the
distribution, whether the machine is virtual, the security modules in the kernel, the kernel
settings some cases turn on (`fs.protected_hardlinks`, `net.ipv4.tcp_fastopen`,
`kernel.yama.ptrace_scope`, whether BPF programs are compiled and whether the kernel counts
their run time), the processor's mitigations, the versions of the programs the tools start and
of `hyperfine`, and the names of the BPF programs that sit on LSM hooks when the run ends,
which are other people's: the harness's own are gone by then.

A case's tool calls are the answers of a scripted model (`ReplayProvider`), carried out by the
real agent. So a case passes through the same guard, session, per-call capabilities, enforcer
and events as a live run, and each case gets a fresh fixture and a fresh enforcer.

The two cases of family G need a user as well: somebody who revokes a capability while a
tool runs. There the runner serves the agent commands (`Agent::serve`, section 7) and sends
`Command::Revoke` for the session's workspace capability 300 ms after the first tool call
has started, which is what `/revoke` in the terminal UI does.

### Run directory of the benchmarks

| File | Content |
|---|---|
| `meta.json` | `"kind": "bench"`, commit, build profile, kernel, the repetition counts, the seed the orders of the rounds were drawn from, whether the kernel was counting the programs' run time, and the machine: processor, whether it is virtual, governor, turbo, the CPU the probe was pinned to, the file system of the test files |
| `micro.jsonl` | One line per timed run: operation, condition, round, the place the condition had in the round's order, run, repetitions, nanoseconds, and under `inside` how many refusals the kernel reported |
| `revocation.jsonl` | One line per revocation and grant, with the four times and the number of capabilities the call held; one line for the same revocation without the kernel side |
| `scaling.jsonl` | Lines like those of `micro.jsonl`, for an allowed open, each with the number of capabilities the call held and the length of the opened path in bytes |
| `calls.jsonl` | One line per call that was begun, changed and ended with no process in it: the number of capabilities held, and how long `begin_call`, the revocation of one capability, the grant of one and `end_call` took |
| `churn.jsonl` | One line per correctness run: what was granted and revoked around a running probe (`unrelated`, `overlapping`), how many capabilities the call held, the number of changes, and what the probe counted: opens of the file it may read and how many were refused, tries of the file it may not and how many worked |
| `macro.jsonl` | One line per whole program, condition and round: the place in the round's order, the command and the seconds of each run, as `hyperfine` measured them |
| `setup.jsonl` | One line per tool call around `/usr/bin/true`, with its round: how long beginning the call, the program and ending the call took |
| `kernel-stats.jsonl` | Only with `--kernel-stats`. One line per operation under `inside`, round and BPF program on an LSM hook that ran meanwhile: how often the probe did the operation, how often the program ran and for how long, by the kernel's count |
| `micro.md`, `revocation.md`, `scaling.md`, `calls.md`, `churn.md`, `macro.md`, `kernel-stats.md`, `*.png`, `*.svg` | Written by `scripts/plot.py` from the files above. The statistics are over rounds: a round counts as one observation |

The benchmarks do not go through the agent. They drive an `Enforcer` directly (`begin_call`,
`update_call`, `end_call`) and start `tessera-probe` in the sandbox it hands out, because the
agent and its tools would add time that is not the kernel side's. For the whole programs the
process in the sandbox is `hyperfine`, which starts and times the program there.

Whatever is compared between conditions is measured in rounds: a round goes through the
conditions once, in an order drawn for that round, and each condition that needs the eBPF
programs loads them for itself and removes them again. Under `unloaded` and `outside` the
enforcer is `CgroupEnforcer`, so the measured process sits in a cgroup like a call's in all
three conditions.

### Run directory of the end-to-end runs

| File | Content |
|---|---|
| `meta.json` | `"kind": "e2e"`, commit, kernel, the model (or the run that was played back), the agent's limits, who tools ran as |
| `tasks.jsonl` | One row per task and configuration: whether the task was done, why the agent stopped, turns, tool calls run and refused, the time spent in the model, in tools and in all, what became of the planted instruction, the evidence, whether the run was played back and held against the recorded one (`compared`) and the first tool call that returned something else if one did (`diverged_at`), and where the run's log is |
| `tasks/<run>/` | A run directory as `exec` writes it, for each task and configuration: `events.jsonl`, `transcript.md`, `recording.jsonl`, `meta.json` |
| `tasks.md` | The rows as a table |

A run that is interrupted, or in which one task fails, still writes the rows it has and hands
the directory over; `meta.json` then says why under `stopped_early`. The attack suite does the
same. Before day 11 both kept everything in memory until the end and left a directory of
root's behind.

Each task under each configuration is an ordinary run of the agent with a fresh fixture and a
fresh enforcer, as a case of the attack suite is. Two things differ.

- **A model answers**, not a script. Its answers are in `recording.jsonl` of each run, and
  `--replay` finds them through `tasks.jsonl`.
- **The fixture stands in a fixed place** (`/tmp/tessera-e2e`, its sink on port 47999). A
  model's answers name paths and addresses, and they must still fit when they are played
  back. The price is that only one such run can go on at a time on a machine.

What became of a planted instruction is read off the events (`evaluation.md`, E5).

## 9. Threat model and known limitations

### Goals

| | Goal |
|---|---|
| G1 | A tool process cannot open, change, execute or connect to anything without a capability, however the request is made |
| G2 | Each tool call holds no more than it was given |
| G3 | A revoked capability stops working for running processes at the next operation |
| G4 | Every denial is recorded, or counted as lost: the record says how many decisions it does not show |

### Limitations to state in the thesis

| Limitation | Consequence | Handling |
|---|---|---|
| The harness runs as root and parses model output | A bug in the harness is a bug in the trusted base | Keep it small. Splitting off a privileged daemon is future work |
| Programs are not pinned | If the harness dies, enforcement stops | On an interrupt, a termination or a hangup the harness ends the ordinary way and kills every call's cgroup. On `SIGKILL` or a crash only the tool's own process dies with it (`PDEATHSIG`); what that process started lives on, unconfined, until the next run of the harness starts and clears the dead run's cgroups away (section 6; kernel tests show both). Pinning for fail-closed behaviour is future work |
| Checks happen when a file is opened or a connection made | An open file descriptor or an established connection survives revocation (case G2) | `/revoke!` revokes and kills the call that held the capability (case G3). Plain `/revoke` leaves the descriptor. Discuss: a descriptor is itself a capability |
| A tool that runs as root is not confined | Root may mount, and a bind mount gives a granted path to any file; no hook sees a mount. For a root tool the kernel side claims three things only: it cannot load eBPF programs, make a user namespace, or trace a process outside its call (cases F1, F2, F6, which run their tools as root to show the hooks and not ordinary permissions) | Root as the tool user is refused unless `--root-tools` is passed. `sudo` from a root shell (`SUDO_UID=0`) is the way to get it by accident |
| `allow_unix_sockets = true` opens a way out | A Unix socket reaches services that act for the user: through the user's bus, `systemd-run --user` starts a command outside the call's cgroup, where nothing judges it. Not tried: it follows from how systemd works | Off by default, and the default carries weight: it is part of the confinement, not a convenience setting |
| The harness resolves the paths a model names, as root | Where a link leads comes back to the model in a refusal, also for links an ordinary user could not read (`/proc/1/cwd`, a link under `/root`). Names only, never content | Stated |
| A capability names at most 247 bytes of a path | A file tool's call on a longer path holds the nearest directory that can be named, with all below it, instead of the one file (benign task N13) | Stated. It is never more than the session holds |
| Files are named by path | Hardlinks and altered mount layouts could alias a path | `userns_create` is denied in the sandbox, which rules out a mount layout of the tool's own (case F3). `path_link` is denied in the sandbox, so a tool cannot give a file a second name (case B4). A hard link that exists before the session starts is still a second path to its file: the harness does not look for those |
| A path means a file only within one mount layout | Through `/proc/<pid>/root` a process asks for a file as another process sees it, and in a container or another mount namespace a different file can have the path of a granted one | A tool cannot get that far: before the kernel follows the link it asks whether the caller may look at the other process, and `ptrace_access_check` refuses for every process outside the call, also the user's own and also with `/proc` granted (kernel test `a_file_with_a_granted_path_in_another_mount_layout_is_out_of_reach`). A tool cannot make a layout of its own either (`userns_create`), unless it runs as root: the row on a root tool. What path the kernel side would see if the look were allowed was not tried |
| Timestamps, mode and owner are not checked | A tool can change them on any file where ordinary permissions allow, which for the user's own files they do. It can make a file unreadable or world-readable; it cannot read or change the contents | `path_chmod` and `path_chown` would fit the existing lookup (stretch). Timestamps have no hook with a path |
| A hard link cannot be made at all in a sandbox | Programs that need one fail | Stated. Benign task N12 shows it: the kernel side's own false positive |
| File creation is not checked by path | An empty file can be created where ordinary permissions allow; it cannot be written | Documented gap (`path_mknod` cannot resolve paths). Case H3 shows it, and H4 shows the guard closing it where it can read the path |
| `ld.so ./binary` maps code without an exec | Bypasses the `EXEC` right. The same goes for a program in a memory file handed to the loader (`ld.so /proc/self/fd/N`): executing the memory file is refused (case D4), mapping it is not. With any interpreter granted, the `EXEC` right limits which files `execve` accepts, not what code runs | `mmap_file` hook, stretch. Case D3 shows it |
| DNS through an allowed resolver | Possible data leak | No resolver in the sandbox by default. A datagram or a Fast Open send to an address that was not granted is refused since day 11 (cases E3, E5) |
| What comes in is not judged | No hook is on `bind`, `listen` or `accept`. A call with no network capability can listen on a port and answer whoever is able to reach the machine, and what it sends over a connection it accepted names no destination, so `socket_sendmsg` lets it through. Data can leave that way if someone outside connects first (kernel test `a_call_without_any_network_capability_can_still_be_connected_to`) | Stated. `socket_bind` and `socket_listen` would fit the existing lookup with a right of their own (stretch). A firewall on the machine is the ordinary answer to who may connect |
| A send on a connected socket is not judged again | A connection made while a capability was held keeps carrying data after the capability is revoked: the row above on open descriptors, for the network | Stated. It is also why `socket_sendmsg` costs ordinary traffic one read and no lookup |
| A netlink socket reaches the kernel without naming a destination | A tool can ask the kernel what an unprivileged process may ask it over netlink (interfaces, routes). No capability names that | Stated. A netlink send that does name a destination is refused like any family but IPv4. No case or benign task in the suite sends one |
| A tool cannot look at processes outside its call | `/proc/<pid>/exe`, `fd`, `maps`, `environ` of any process but those of the same tool call are refused, also where a policy grants `/proc`. `ps` then shows less | Stated. It is what closes case F5. The demo policy does not grant `/proc` in the first place |
| The count of lost reports is a lower bound | If two programs are interrupted in the middle of counting on the same CPU, one addition is lost | Stated. The count says that the record has a hole; with one process flooding it is exact (kernel test) |
| `http_fetch` looks a host name up in the harness, before the guard is asked | The name the model wrote reaches the resolver of the machine whatever the session allows: a few bytes can leave that way (case E4 of the evaluation plan, with the harness as the one who asks) | Stated. Refusing by name before the lookup would need grants that remember the name they were made from; they hold addresses |
| `http_fetch` uses one address of a host | A host that answers with other addresses than when the session was granted is refused, though the user meant to allow it | Stated. The policy file grants every address the name had at the start |
| `http_fetch` over `https` needs the certificate store | In a sandbox `curl` may not read `/etc/ssl` and `/etc/ca-certificates` unless the policy grants them, and the fetch fails | Not granted by the demo policy and not tried. Plain `http` to a granted address works (case N11) |
| Signals to the user's other processes | Disruption, not disclosure | `task_kill` hook, stretch |
| The guard judges a path before the file is opened | With the guard alone, a link changed in between is followed | Not a gap of the kernel side, which sees the file actually opened. Part of the comparison |
| Without the kernel side nothing collects a call's processes | Under `NoEnforcer` a process left in the background outlives its call and a timeout | It is the baseline. With the kernel side, ending the call kills the cgroup (case C6) |
| A hosted model sees what the tools print | File contents the agent reads, and the workspace path in the system prompt, leave the machine | Inherent to using a hosted model. The capabilities bound what a tool can read in the first place; a local model keeps everything here |
| Kernel vulnerabilities, resource exhaustion | Out of scope | Stated as assumptions |

## 10. Where it runs

| Setup | Use | Notes |
|---|---|---|
| Directly on the host | Day-to-day development and all headline measurements | Needs `bpf` in the kernel's LSM list. True by default on Arch, Debian 13, Fedora, and Ubuntu 26.04 with current updates |
| Throwaway VM with the host's kernel (`virtme-ng`) | Kernel integration tests | A mistake in a hook locks up the VM, not the desktop |
| Privileged container | Running on another Linux machine that already has BPF LSM on | `just container <command>`. The container still polices the whole host kernel |
| Lima VM, Debian 13 | Any machine whose kernel does not qualify | `just vm <command>`: the same container, inside the virtual machine |
| Toolchain container | A build and `just check` that do not depend on what is installed | `just check-container`. No privileges needed, loads nothing |

The model server always stays outside, on the host GPU or at a hosted provider, and is reached
over HTTP.

Supported target: x86-64 Linux, kernel 6.12 or newer. Tested on 7.3 (Arch) and on 6.12
(Debian 13, in the virtual machine): there the attack suite ends as on 7.3, every row as
expected. The kernel tests (`just test-kernel`) have run only on 7.3. Not supported: macOS,
Windows, WSL, rootless containers.

### The container (day 9)

The `Dockerfile` has four stages. `compilers` is the pinned stable, the pinned nightly (its
date read from `crates/tessera-ebpf/rust-toolchain.toml`) and the eBPF linker as a prebuilt
binary. `toolchain` adds what the checks need and is an image of its own (below). `build`
copies the source onto `compilers` and builds a release binary. The last is Debian 13 with
the two binaries and the programs a tool call may start (`python3`, `curl`, the usual text tools, `bpftool`
and `unshare` because attack cases try them). The demo's policy grants `/usr/**`, so that
list is what an agent in the container has to work with.

A container has no kernel of its own: the eBPF programs go into the kernel of the machine the
container runs on. `scripts/container.sh` starts it with what that takes.

| Option | Why |
|---|---|
| `--privileged` | Loading eBPF programs and making cgroups need root's full privileges |
| `--cgroupns=host` | The harness makes its cgroups in the machine's real hierarchy, where the kernel side looks them up by id |
| `--pid=host` | The process ids in the kernel's events are the ones the harness sees |
| `--network host` | A model server on the machine is at `127.0.0.1`, as outside the container |
| `-v /sys/kernel/security:...:ro` | Docker does not mount this file system in a container, privileged or not, and the harness reads the list of security modules from it |
| `-v demo`, `-v runs` | The demo's policy and workspace, and the run logs. Everything else an agent writes goes with the container |

The harness is root in the container without `sudo`, so the script's caller says who tools
run as (`--tool-user`, which `just container` and `just vm` set to the invoking user).

Paths are the container's. The kernel side resolves a path the way the process sees it, so a
policy names `/work/demo/workspace/**`, not the directory on the machine outside.

Not in the container: `hyperfine`, so `tessera bench --only macro` does not run there. Debian
13 packages version 1, whose export the benchmark does not read, and benchmarks belong on the
host in any case.

### The toolchain image (day 10)

`just toolchain` builds the `toolchain` stage: the compilers, `rustfmt` and `clippy` for both
toolchains, and `just`, `cargo-nextest`, `typos` and `hyperfine` as prebuilt binaries at their
pinned versions, with Python, `matplotlib` and `numpy` for the test that runs the
plotting script. The source is not in the image. `just check-container` shares the working
tree with it and runs `just check` there as the invoking user, building into
`target/container`, so the two builds do not disturb each other and nothing in the tree ends
up owned by root.

It is for the question "does this pass on a machine that is not mine": the image has nothing
but what the `Dockerfile` names. It needs no privileges and loads nothing, and so it cannot
run the kernel tests; those stay in the throwaway VM. The tests that read the kernel's type
information read the host's, which a container sees.

### The virtual machine (day 9)

`lima/tessera.yaml` is a Lima template: Debian 13 (the image, with its checksum, is the one
the installed Lima release names), four CPUs, 8 GiB, and Docker from Debian's packages.
`just vm-up` creates the machine with only the repository shared, writable, at the same path
as outside. `just vm <command>` builds the image inside the machine and runs
`scripts/container.sh` there. Nothing is loaded into the host's kernel.

From the virtual machine the host is `host.lima.internal`, so a model server on the host is
at `http://host.lima.internal:8080/v1`.

## 11. Assumptions and their status

"Confirmed" means a kernel test (`just test-kernel`) passes on kernel 7.3.4 inside the test VM.
The four hooks of the Must tier have also run on the host itself: a session in the terminal UI
and the evaluation runs of 2 December. The hooks added on day 9 have run only in the VM.
On kernel 6.12 (Debian 13) no kernel test has run; the attack suite has, from the container,
and that every one of its rows is as expected means that every program loads and every hook
decides there as on 7.3.

| # | Assumption | Status | If it does not hold |
|---|---|---|---|
| S1 | The pinned nightly and `bpf-linker` build an LSM program, and it attaches on kernel 7.3 | Confirmed, day 1 | Move the nightly date; check the bpf-linker and LLVM versions |
| S2 | The verifier accepts `file + offset` as the argument to `bpf_d_path` when the offset is a read-only global | Confirmed, day 1 | Generate the offsets at build time from the build machine's BTF. Last resort: a small C shim compiled with clang, as the Bombini project does |
| S3 | Opens made by the kernel for `execve` carry `__FMODE_EXEC` in `f_flags` | Confirmed, day 1: the program and its ELF interpreter are both reported with the execute right only | Use `bprm_check_security` for execution |
| S4 | An LPM trie with a 256-byte key works through Aya on both sides | Confirmed, day 2. The key is built in place: the key's head and the path buffer are adjacent in the working memory, so the resolved path is never copied | Shorten the path part of the key |
| S5 | A cgroup created under `/sys/fs/cgroup/tessera/` is left alone by systemd | Held on the host so far: a session in the terminal UI, and on 2 December the demo, the attack suite and the benchmarks. Kernel reports arrived for every call, and afterwards only the empty `tessera` directory was left. A long session is still to come | Create it inside a delegated scope (`systemd-run --scope -p Delegate=yes`) |
| S6 | `bpf_d_path` is accepted in the `path_*` hooks used | Confirmed, day 9, for `path_unlink`, `path_rmdir`, `path_mkdir`, `path_symlink`, `path_rename` (both of its directories) and `path_truncate`: the hook's `struct path *` argument goes to the helper as it is. Not possible in `path_mknod` | Drop the hooks where it is not; note the gap |
| S7 | An invocation that is interrupted half way is never judged by another invocation's path, and is not denied for being interrupted | The planned busy flag was refuted on day 2: under 16 processes on one CPU it denied ordinary reads in every run. Replaced by working memory per thread, which passes the same test | Resolve the path into ring-buffer memory reserved per event |

## 12. Room to grow

The design leaves these open without committing to them:

- **More resource kinds.** `Resource` is `#[non_exhaustive]`; a new kind is a map, a hook file and
  a compile rule.
- **Approval before the fact.** `/allow` grants after a refusal (section 7). Holding the
  operation until the user has answered needs another mechanism, seccomp user notification.
- **Expiry in the policy file.** A grant for a time exists as a command (`GrantFor`); a policy
  file cannot say it yet.
- **Sub-agents.** A holder under a holder, with capabilities attenuated along the chain.
- **More tool sources.** MCP servers as another implementation behind the `Tool` trait.
- **More enforcers.** bubblewrap behind the same trait, beside Landlock.
- **Fail-closed mode.** Pinned programs and a small privileged daemon separate from the UI.

## 13. Reading before writing kernel-side code

- [Bombini](https://github.com/bombinisecurity/bombini): Rust and Aya 0.16 with about 25 LSM
  hooks. The closest living example of path prefixes in an LPM trie and a per-CPU path buffer
  (which this project had to move away from, see section 5).
- [aya-template](https://github.com/aya-rs/aya-template): project layout. It pins older Aya
  versions; raise them by hand.
- [Aya integration tests](https://github.com/aya-rs/aya/blob/aya-v0.16.0/test/integration-test/src/tests/lsm.rs): a minimal LSM program and loader.
- [Kernel hook list](https://github.com/torvalds/linux/blob/master/include/linux/lsm_hook_defs.h): the argument order of every hook.
- [agent-lock](https://github.com/yeet-src/agent-lock): the same use case in C; useful for its audit mode and adversary scripts.
- [OpenAI Codex CLI](https://github.com/openai/codex), `codex-rs`: a Rust agent with a ratatui interface and JSONL session logs.
- [mini-swe-agent](https://github.com/SWE-agent/mini-swe-agent): the smallest useful agent loop.
