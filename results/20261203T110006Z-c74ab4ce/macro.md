Machine: Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz, kernel 7.3.4-arch1-1, virtual machine: no, governor: performance, turbo off: yes, probe pinned to CPU 7, test files on tmpfs, release build of commit 295a13fe87ef.

Whole programs, each run timed by `hyperfine`, which itself runs as a tool does. The first three do little but make system calls on a tree of small text files, and every one of those calls passes the kernel side: they are an upper bound on what enforcement costs a program, not typical work. The last one computes. `unloaded`: no eBPF program is loaded, the program in a cgroup of its own. `inside`: in a tool call's cgroup, in enforce mode, holding what the program needs.

A round gives one number, the median of its timed runs. The table has the median of those numbers over the rounds, with a 95% bootstrap interval drawn over rounds. A difference is taken inside each round and treated the same way; "not distinguishable from zero" means that its interval includes zero. With fewer than 6 rounds there is no interval: the table then has the smallest and the largest round, and a difference stands without one.

| Program | Condition | Median | 95% interval | Against `unloaded` | Rounds |
|---|---|---|---|---|---|
| unpack an archive | `unloaded` | 114.81 ms | 113.54 ms to 116.60 ms | baseline | 10 |
| unpack an archive | `inside` | 139.78 ms | 138.69 ms to 142.64 ms | +25.71 ms (+22.4%), interval +23.50 ms to +27.66 ms | 10 |
| search a tree (grep -r) | `unloaded` | 50.07 ms | 49.37 ms to 50.56 ms | baseline | 10 |
| search a tree (grep -r) | `inside` | 64.54 ms | 64.07 ms to 65.09 ms | +14.42 ms (+28.8%), interval +13.65 ms to +15.45 ms | 10 |
| start a program per file | `unloaded` | 444.05 ms | 442.85 ms to 444.36 ms | baseline | 10 |
| start a program per file | `inside` | 452.38 ms | 450.91 ms to 455.93 ms | +9.46 ms (+2.1%), interval +7.49 ms to +12.17 ms | 10 |
| compute in Python | `unloaded` | 238.07 ms | 237.76 ms to 238.60 ms | baseline | 10 |
| compute in Python | `inside` | 238.18 ms | 237.85 ms to 238.94 ms | +244.30 µs (+0.1%), interval -395.39 µs to +934.48 µs, not distinguishable from zero | 10 |

- unpack an archive: `tar -xf tree.tar --one-top-level=out --numeric-owner`
- search a tree (grep -r): `grep -r tessera-needle tree`
- start a program per file: `find tree/p00 -type f -exec cat {} ;`
- compute in Python: `python3 -c "print(sum(i * i for i in range(3000000)))"`

A tool call around a program that does nothing. Under `unloaded` there is no call to begin or end, and what is left is the start of a program. Under `inside` the call gets a cgroup and its capabilities are written before the program starts, and both are removed after it. The steps are medians over all calls; the whole call is treated by rounds like the programs above. Under `landlock`, the comparison, the call gets a cgroup as well, its capabilities become Landlock rules (each needs its file opened), and the program applies them to itself before it runs.

| Condition | Begin the call | Run `/usr/bin/true` | End the call | Whole call | Against `unloaded` | Rounds |
|---|---|---|---|---|---|---|
| `unloaded` | 78 ns | 1.03 ms | 97 ns | 1.04 ms (1.03 ms to 1.04 ms) | baseline | 10 |
| `inside` | 50.95 µs | 1.15 ms | 61.20 µs | 1.27 ms (1.24 ms to 1.28 ms) | +230.67 µs (+22.3%), interval +218.42 µs to +246.38 µs | 10 |
| `landlock` | 48.13 µs | 1.12 ms | 53.23 µs | 1.21 ms (1.19 ms to 1.23 ms) | +171.62 µs (+16.6%), interval +154.50 µs to +195.50 µs | 10 |
