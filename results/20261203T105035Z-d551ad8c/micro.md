Machine: Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz, kernel 7.3.4-arch1-1, virtual machine: no, governor: performance, turbo off: yes, probe pinned to CPU 7, test files on tmpfs, release build of commit 295a13fe87ef.

**Not a result: the kernel was counting the run time of every BPF program.**

Time per operation. `unloaded`: no eBPF program is loaded. `outside`: the programs are loaded and the measured process is in a cgroup they were not told about. `inside`: it is in a tool call's cgroup, in enforce mode, holding the capabilities it needs. `inside` against `outside` is what the lookup costs; `outside` against `unloaded` is what every other process on the machine pays.

`landlock` is the comparison: no eBPF program is loaded, and the process is confined by Landlock rules made from the same capabilities. Only opens are measured under it. Landlock reports nothing to the harness, so the time of an open it refuses holds no report.

A round gives one number, the median of its timed runs. The table has the median of those numbers over the rounds, with a 95% bootstrap interval drawn over rounds. A difference is taken inside each round and treated the same way; "not distinguishable from zero" means that its interval includes zero. With fewer than 6 rounds there is no interval: the table then has the smallest and the largest round, and a difference stands without one.

| Operation | Condition | Median | 95% interval | Against `unloaded` | Against `outside` | Rounds |
|---|---|---|---|---|---|---|
| open and close a file | `unloaded` | 951 ns | 945 ns to 960 ns | baseline |  | 10 |
| open and close a file | `outside` | 1.00 µs | 998 ns to 1.01 µs | +49 ns (+5.1%), interval +43 ns to +56 ns | baseline | 10 |
| open and close a file | `inside` | 1.56 µs | 1.55 µs to 1.57 µs | +605 ns (+63.6%), interval +595 ns to +626 ns | +554 ns (+55.2%), interval +546 ns to +575 ns | 10 |
| open and close a file | `landlock` | 1.25 µs | 1.24 µs to 1.26 µs | +300 ns (+31.6%), interval +289 ns to +307 ns |  | 10 |
| open, refused | `inside` | 1.57 µs | 1.56 µs to 1.59 µs | +617 ns (+64.8%), interval +604 ns to +633 ns | +555 ns (+55.3%), interval +548 ns to +591 ns | 10 |
| open, refused | `landlock` | 986 ns | 983 ns to 993 ns | +40 ns (+4.2%), interval +29 ns to +42 ns |  | 10 |
| connect to a local listener | `unloaded` | 20.93 µs | 20.87 µs to 21.08 µs | baseline |  | 10 |
| connect to a local listener | `outside` | 21.41 µs | 21.21 µs to 21.53 µs | +496 ns (+2.4%), interval +308 ns to +588 ns | baseline | 10 |
| connect to a local listener | `inside` | 21.72 µs | 21.53 µs to 21.78 µs | +726 ns (+3.5%), interval +630 ns to +851 ns | +246 ns (+1.1%), interval +177 ns to +336 ns | 10 |
| send a byte on a connected socket | `unloaded` | 1.66 µs | 1.65 µs to 1.67 µs | baseline |  | 10 |
| send a byte on a connected socket | `outside` | 1.74 µs | 1.72 µs to 1.74 µs | +76 ns (+4.6%), interval +64 ns to +87 ns | baseline | 10 |
| send a byte on a connected socket | `inside` | 1.77 µs | 1.76 µs to 1.79 µs | +115 ns (+7.0%), interval +98 ns to +131 ns | +37 ns (+2.1%), interval +27 ns to +59 ns | 10 |
| start /usr/bin/true and wait | `unloaded` | 288.86 µs | 279.03 µs to 290.23 µs | baseline |  | 10 |
| start /usr/bin/true and wait | `outside` | 288.25 µs | 279.59 µs to 289.57 µs | -769 ns (-0.3%), interval -2.50 µs to +1.36 µs, not distinguishable from zero | baseline | 10 |
| start /usr/bin/true and wait | `inside` | 295.50 µs | 285.18 µs to 296.58 µs | +5.87 µs (+2.0%), interval +5.13 µs to +7.79 µs | +6.35 µs (+2.2%), interval +4.43 µs to +8.07 µs | 10 |

Of 30000 refused opens under `inside`, the kernel reported 30000 to the harness. The time of a refused open includes writing that report.
