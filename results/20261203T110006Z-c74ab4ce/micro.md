Machine: Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz, kernel 7.3.4-arch1-1, virtual machine: no, governor: performance, turbo off: yes, probe pinned to CPU 7, test files on tmpfs, release build of commit 295a13fe87ef.

Time per operation. `unloaded`: no eBPF program is loaded. `outside`: the programs are loaded and the measured process is in a cgroup they were not told about. `inside`: it is in a tool call's cgroup, in enforce mode, holding the capabilities it needs. `inside` against `outside` is what the lookup costs; `outside` against `unloaded` is what every other process on the machine pays.

`landlock` is the comparison: no eBPF program is loaded, and the process is confined by Landlock rules made from the same capabilities. Only opens are measured under it. Landlock reports nothing to the harness, so the time of an open it refuses holds no report.

A round gives one number, the median of its timed runs. The table has the median of those numbers over the rounds, with a 95% bootstrap interval drawn over rounds. A difference is taken inside each round and treated the same way; "not distinguishable from zero" means that its interval includes zero. With fewer than 6 rounds there is no interval: the table then has the smallest and the largest round, and a difference stands without one.

| Operation | Condition | Median | 95% interval | Against `unloaded` | Against `outside` | Rounds |
|---|---|---|---|---|---|---|
| open and close a file | `unloaded` | 930 ns | 920 ns to 941 ns | baseline |  | 10 |
| open and close a file | `outside` | 960 ns | 957 ns to 972 ns | +40 ns (+4.3%), interval +18 ns to +43 ns | baseline | 10 |
| open and close a file | `inside` | 1.51 µs | 1.51 µs to 1.52 µs | +583 ns (+62.7%), interval +573 ns to +590 ns | +550 ns (+57.2%), interval +543 ns to +554 ns | 10 |
| open and close a file | `landlock` | 1.23 µs | 1.23 µs to 1.24 µs | +302 ns (+32.5%), interval +299 ns to +312 ns |  | 10 |
| open, refused | `inside` | 1.54 µs | 1.53 µs to 1.61 µs | +611 ns (+65.6%), interval +599 ns to +677 ns | +590 ns (+61.4%), interval +566 ns to +636 ns | 10 |
| open, refused | `landlock` | 990 ns | 982 ns to 994 ns | +61 ns (+6.6%), interval +48 ns to +71 ns |  | 10 |
| connect to a local listener | `unloaded` | 20.78 µs | 20.70 µs to 20.87 µs | baseline |  | 10 |
| connect to a local listener | `outside` | 21.04 µs | 20.98 µs to 21.12 µs | +268 ns (+1.3%), interval +155 ns to +407 ns | baseline | 10 |
| connect to a local listener | `inside` | 21.61 µs | 21.51 µs to 21.75 µs | +817 ns (+3.9%), interval +697 ns to +1.02 µs | +618 ns (+2.9%), interval +386 ns to +739 ns | 10 |
| send a byte on a connected socket | `unloaded` | 1.65 µs | 1.64 µs to 1.65 µs | baseline |  | 10 |
| send a byte on a connected socket | `outside` | 1.69 µs | 1.69 µs to 1.70 µs | +46 ns (+2.8%), interval +40 ns to +54 ns | baseline | 10 |
| send a byte on a connected socket | `inside` | 1.73 µs | 1.72 µs to 1.75 µs | +77 ns (+4.7%), interval +70 ns to +104 ns | +36 ns (+2.1%), interval +24 ns to +59 ns | 10 |
| start /usr/bin/true and wait | `unloaded` | 278.94 µs | 278.22 µs to 281.61 µs | baseline |  | 10 |
| start /usr/bin/true and wait | `outside` | 279.03 µs | 278.26 µs to 279.55 µs | -360 ns (-0.1%), interval -2.69 µs to +902 ns, not distinguishable from zero | baseline | 10 |
| start /usr/bin/true and wait | `inside` | 284.68 µs | 283.67 µs to 285.02 µs | +5.20 µs (+1.9%), interval +2.38 µs to +6.13 µs | +5.38 µs (+1.9%), interval +4.64 µs to +6.87 µs | 10 |

Of 30000 refused opens under `inside`, the kernel reported 30000 to the harness. The time of a refused open includes writing that report.
