Machine: Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz, kernel 7.3.4-arch1-1, virtual machine: no, governor: performance, turbo off: yes, probe pinned to CPU 7, test files on tmpfs, release build of commit 295a13fe87ef.

**Not a result: the kernel was counting the run time of every BPF program.**

While an operation was measured under `inside`, the kernel counted how often each BPF program on an LSM hook ran and for how long (`kernel.bpf_stats_enabled`). The count is of every run of the program on the machine in that time, the measured process's and everybody else's, and it covers the program alone: not the way into it, and not the cost of counting, which this whole run paid. So the two columns on the right are two measurements of nearly the same thing by different clocks, and should agree in size, not to the nanosecond.

| Operation | Program | Runs per operation | Time per run | Time per operation |
|---|---|---|---|---|
| open and close a file | `bpf` | 0.00 | 47 ns | 0 ns |
| open and close a file | `file_open` | 1.00 | 489 ns | 489 ns |
| open and close a file | `ptrace_access_c` | 0.00 | 58 ns | 0 ns |
| open and close a file | `restrict_filesy` | 1.00 | 55 ns | 55 ns |
| open and close a file | `socket_sendmsg` | 0.00 | 192 ns | 1 ns |
| open, refused | `bpf` | 0.04 | 37 ns | 1 ns |
| open, refused | `file_open` | 1.00 | 748 ns | 751 ns |
| open, refused | `restrict_filesy` | 0.00 | 158 ns | 1 ns |
| open, refused | `socket_sendmsg` | 0.01 | 197 ns | 2 ns |
| connect to a local listener | `bpf` | 0.07 | 45 ns | 3 ns |
| connect to a local listener | `file_open` | 0.01 | 1.93 µs | 14 ns |
| connect to a local listener | `restrict_filesy` | 0.01 | 155 ns | 1 ns |
| connect to a local listener | `socket_connect` | 1.00 | 293 ns | 293 ns |
| connect to a local listener | `socket_sendmsg` | 0.04 | 209 ns | 9 ns |
| send a byte on a connected socket | `bpf` | 0.00 | 43 ns | 0 ns |
| send a byte on a connected socket | `file_open` | 0.00 | 1.56 µs | 0 ns |
| send a byte on a connected socket | `restrict_filesy` | 0.00 | 201 ns | 0 ns |
| send a byte on a connected socket | `socket_connect` | 0.00 | 254 ns | 0 ns |
| send a byte on a connected socket | `socket_sendmsg` | 1.00 | 60 ns | 61 ns |
| start /usr/bin/true and wait | `bpf` | 0.18 | 43 ns | 8 ns |
| start /usr/bin/true and wait | `file_open` | 4.02 | 1.19 µs | 4.78 µs |
| start /usr/bin/true and wait | `restrict_filesy` | 4.02 | 101 ns | 405 ns |
| start /usr/bin/true and wait | `socket_sendmsg` | 0.52 | 202 ns | 104 ns |

| Operation | All programs, by the kernel's count | `inside` against `outside`, as the probe measured it in this run |
|---|---|---|
| open and close a file | 545 ns | +554 ns (+55.2%), interval +546 ns to +575 ns |
| open, refused | 755 ns | +555 ns (+55.3%), interval +548 ns to +591 ns |
| connect to a local listener | 320 ns | +246 ns (+1.1%), interval +177 ns to +336 ns |
| send a byte on a connected socket | 61 ns | +37 ns (+2.1%), interval +27 ns to +61 ns |
| start /usr/bin/true and wait | 5.30 µs | +6.35 µs (+2.2%), interval +4.43 µs to +8.07 µs |
