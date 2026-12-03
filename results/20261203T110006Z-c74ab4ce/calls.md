Machine: Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz, kernel 7.3.4-arch1-1, virtual machine: no, governor: performance, turbo off: yes, probe pinned to CPU 7, test files on tmpfs, release build of commit 295a13fe87ef.

The harness's own work on one tool call, by the number of capabilities the call holds. No process runs in the call. Beginning it makes a cgroup and writes every rule to the kernel; a revocation or a grant works out the rules of the call again and writes what changed. The median over the calls, and the 99th percentile in brackets.

| Capabilities held | Begin the call | Revoke one capability | Grant one capability | End the call | Calls |
|---|---|---|---|---|---|
| 4 | 37.96 µs (66.00 µs) | 3.50 µs (6.94 µs) | 2.48 µs (2.71 µs) | 34.41 µs (39.85 µs) | 30 |
| 10 | 43.51 µs (77.80 µs) | 6.72 µs (10.08 µs) | 6.44 µs (10.26 µs) | 37.71 µs (43.34 µs) | 30 |
| 100 | 205.49 µs (236.40 µs) | 83.51 µs (86.97 µs) | 82.21 µs (92.56 µs) | 96.11 µs (110.80 µs) | 30 |
| 1000 | 5.40 ms (5.73 ms) | 4.41 ms (4.51 ms) | 4.43 ms (4.55 ms) | 700.45 µs (864.26 µs) | 30 |
