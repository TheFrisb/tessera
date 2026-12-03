Machine: Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz, kernel 7.3.4-arch1-1, virtual machine: no, governor: performance, turbo off: yes, probe pinned to CPU 7, test files on tmpfs, release build of commit 295a13fe87ef.

A capability revoked and granted again while a process opens the file without pause, by the number of capabilities the call holds. Every change makes the harness work out all the rules of the call again.

| Capabilities held | | Median | 99th percentile | Smallest | Largest | Changes |
|---|---|---|---|---|---|---|
| 4 | Revocation: from asking until the first refused open | 2.84 µs | 3.76 µs | 2.12 µs | 10.83 µs | 1000 |
| 4 | Revocation: the enforcer's own work | 1.73 µs | 2.10 µs | 1.55 µs | 22.15 µs | 1000 |
| 4 | Grant: from asking until the first successful open | 3.05 µs | 9.64 µs | 2.02 µs | 16.21 µs | 1000 |
| 4 | Grant: the enforcer's own work | 2.01 µs | 9.53 µs | 1.72 µs | 10.75 µs | 1000 |
| 10 | Revocation: from asking until the first refused open | 5.01 µs | 8.59 µs | 3.74 µs | 29.27 µs | 1000 |
| 10 | Revocation: the enforcer's own work | 3.69 µs | 8.19 µs | 3.44 µs | 31.13 µs | 1000 |
| 10 | Grant: from asking until the first successful open | 5.14 µs | 10.53 µs | 4.15 µs | 14.96 µs | 1000 |
| 10 | Grant: the enforcer's own work | 4.61 µs | 10.75 µs | 4.21 µs | 13.77 µs | 1000 |
| 100 | Revocation: from asking until the first refused open | 76.65 µs | 87.36 µs | 73.99 µs | 120.66 µs | 1000 |
| 100 | Revocation: the enforcer's own work | 78.68 µs | 89.24 µs | 76.79 µs | 126.67 µs | 1000 |
| 100 | Grant: from asking until the first successful open | 71.70 µs | 78.50 µs | 69.60 µs | 89.25 µs | 1000 |
| 100 | Grant: the enforcer's own work | 79.73 µs | 87.68 µs | 77.66 µs | 104.78 µs | 1000 |
| 1000 | Revocation: from asking until the first refused open | 4.37 ms | 4.47 ms | 4.30 ms | 4.68 ms | 1000 |
| 1000 | Revocation: the enforcer's own work | 4.40 ms | 4.50 ms | 4.34 ms | 4.73 ms | 1000 |
| 1000 | Grant: from asking until the first successful open | 4.24 ms | 4.31 ms | 4.19 ms | 4.42 ms | 1000 |
| 1000 | Grant: the enforcer's own work | 4.36 ms | 4.44 ms | 4.31 ms | 4.55 ms | 1000 |

Without the kernel side (enforcer `none`), the same revocation was followed for 2000 ms: no open was refused. The process keeps what it had for as long as it runs.
