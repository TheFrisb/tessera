Machine: Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz, kernel 7.3.4-arch1-1, virtual machine: no, governor: performance, turbo off: yes, probe pinned to CPU 7, test files on tmpfs, release build of commit 295a13fe87ef.

Time to open and close one allowed file, in a tool call's cgroup in enforce mode, by the length of the file's path and the number of capabilities the call holds. The capabilities beyond the first 4 are the directories above the file, one rule each, and rules that agree with the file's path up to some byte and differ after it, the byte moving along the whole path: the rules a lookup of this path cannot step around.

A round gives one number, the median of its timed runs. The table has the median of those numbers over the rounds, with a 95% bootstrap interval drawn over rounds. A difference is taken inside each round and treated the same way; "not distinguishable from zero" means that its interval includes zero. With fewer than 6 rounds there is no interval: the table then has the smallest and the largest round, and a difference stands without one.

| Path, bytes | Capabilities held | Median | 95% interval | Against 4 held | Rounds |
|---|---|---|---|---|---|
| 37 | 4 | 1.51 µs | 1.51 µs to 1.52 µs | baseline | 10 |
| 37 | 10 | 1.55 µs | 1.55 µs to 1.57 µs | +45 ns (+3.0%), interval +36 ns to +56 ns | 10 |
| 37 | 100 | 1.56 µs | 1.55 µs to 1.57 µs | +47 ns (+3.1%), interval +44 ns to +61 ns | 10 |
| 37 | 1000 | 1.56 µs | 1.55 µs to 1.57 µs | +50 ns (+3.3%), interval +41 ns to +56 ns | 10 |
| 120 | 4 | 1.72 µs | 1.71 µs to 1.73 µs | baseline | 10 |
| 120 | 10 | 2.15 µs | 2.15 µs to 2.16 µs | +438 ns (+25.5%), interval +425 ns to +454 ns | 10 |
| 120 | 100 | 6.36 µs | 6.31 µs to 6.44 µs | +4.62 µs (+269.4%), interval +4.59 µs to +4.73 µs | 10 |
| 120 | 1000 | 6.32 µs | 6.30 µs to 6.35 µs | +4.61 µs (+268.4%), interval +4.58 µs to +4.62 µs | 10 |
| 240 | 4 | 2.36 µs | 2.34 µs to 2.37 µs | baseline | 10 |
| 240 | 10 | 3.56 µs | 3.55 µs to 3.57 µs | +1.21 µs (+51.2%), interval +1.19 µs to +1.22 µs | 10 |
| 240 | 100 | 6.38 µs | 6.36 µs to 6.41 µs | +4.03 µs (+171.0%), interval +4.00 µs to +4.06 µs | 10 |
| 240 | 1000 | 6.38 µs | 6.35 µs to 6.40 µs | +4.02 µs (+170.6%), interval +4.01 µs to +4.03 µs | 10 |
