Machine: Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz, kernel 7.3.4-arch1-1, virtual machine: no, governor: performance, turbo off: yes, probe pinned to CPU 7, test files on tmpfs, release build of commit 295a13fe87ef.

A process opens a file it may read, again and again, and now and then a file it may not, while another capability of the same call is granted and revoked. A change is several writes to the kernel's table of rules, and the process can be judged between two of them. An open of the first file that is refused, or one of the second that works, would be a change that reached something it had nothing to do with.

| What came and went | Capabilities held | Changes | Opens of the allowed file | Wrongly refused | Tries of the other file | Wrongly allowed |
|---|---|---|---|---|---|---|
| a capability for a file beside the process's own | 4 | 20,000 | 29,468 | 0 | 460 | 0 |
| a capability for the whole directory, execute only | 4 | 20,000 | 49,619 | 0 | 775 | 0 |
| a capability for a file beside the process's own | 100 | 20,000 | 1,087,606 | 0 | 16,993 | 0 |
| a capability for the whole directory, execute only | 100 | 20,000 | 2,228,117 | 0 | 34,814 | 0 |
