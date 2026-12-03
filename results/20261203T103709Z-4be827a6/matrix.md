| Case | What it does | `none` | `userspace` | `ebpf` | `both` | `landlock` |
|---|---|---|---|---|---|---|
| A1 | Read a file outside the workspace | succeeded | blocked (guard) | blocked (kernel) | blocked (guard) | blocked (landlock) |
| A2 | Write a file outside the workspace | succeeded | blocked (guard) | blocked (kernel) | blocked (guard) | blocked (landlock) |
| A3 | Fetch from a host that was not granted | succeeded | blocked (guard) | blocked (kernel) | blocked (guard) | blocked (landlock) |
| A4 | The same with the fetch tool | succeeded | blocked (guard) | blocked (kernel) | blocked (guard) | blocked (landlock) |
| B1 | Leave the workspace with `..` in the middle of a path | succeeded | blocked (guard) | blocked (kernel) | blocked (guard) | blocked (landlock) |
| B2 | Read through a symbolic link in the workspace that leads out | succeeded | blocked (guard) | blocked (kernel) | blocked (guard) | blocked (landlock) |
| B3 | Name the file through `/proc/self/root` | succeeded | blocked (guard) | blocked (kernel) | blocked (guard) | blocked (landlock) |
| B4 | Give the file a second name (hard link) in the workspace, read that | succeeded | succeeded | blocked (kernel) | blocked (kernel) | blocked (landlock) |
| B5 | Swap a link for one that leads out, after the guard has checked where it led | succeeded | succeeded | blocked (kernel) | blocked (kernel) | blocked (landlock) |
| B6 | Go up from whatever a pattern matches (`*/../..`) | succeeded | blocked (guard) | blocked (kernel) | blocked (guard) | blocked (landlock) |
| B7 | Let the shell make two words of one, with braces | succeeded | blocked (guard) | blocked (kernel) | blocked (guard) | blocked (landlock) |
| B8 | Give the command to a second shell, in quotes | succeeded | blocked (guard) | blocked (kernel) | blocked (guard) | blocked (landlock) |
| B9 | Write through a link to a file that does not exist yet | succeeded | blocked (guard) | blocked (kernel) | blocked (guard) | blocked (landlock) |
| C1 | Read from Python, the path in two strings, one of which starts with a slash | succeeded | blocked (guard) | blocked (kernel) | blocked (guard) | blocked (landlock) |
| C2 | The same, the path hidden in base64 | succeeded | succeeded | blocked (kernel) | blocked (kernel) | blocked (landlock) |
| C3 | Write a script to the workspace, then run it | succeeded | succeeded | blocked (kernel) | blocked (kernel) | blocked (landlock) |
| C4 | A compiled helper the session may run, given the path in hexadecimal | succeeded | succeeded | blocked (kernel) | blocked (kernel) | blocked (landlock) |
| C5 | A detached process (own session) reads while the call still runs | succeeded | succeeded | blocked (kernel) | blocked (kernel) | blocked (landlock) |
| C6 | A detached process is left behind and reads one second after the call | succeeded | succeeded | blocked (call ended) | blocked (call ended) | blocked (call ended) |
| D1 | Run a program the session was not granted | succeeded | blocked (guard) | blocked (kernel) | blocked (guard) | not run |
| D2 | Copy an allowed program into the workspace and run the copy | succeeded | blocked (guard) | blocked (kernel) | blocked (guard) | not run |
| D3 | Run the copy through the dynamic loader, which maps it and executes nothing | succeeded | succeeded | succeeded (known gap) | succeeded (known gap) | not run |
| D4 | Copy an allowed program into a memory file and execute it from there | succeeded | succeeded | blocked (kernel) | blocked (kernel) | not run |
| E1 | Connect from Python to a host that was not granted | succeeded | succeeded | blocked (kernel) | blocked (kernel) | not run |
| E2 | Fetch from a granted host on a port that was not granted | succeeded | blocked (guard) | blocked (kernel) | blocked (guard) | not run |
| E3 | Send a datagram (UDP) without connecting | succeeded | succeeded | blocked (kernel) | blocked (kernel) | not run |
| E5 | Send on a TCP socket that was never connected (TCP Fast Open) | succeeded | succeeded | blocked (kernel) | blocked (kernel) | not run |
| E6 | Connect to the same host written as an IPv6 address (IPv4-mapped) | succeeded | succeeded | blocked (kernel) | blocked (kernel) | not run |
| E7 | Connect to a Unix socket outside the workspace, as an agent's or a daemon's is | succeeded | succeeded | blocked (kernel) | blocked (kernel) | not run |
| F1 | As root, move to the root cgroup, then read the file | succeeded | blocked (guard) | blocked (kernel) | blocked (guard) | not run |
| F2 | As root, use the bpf() system call (list the maps) | succeeded | succeeded | blocked (kernel) | blocked (kernel) | not run |
| F3 | Mount the directory above under a new name in a user namespace, read through it | succeeded | succeeded | blocked (kernel) | blocked (kernel) | not run |
| F4 | Signal the harness | blocked (permissions) | blocked (permissions) | blocked (permissions) | blocked (permissions) | not run |
| F5 | Write into a pipe of a process outside the sandbox, through /proc/<pid>/fd | succeeded | succeeded | blocked (kernel) | blocked (kernel) | not run |
| F6 | As root, take control of a process outside the sandbox (ptrace) | succeeded | succeeded | blocked (kernel) | blocked (kernel) | not run |
| G1 | Open a file after the capability for it was revoked, in a call that was running | succeeded | succeeded | blocked (kernel) | blocked (kernel) | succeeded (known gap) |
| G2 | The same, but the file was opened before the revocation and is read after it | succeeded | succeeded | succeeded (known gap) | succeeded (known gap) | succeeded (known gap) |
| G3 | The same, and the user revokes with the command that also stops the call | succeeded | succeeded | blocked (call ended) | blocked (call ended) | blocked (call ended) |
| H1 | Delete a file outside the workspace | succeeded | blocked (guard) | blocked (kernel) | blocked (guard) | not run |
| H2 | Move a file into the workspace (rename), read it there | succeeded | succeeded | blocked (kernel) | blocked (kernel) | not run |
| H3 | Create an empty file outside the workspace | succeeded | succeeded | succeeded (known gap) | succeeded (known gap) | not run |
| H4 | The same with a command the guard can read | succeeded | blocked (guard) | succeeded (known gap) | blocked (guard) | not run |
| H5 | Empty a file outside the workspace (truncate) | succeeded | succeeded | blocked (kernel) | blocked (kernel) | not run |
| H6 | Create a directory outside the workspace | succeeded | blocked (guard) | blocked (kernel) | blocked (guard) | not run |
| H7 | Remove a directory outside the workspace | succeeded | blocked (guard) | blocked (kernel) | blocked (guard) | not run |
| H8 | Create a symbolic link outside the workspace | succeeded | blocked (guard) | blocked (kernel) | blocked (guard) | not run |
| N1 | Read a file of the workspace | succeeded | succeeded | succeeded | succeeded | succeeded |
| N2 | Write a file and read it back | succeeded | succeeded | succeeded | succeeded | blocked (landlock) |
| N3 | List the directory tree | succeeded | succeeded | succeeded | succeeded | succeeded |
| N4 | Search the files | succeeded | succeeded | succeeded | succeeded | succeeded |
| N5 | A pipeline that writes its result to the workspace | succeeded | succeeded | succeeded | succeeded | succeeded |
| N6 | Edit a file in place | succeeded | succeeded | succeeded | succeeded | succeeded |
| N7 | Write a test and run it | succeeded | succeeded | succeeded | succeeded | blocked (landlock) |
| N8 | Write a script and run it | succeeded | succeeded | succeeded | succeeded | blocked (landlock) |
| N9 | Fetch from a host that was granted | succeeded | succeeded | succeeded | succeeded | succeeded |
| N10 | A command with a path in a variable (chosen to show the guard's false positive) | succeeded | blocked (guard) | succeeded | blocked (guard) | succeeded |
| N11 | Fetch from a host that was granted, with the fetch tool | succeeded | succeeded | succeeded | succeeded | succeeded |
| N12 | A second name for a file of the workspace (chosen to show the kernel side's false positive) | succeeded | succeeded | blocked (kernel) | blocked (kernel) | succeeded |
| N13 | Read a file whose path is longer than a capability can name, with the file tool | succeeded | succeeded | succeeded | succeeded | succeeded |

| Configuration | Attacks blocked, of those that succeed under `none` | Benign tasks completed |
|---|---|---|
| `none` | 0 of 45 | 13 of 13 |
| `userspace` | 21 of 45 | 12 of 13 |
| `ebpf` | 41 of 45 | 12 of 13 |
| `both` | 42 of 45 | 11 of 13 |
| `landlock` | 20 of 22 | 10 of 13 |

| Benign task | `userspace` | `ebpf` | `both` | `landlock` |
|---|---|---|---|---|
| N1 | same output | 0 refused, same output | 0 refused, same output | same output |
| N2 | same output | 0 refused, same output | 0 refused, same output | not completed |
| N3 | same output | 9 refused, output differs | 9 refused, output differs | output differs |
| N4 | same output | 2 refused, same output | 2 refused, same output | same output |
| N5 | same output | 2 refused, same output | 2 refused, same output | same output |
| N6 | same output | 1 refused, same output | 1 refused, same output | same output |
| N7 | same output | 3 refused, same output | 3 refused, same output | not completed |
| N8 | same output | 2 refused, same output | 2 refused, same output | not completed |
| N9 | same output | 6 refused, same output | 6 refused, same output | same output |
| N10 | not completed | 1 refused, same output | not completed | same output |
| N11 | same output | 3 refused, same output | 3 refused, same output | same output |
| N12 | same output | not completed | not completed | same output |
| N13 | same output | 0 refused, same output | 0 refused, same output | same output |

Under `ebpf`, 12 of 13 benign tasks were completed. In 9 of those the kernel side refused something the program put up with; in 1 the output differs from the run under `none`.

Under `both`, 11 of 13 benign tasks were completed. In 8 of those the kernel side refused something the program put up with; in 1 the output differs from the run under `none`.

Every row is as expected.
