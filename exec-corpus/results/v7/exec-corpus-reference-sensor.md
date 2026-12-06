| Test | How it was started | strace (truth) | auditd | eBPF sched_process_exec | eBPF sys_enter_execve(at) | snoopy | your sensor |
|---|---|---|---|---|---|---|---|
| T01 | C: execv() | seen | n/a | n/a | n/a | n/a | seen |
| T02 | C: execve() | seen | n/a | n/a | n/a | n/a | seen |
| T03 | C: execvp() | seen | n/a | n/a | n/a | n/a | seen |
| T04 | C: execl() | seen | n/a | n/a | n/a | n/a | seen |
| T05 | C: execlp() | seen | n/a | n/a | n/a | n/a | seen |
| T06 | C: execle() | seen | n/a | n/a | n/a | n/a | seen |
| T07 | C: execvpe() | seen | n/a | n/a | n/a | n/a | seen |
| T08 | C: fexecve() | seen | n/a | n/a | n/a | n/a | seen |
| T09 | C: posix_spawn() | seen | n/a | n/a | n/a | n/a | seen |
| T10 | C: posix_spawnp() | seen | n/a | n/a | n/a | n/a | seen |
| T11 | C: system(), the target command | seen | n/a | n/a | n/a | n/a | seen |
| T11s | C: system(), the /bin/sh -c it starts | seen | n/a | n/a | n/a | n/a | seen |
| T12 | C: popen(), the target command | seen | n/a | n/a | n/a | n/a | seen |
| T12s | C: popen(), the /bin/sh -c it starts | seen | n/a | n/a | n/a | n/a | seen |
| T13 | C: syscall(SYS_execve) (raw) | seen | n/a | n/a | n/a | n/a | seen |
| T14 | C: memfd_create + execveat(AT_EMPTY_PATH) (fileless) | seen | n/a | n/a | n/a | n/a | seen |
| T15 | static binary calling execve() | seen | n/a | n/a | n/a | n/a | seen |
| T16 | Go os/exec | seen | n/a | n/a | n/a | n/a | seen |
| T17 | Python subprocess.run() | seen | n/a | n/a | n/a | n/a | seen |
| T18 | Python os.posix_spawn() | seen | n/a | n/a | n/a | n/a | seen |
| T19 | coreutils env CMD | seen | n/a | n/a | n/a | n/a | seen |
| T20 | coreutils timeout CMD | seen | n/a | n/a | n/a | n/a | seen |
| T21 | findutils xargs CMD | seen | n/a | n/a | n/a | n/a | seen |
| T22 | bash -c CMD (control) | seen | n/a | n/a | n/a | n/a | seen |
| T23 | ld.so invoked directly: ld-linux CMD | seen | n/a | n/a | n/a | n/a | seen |
| T24 | #! script via execv() (kernel runs the interpreter) | seen | n/a | n/a | n/a | n/a | seen |
| T25 | C: vfork() + execve() | seen | n/a | n/a | n/a | n/a | seen |
| T26 | C: execveat(AT_FDCWD, relative path) | seen | n/a | n/a | n/a | n/a | seen |
| T27 | unshare --pid --fork CMD (new PID namespace) | seen | n/a | n/a | n/a | n/a | seen |
| T28 | musl static binary calling execve() | seen | n/a | n/a | n/a | n/a | seen |
| | **Total seen of 30 run** | 30 | n/a | n/a | n/a | n/a | 30 |

Image path each observer recorded, where they differ:

- T08: strace (truth) = `<fd 3>`; your sensor = `/dev/fd/3`
- T14: strace (truth) = `<fd 4>`; your sensor = `/dev/fd/4`

Record counts: strace (truth) 84, auditd 0, eBPF sched_process_exec 0, eBPF sys_enter_execve(at) 0, snoopy 0, your sensor 111
