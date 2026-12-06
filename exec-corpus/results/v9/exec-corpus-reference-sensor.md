| Test | How it was started | strace (truth) | auditd | eBPF sched_process_exec | eBPF sys_enter_execve(at) | snoopy | your sensor |
|---|---|---|---|---|---|---|---|
| T01 | C: execv() | seen | n/a | seen | seen | seen | seen |
| T02 | C: execve() | seen | n/a | seen | seen | seen | seen |
| T03 | C: execvp() | seen | n/a | seen | seen | **MISSED** | seen |
| T04 | C: execl() | seen | n/a | seen | seen | **MISSED** | seen |
| T05 | C: execlp() | seen | n/a | seen | seen | **MISSED** | seen |
| T06 | C: execle() | seen | n/a | seen | seen | **MISSED** | seen |
| T07 | C: execvpe() | seen | n/a | seen | seen | **MISSED** | seen |
| T08 | C: fexecve() | seen | n/a | seen | seen | **MISSED** | seen |
| T09 | C: posix_spawn() | seen | n/a | seen | seen | **MISSED** | seen |
| T10 | C: posix_spawnp() | seen | n/a | seen | seen | **MISSED** | seen |
| T11 | C: system(), the target command | seen | n/a | seen | seen | seen | seen |
| T11s | C: system(), the /bin/sh -c it starts | seen | n/a | seen | seen | **MISSED** | seen |
| T12 | C: popen(), the target command | seen | n/a | seen | seen | seen | seen |
| T12s | C: popen(), the /bin/sh -c it starts | seen | n/a | seen | seen | **MISSED** | seen |
| T13 | C: syscall(SYS_execve) (raw) | seen | n/a | seen | seen | **MISSED** | seen |
| T14 | C: memfd_create + execveat(AT_EMPTY_PATH) (fileless) | seen | n/a | seen | seen | **MISSED** | seen |
| T15 | static binary calling execve() | seen | n/a | seen | seen | **MISSED** | seen |
| T16 | Go os/exec | seen | n/a | seen | seen | **MISSED** | seen |
| T17 | Python subprocess.run() | seen | n/a | seen | seen | **MISSED** | seen |
| T18 | Python os.posix_spawn() | seen | n/a | seen | seen | **MISSED** | seen |
| T19 | coreutils env CMD | seen | n/a | seen | seen | **MISSED** | seen |
| T20 | coreutils timeout CMD | seen | n/a | seen | seen | **MISSED** | seen |
| T21 | findutils xargs CMD | seen | n/a | seen | seen | **MISSED** | seen |
| T22 | bash -c CMD (control) | seen | n/a | seen | seen | seen | seen |
| T23 | ld.so invoked directly: ld-linux CMD | seen | n/a | seen | seen | seen | seen |
| T24 | #! script via execv() (kernel runs the interpreter) | seen | n/a | seen | seen | seen | seen |
| T25 | C: vfork() + execve() | seen | n/a | seen | seen | seen | seen |
| T26 | C: execveat(AT_FDCWD, relative path) | seen | n/a | seen | seen | **MISSED** | seen |
| T27 | unshare --pid --fork CMD (new PID namespace) | seen | n/a | seen | seen | **MISSED** | seen |
| T28 | musl static binary calling execve() | seen | n/a | seen | seen | **MISSED** | seen |
| | **Total seen of 30 run** | 30 | n/a | 30 | 30 | 8 | 30 |

Image path each observer recorded, where they differ:

- T01: strace (truth) = `/var/lib/exec-corpus/bin/mark-T01`; eBPF sched_process_exec = `/var/lib/exec-corpus/bin/mark-T01`; eBPF sys_enter_execve(at) = `/var/lib/exec-corpus/bin/mark-T01`; snoopy = `mark-T01`; your sensor = `/var/lib/exec-corpus/bin/mark-T01`
- T02: strace (truth) = `/var/lib/exec-corpus/bin/mark-T02`; eBPF sched_process_exec = `/var/lib/exec-corpus/bin/mark-T02`; eBPF sys_enter_execve(at) = `/var/lib/exec-corpus/bin/mark-T02`; snoopy = `mark-T02`; your sensor = `/var/lib/exec-corpus/bin/mark-T02`
- T08: strace (truth) = `<fd 3>`; eBPF sched_process_exec = `/dev/fd/3`; eBPF sys_enter_execve(at) = `<empty path>`; your sensor = `/dev/fd/3`
- T14: strace (truth) = `<fd 4>`; eBPF sched_process_exec = `/dev/fd/4`; eBPF sys_enter_execve(at) = `<empty path>`; your sensor = `/dev/fd/4`
- T24: strace (truth) = `/var/lib/exec-corpus/bin/mark-T24`; eBPF sched_process_exec = `/var/lib/exec-corpus/bin/mark-T24`; eBPF sys_enter_execve(at) = `/var/lib/exec-corpus/bin/mark-T24`; snoopy = `mark-T24`; your sensor = `/var/lib/exec-corpus/bin/mark-T24`
- T25: strace (truth) = `/var/lib/exec-corpus/bin/mark-T25`; eBPF sched_process_exec = `/var/lib/exec-corpus/bin/mark-T25`; eBPF sys_enter_execve(at) = `/var/lib/exec-corpus/bin/mark-T25`; snoopy = `mark-T25`; your sensor = `/var/lib/exec-corpus/bin/mark-T25`

Record counts: strace (truth) 84, auditd 0, eBPF sched_process_exec 94, eBPF sys_enter_execve(at) 120, snoopy 61, your sensor 98
