| Test | How it was started | strace (truth) | auditd | eBPF sched_process_exec | eBPF sys_enter_execve(at) | snoopy | your sensor |
|---|---|---|---|---|---|---|---|
| T01 | C: execv() | seen | seen | seen | seen | seen | seen |
| T02 | C: execve() | seen | seen | seen | seen | seen | seen |
| T03 | C: execvp() | seen | seen | seen | seen | **MISSED** | seen |
| T04 | C: execl() | seen | seen | seen | seen | **MISSED** | seen |
| T05 | C: execlp() | seen | seen | seen | seen | **MISSED** | seen |
| T06 | C: execle() | seen | seen | seen | seen | **MISSED** | seen |
| T07 | C: execvpe() | seen | seen | seen | seen | **MISSED** | seen |
| T08 | C: fexecve() | seen | seen | seen | seen | **MISSED** | seen |
| T09 | C: posix_spawn() | seen | seen | seen | seen | **MISSED** | seen |
| T10 | C: posix_spawnp() | seen | seen | seen | seen | **MISSED** | seen |
| T11 | C: system(), the target command | seen | seen | seen | seen | seen | seen |
| T11s | C: system(), the /bin/sh -c it starts | seen | seen | seen | seen | **MISSED** | seen |
| T12 | C: popen(), the target command | seen | seen | seen | seen | seen | seen |
| T12s | C: popen(), the /bin/sh -c it starts | seen | seen | seen | seen | **MISSED** | seen |
| T13 | C: syscall(SYS_execve) (raw) | seen | seen | seen | seen | **MISSED** | seen |
| T14 | C: memfd_create + execveat(AT_EMPTY_PATH) (fileless) | seen | seen | seen | seen | **MISSED** | seen |
| T15 | static binary calling execve() | seen | seen | seen | seen | **MISSED** | seen |
| T16 | Go os/exec | seen | seen | seen | seen | **MISSED** | seen |
| T17 | Python subprocess.run() | seen | seen | seen | seen | **MISSED** | seen |
| T18 | Python os.posix_spawn() | seen | seen | seen | seen | **MISSED** | seen |
| T19 | coreutils env CMD | seen | seen | seen | seen | **MISSED** | seen |
| T20 | coreutils timeout CMD | seen | seen | seen | seen | **MISSED** | seen |
| T21 | findutils xargs CMD | seen | seen | seen | seen | **MISSED** | seen |
| T22 | bash -c CMD (control) | seen | seen | seen | seen | seen | seen |
| T23 | ld.so invoked directly: ld-linux CMD | seen | seen | seen | seen | seen | seen |
| | **Total seen of 25 run** | 25 | 25 | 25 | 25 | 6 | 25 |

Image path each observer recorded, where they differ:

- T01: strace (truth) = `/tmp/xc/bin/mark-T01`; auditd = `/tmp/xc/bin/mark-T01`; eBPF sched_process_exec = `/tmp/xc/bin/mark-T01`; eBPF sys_enter_execve(at) = `/tmp/xc/bin/mark-T01`; snoopy = `mark-T01`; your sensor = `/tmp/xc/bin/mark-T01`
- T02: strace (truth) = `/tmp/xc/bin/mark-T02`; auditd = `/tmp/xc/bin/mark-T02`; eBPF sched_process_exec = `/tmp/xc/bin/mark-T02`; eBPF sys_enter_execve(at) = `/tmp/xc/bin/mark-T02`; snoopy = `mark-T02`; your sensor = `/tmp/xc/bin/mark-T02`
- T08: strace (truth) = `<fd 3>`; auditd = `/tmp/xc/bin/mark-T08`; eBPF sched_process_exec = `/dev/fd/3`; eBPF sys_enter_execve(at) = `<empty path>`; your sensor = `/dev/fd/3`
- T11s: strace (truth) = `/bin/sh`; auditd = `/usr/bin/dash`; eBPF sched_process_exec = `/bin/sh`; eBPF sys_enter_execve(at) = `/bin/sh`; your sensor = `/bin/sh`
- T12s: strace (truth) = `/bin/sh`; auditd = `/usr/bin/dash`; eBPF sched_process_exec = `/bin/sh`; eBPF sys_enter_execve(at) = `/bin/sh`; your sensor = `/bin/sh`
- T14: strace (truth) = `<fd 4>`; auditd = `/memfd:mark-T14 (deleted)`; eBPF sched_process_exec = `/dev/fd/4`; eBPF sys_enter_execve(at) = `<empty path>`; your sensor = `/dev/fd/4`
- T23: strace (truth) = `/lib64/ld-linux-x86-64.so.2`; auditd = `/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2`; eBPF sched_process_exec = `/lib64/ld-linux-x86-64.so.2`; eBPF sys_enter_execve(at) = `/lib64/ld-linux-x86-64.so.2`; snoopy = `/lib64/ld-linux-x86-64.so.2`; your sensor = `/lib64/ld-linux-x86-64.so.2`

Record counts: strace (truth) 63, auditd 61, eBPF sched_process_exec 67, eBPF sys_enter_execve(at) 94, snoopy 43, your sensor 66
