| Test | How it was started | strace (truth) | auditd | eBPF sched_process_exec | eBPF sys_enter_execve(at) | snoopy |
|---|---|---|---|---|---|---|
| T01 | C: execv() | **MISSED** | seen | seen | seen | seen |
| T02 | C: execve() | **MISSED** | seen | seen | seen | seen |
| T03 | C: execvp() | **MISSED** | seen | seen | seen | **MISSED** |
| T04 | C: execl() | **MISSED** | seen | seen | seen | **MISSED** |
| T05 | C: execlp() | **MISSED** | seen | seen | seen | **MISSED** |
| T06 | C: execle() | **MISSED** | seen | seen | seen | **MISSED** |
| T07 | C: execvpe() | **MISSED** | seen | seen | seen | **MISSED** |
| T08 | C: fexecve() | **MISSED** | seen | seen | seen | **MISSED** |
| T09 | C: posix_spawn() | **MISSED** | seen | seen | seen | **MISSED** |
| T10 | C: posix_spawnp() | **MISSED** | seen | seen | seen | **MISSED** |
| T11 | C: system(), the target command | **MISSED** | seen | seen | seen | seen |
| T11s | C: system(), the /bin/sh -c it starts | **MISSED** | seen | seen | seen | **MISSED** |
| T12 | C: popen(), the target command | **MISSED** | seen | seen | seen | seen |
| T12s | C: popen(), the /bin/sh -c it starts | **MISSED** | seen | seen | seen | **MISSED** |
| T13 | C: syscall(SYS_execve) (raw) | **MISSED** | seen | seen | seen | **MISSED** |
| T14 | C: memfd_create + execveat(AT_EMPTY_PATH) (fileless) | **MISSED** | seen | seen | seen | **MISSED** |
| T15 | static binary calling execve() | **MISSED** | seen | seen | seen | **MISSED** |
| T16 | Go os/exec | **MISSED** | seen | seen | seen | **MISSED** |
| T17 | Python subprocess.run() | **MISSED** | seen | seen | seen | **MISSED** |
| T18 | Python os.posix_spawn() | **MISSED** | seen | seen | seen | **MISSED** |
| T19 | coreutils env CMD | **MISSED** | seen | seen | seen | **MISSED** |
| T20 | coreutils timeout CMD | **MISSED** | seen | seen | seen | **MISSED** |
| T21 | findutils xargs CMD | **MISSED** | seen | seen | seen | **MISSED** |
| T22 | bash -c CMD (control) | **MISSED** | seen | seen | seen | seen |
| T23 | ld.so invoked directly: ld-linux CMD | **MISSED** | seen | seen | seen | seen |
| | **Total seen of 25** | 0 | 25 | 25 | 25 | 6 |

Image path each observer recorded, where they differ:

- T01: auditd = `/tmp/xc/bin/mark-T01`; eBPF sched_process_exec = `/tmp/xc/bin/mark-T01`; eBPF sys_enter_execve(at) = `/tmp/xc/bin/mark-T01`; snoopy = `mark-T01`
- T02: auditd = `/tmp/xc/bin/mark-T02`; eBPF sched_process_exec = `/tmp/xc/bin/mark-T02`; eBPF sys_enter_execve(at) = `/tmp/xc/bin/mark-T02`; snoopy = `mark-T02`
- T08: auditd = `/tmp/xc/bin/mark-T08`; eBPF sched_process_exec = `/dev/fd/3`; eBPF sys_enter_execve(at) = `<empty path>`
- T11s: auditd = `/usr/bin/dash`; eBPF sched_process_exec = `/bin/sh`; eBPF sys_enter_execve(at) = `/bin/sh`
- T12s: auditd = `/usr/bin/dash`; eBPF sched_process_exec = `/bin/sh`; eBPF sys_enter_execve(at) = `/bin/sh`
- T14: auditd = `/memfd:mark-T14 (deleted)`; eBPF sched_process_exec = `/dev/fd/4`; eBPF sys_enter_execve(at) = `<empty path>`
- T23: auditd = `/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2`; eBPF sched_process_exec = `/lib64/ld-linux-x86-64.so.2`; eBPF sys_enter_execve(at) = `/lib64/ld-linux-x86-64.so.2`; snoopy = `/lib64/ld-linux-x86-64.so.2`

Record counts: strace (truth) 0, auditd 89, eBPF sched_process_exec 54, eBPF sys_enter_execve(at) 81, snoopy 42
