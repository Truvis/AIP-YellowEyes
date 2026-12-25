== harness
harness: auditctl/ausearch not found; skipping auditd observer
harness: snoopy not installed; skipping snoopy observer
harness: observers: strace=1 auditd=0 ebpf=1 snoopy=0 sensor=1


| Test | How it was started | strace (truth) | auditd | eBPF sched_process_exec | eBPF sys_enter_execve(at) | snoopy | your sensor |
|---|---|---|---|---|---|---|---|
| T01 | C: execv() | seen | n/a | seen | seen | n/a | seen |
| T02 | C: execve() | seen | n/a | seen | seen | n/a | seen |
| T03 | C: execvp() | seen | n/a | seen | seen | n/a | seen |
| T04 | C: execl() | seen | n/a | seen | seen | n/a | seen |
| T05 | C: execlp() | seen | n/a | seen | seen | n/a | seen |
| T06 | C: execle() | seen | n/a | seen | seen | n/a | seen |
| T07 | C: execvpe() | seen | n/a | seen | seen | n/a | seen |
| T08 | C: fexecve() | seen | n/a | seen | seen | n/a | seen |
| T09 | C: posix_spawn() | seen | n/a | seen | seen | n/a | seen |
| T10 | C: posix_spawnp() | seen | n/a | seen | seen | n/a | seen |
| T11 | C: system(), the target command | seen | n/a | seen | seen | n/a | seen |
| T11s | C: system(), the /bin/sh -c it starts | seen | n/a | seen | seen | n/a | seen |
| T12 | C: popen(), the target command | seen | n/a | seen | seen | n/a | seen |
| T12s | C: popen(), the /bin/sh -c it starts | seen | n/a | seen | seen | n/a | seen |
| T13 | C: syscall(SYS_execve) (raw) | seen | n/a | seen | seen | n/a | seen |
| T14 | C: memfd_create + execveat(AT_EMPTY_PATH) (fileless) | seen | n/a | seen | seen | n/a | seen |
| T15 | static binary calling execve() | seen | n/a | seen | seen | n/a | seen |
| T16 | Go os/exec | seen | n/a | seen | seen | n/a | seen |
| T17 | Python subprocess.run() | seen | n/a | seen | seen | n/a | seen |
| T18 | Python os.posix_spawn() | seen | n/a | seen | seen | n/a | seen |
| T19 | coreutils env CMD | seen | n/a | seen | seen | n/a | seen |
| T20 | coreutils timeout CMD | seen | n/a | seen | seen | n/a | seen |
| T21 | findutils xargs CMD | seen | n/a | seen | seen | n/a | seen |
| T22 | bash -c CMD (control) | seen | n/a | seen | seen | n/a | seen |
| T23 | ld.so invoked directly: ld-linux CMD | seen | n/a | seen | seen | n/a | seen |
| T24 | #! script via execv() (kernel runs the interpreter) | seen | n/a | seen | seen | n/a | seen |
| T25 | C: vfork() + execve() | seen | n/a | seen | seen | n/a | seen |
| T26 | C: execveat(AT_FDCWD, relative path) | seen | n/a | seen | seen | n/a | seen |
| T27 | unshare --pid --fork CMD (new PID namespace) | seen | n/a | seen | seen | n/a | seen |
| T28 | musl static binary calling execve() | seen | n/a | seen | seen | n/a | seen |
| | **Total seen of 30 run** | 30 | n/a | 30 | 30 | n/a | 30 |

Image path each observer recorded, where they differ:

- T08: strace (truth) = `<fd 3>`; eBPF sched_process_exec = `/dev/fd/3`; eBPF sys_enter_execve(at) = `<empty path>`; your sensor = `/dev/fd/3`
- T14: strace (truth) = `<fd 4>`; eBPF sched_process_exec = `/dev/fd/4`; eBPF sys_enter_execve(at) = `<empty path>`; your sensor = `/dev/fd/4`

Record counts: strace (truth) 83, auditd 0, eBPF sched_process_exec 82, eBPF sys_enter_execve(at) 119, snoopy 0, your sensor 82
== uring-check
syscall open     -> 4
syscall connect  -> 0
io_uring openat  -> 5
io_uring connect -> 0



Operation                                      syscall-entry hook     TCP-stack tracepoint   fanotify (VFS)
file create via open()                         seen                   n/a                    seen
file create via io_uring OPENAT                MISSED                 n/a                    seen
TCP connect via connect()                      seen                   seen                   n/a
TCP connect via io_uring CONNECT               MISSED                 seen                   n/a

(syscall-entry connects seen: 1 of 2; TCP-stack connects seen: 2 of 2)
== sensor-security/run.sh
## 1. TOCTOU: syscall-entry hook vs opened file (200000 opens, path flipped by a second thread)


truth opens: phantom-SECRET00=128938 phantom-decoy000=71062 failed=0
sys_enter hook recorded: SECRET00=124567 decoy000=75433
opened-file view (fd -> struct file at sys_exit): SECRET00=128938 decoy000=71062
mislabelled by the sys_enter hook: 22881 of 200000 (11.44%): SECRET00 opened but decoy recorded=13626, decoy opened but SECRET00 recorded=9255

## 2. argv/comm spoofing after exec
proc_cmdline_after=[kworker/u8:2-events_unbound]


EXEC pid=23800 comm=argv_spoof argv=./argv_spoof spoof-marker --db-password=NotARealSecret123 
OPEN pid=23800 comm=kworker/u8:2 argv_reread=[kworker/u8:2-events_unbound]                              file=spoof-marker

## 3. Capabilities for a tracing program, and bpf_probe_write_user
root (all capabilities)                      load=OK attach=OK raw_tp=OK probe_write_user=EINVAL (program of this type cannot use helper bpf_probe_write_user#36)
root without CAP_SYS_ADMIN                   load=OK attach=OK raw_tp=OK probe_write_user=EINVAL (program of this type cannot use helper bpf_probe_write_user#36)
uid 65534 + CAP_BPF + CAP_PERFMON            load=OK attach=OK raw_tp=OK probe_write_user=EINVAL (program of this type cannot use helper bpf_probe_write_user#36)
uid 65534, yelloweye.service privilege model load=OK attach=OK raw_tp=OK probe_write_user=EINVAL (program of this type cannot use helper bpf_probe_write_user#36)
uid 65534 + CAP_BPF only                     load=EPERM attach=skipped raw_tp=load: EPERM probe_write_user=EPERM ()
uid 65534 + CAP_PERFMON only                 load=EPERM attach=skipped raw_tp=load: EPERM probe_write_user=EPERM ()
uid 65534, no capabilities                   load=EPERM attach=skipped raw_tp=load: EPERM probe_write_user=EPERM ()



BPF_PROG_LOAD calls seen by a sys_enter/exit_bpf tracepoint observer (uid, comm, result):
  @prog_load[65534, bpf_caps, failed]: 1
  @prog_load[65534, bpf_caps, failed]: 1
  @prog_load[65534, bpf_caps, failed]: 1
  @prog_load[65534, bpf_caps, failed]: 1
  @prog_load[65534, bpf_caps, failed]: 1
  @prog_load[65534, bpf_caps, failed]: 1
  @prog_load[65534, bpf_caps, ok]: 1
  @prog_load[0, bpf_caps, ok]: 1
  @prog_load[65534, bpf_caps, ok]: 1
  @prog_load[65534, bpf_caps, failed]: 1
  @prog_load[65534, bpf_caps, failed]: 1
  @prog_load[65534, bpf_caps, failed]: 1
  @prog_load[65534, bpf_caps, failed]: 1
  @prog_load[65534, bpf_caps, failed]: 1
  @prog_load[0, bpf_caps, ok]: 1
  @prog_load[0, bpftrace, ok]: 1
  @prog_load[65534, bpf_caps, ok]: 1
  @prog_load[0, bpf_caps, ok]: 1
  @prog_load[65534, bpf_caps, ok]: 1
  @prog_load[0, bpf_caps, ok]: 1
  @prog_load[0, bpf_caps, failed]: 1
  @prog_load[0, bpf_caps, failed]: 1
AUDIT_BPF check skipped: kernel audit not enabled with a daemon

## 4. systemd unit exposure (systemd-analyze security --offline=yes; lower is better)
  Overall exposure level for yelloweye-naive.service: 9.4 UNSAFE :-{
  Overall exposure level for yelloweye.service: 1.6 OK :-)
  systemd-analyze verify yelloweye.service: clean (ExecStart swapped for /usr/bin/true)

kernel 6.18.44-fc-v5705; lockdown: securityfs not mounted; LSMs: 
kernel.unprivileged_bpf_disabled=2 kernel.perf_event_paranoid=2
exit 0 0 0
