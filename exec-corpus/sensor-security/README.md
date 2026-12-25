# sensor-security: design tests for the sensor itself

`exec-corpus` asks what a sensor sees. These tests ask whether what it records can be trusted,
and how little privilege it needs. LAB VM only. Linux only (bash and fish identical):

```bash
sudo ./sensor-security/run.sh            # PHANTOM_ITER=200000 XC_TEST_USER=nobody by default
```

| Test | What it shows | Design rule it backs |
|---|---|---|
| 1 `phantom_open.c` + `phantom.bt` | A second thread flips the path buffer while the main thread opens it. A hook that copies the path from user memory at `sys_enter_openat` mislabels a large share of opens; the `struct file` behind the returned fd (or BPF LSM `file_open`, or fanotify) is always right. | Never take security-relevant names from syscall-entry arguments. Read them from kernel objects after the kernel has copied them. |
| 2 `argv_spoof.c` + `argv_spoof.bt` | After exec, an unprivileged process overwrites its argv and comm (ATT&CK T1036.011). Exec-time capture keeps the real command line; a re-read at a later event, `/proc/<pid>/cmdline` and `comm` all show the disguise. | Capture argv once at `sched_process_exec`, key later events to `ProcessUniqueId`, never re-read for attribution. A mismatch between exec-time argv and current `/proc` cmdline is itself a detection. |
| 3 `bpf_caps.c` | A non-root account with only CAP_BPF + CAP_PERFMON loads and attaches tracepoint and raw-tracepoint programs; either capability alone fails. `bpf_probe_write_user` is refused. Every load is visible to a `sys_enter/exit_bpf` observer and as an AUDIT_BPF record with full SYSCALL context, with no audit rule loaded. | Run the sensor as a dedicated account with CAP_BPF + CAP_PERFMON. Attach with tp_btf/raw_tp/LSM programs: tracefs is root-only, so classic tracepoints need its ids. Emit `BpfProgramLoaded` for every other load. |
| 4 `yelloweye.service` vs `yelloweye-naive.service` | `systemd-analyze security --offline=yes` exposure score, and `systemd-analyze verify`. | Ship the hardened unit. `bpf` and `perf_event_open` are outside `@system-service` (`@privileged`, `@debug`), so they are allowed by name and nothing else from those sets. |

## The reference sensor itself

```bash
sudo ./sensor-security/sensor-hardening.sh     # XC_TEST_USER=yelloweye picks the unprivileged account
```

Nineteen checks against the running reference sensor (`../../sensor`): neither process keeps a
capability after start, as root or as an account with only CAP_BPF and CAP_PERFMON; either
capability alone fails; root cannot update or write-map its maps (`maptamper write`); records taken
from its ring buffer by another process are reported one for one (`maptamper steal`); killing
either process leaves nothing attached; a symlink planted as the events file is not followed; a
full disk is counted exactly and writing resumes, and so is one that is only nearly full; every syscall it makes, syslog output included,
is inside the unit's filter; a process of the sensor's own account cannot read the memory of
either program, where command lines are before their secrets are removed; and a crash of either
leaves no core file. Results: `../results/v7/sensor-hardening.md`. Needs libbpf-dev; strace
and systemd-analyze for the unit checks. `maptamper` takes the PID of the sensor under test and
touches only that sensor's maps.

```bash
sudo ./sensor-security/sensor-lifecycle.sh     # knobs: ROUNDS=40 SOAK=60 SEED=<n> KEEP=1
```

Part 1 starts the sensor 40 times and ends it after a random 0 to 1.5 seconds in a random way:
TERM, INT, HUP or KILL to the daemon, TERM, HUP or KILL to the loader, a pause followed by TERM,
or the two diagnostic signals (USR1, USR2) to both processes followed by TERM.
After every round both processes must be gone, no `ye_` map may be left in the kernel, every
line written must be one JSON object, `ReportId` must have no hole, and an orderly end must have
left its stop heartbeat. Part 2 runs one sensor under mixed load and samples descriptors and
memory, which must not grow. `SEED` repeats a run. Results: `../results/v7/sensor-lifecycle.md`.

```bash
sudo ./sensor-security/sensor-diagnostics.sh   # KEEP=1 keeps the scratch directory under /var/tmp
```

When the sensor cannot do what it was asked, does it say why in a way a person can act on, does
it say exactly what is missing, and does it stay alive when its own log cannot be written? Nine
parts: every cause of a failed start staged, each with its own exit code and message (no
privilege, one capability of two, no BTF, `--strict`, too few file descriptors, bad arguments, a
missing or unsafe loader, an unusable output directory); each kernel program forced out in turn,
with the heartbeat and the journal required to name what is missing down to the event types;
stderr closed and stderr full, with events still flowing; every signal systemd would send, to each
process and to both; the doctor in eight situations, one of them against a sensor that is already
running; the loader's own checks, including a kernel layout that lacks a field the programs
read and kernels whose tracepoints pass other arguments than the programs read (built by
`../dev/btf_tracepoints.py --swap`); a kit whose two programs belong to another account, as
after `tar -x` by a user and `sudo`: doctor and sensor must run and say whose files they are,
while that account's `ye-kern` in another directory or next to root's `yelloweyed` must be
refused; the sensor and the doctor in a PID namespace of their own, with a host process and a
namespace process that share a number; and system calls answered by a filter instead of the
kernel (`nosys.c`), as the unit's filter does under an older systemd. Rows a host cannot stage
are SKIPPED with the reason. Needs the two binaries, python3, util-linux and, for the last part,
a C compiler. Results: `../results/v7/diagnostics.md`. `../dev/diagnostics_mutations.py` plants
bugs in the loader and the daemon and requires this test to fail for each.

```bash
sudo ./sensor-security/sensor-systemd.sh       # KEEP=1 leaves the guest running for a look
```

The unit file and the installer against the service manager they were written for. The test
starts its own systemd as PID 1 of fresh PID, mount, cgroup, UTS, IPC and network namespaces. Its
root is an overlay of the host's root whose every write lands in a tmpfs, `/proc/sys` and `/sys`
are read-only in there, and no unit of the host is started: nothing on the host changes, and the
host need not be booted by systemd. Eight parts: `install.sh` with and without `--dry-run`; the
running service (notify and watchdog, the account, capabilities dropped after loading, the
bounding set, seccomp, journal priorities, file modes, the exposure score); signals through
`systemctl kill`; journald restarted, killed, frozen and stopped under the running service; the
restart rules (a start that cannot succeed is not retried; a killed daemon, a killed loader, a
frozen daemon and a frozen loader are); what an older systemd makes of the unit, staged by
taking away the system calls its filter lacks and by forcing the root drop-in; the roads a
syslog message takes from `/dev/log` (journald's copy and its limit, the queue to rsyslog, a
socket rsyslog reads itself, TCP, and rsyslog reading the journal as RHEL sets it up; this part
needs rsyslog installed and is skipped without it); reinstall, stop and uninstall. The guest
puts the sensor in a PID namespace of its own, which the sensor reports; that is the case of a
container without the host's PID namespace and is tested as such. Results:
`../results/v7/sensor-systemd.md`. About six minutes.

All four tests refuse to start while another `yelloweyed` or `ye-kern` is running on the host:
they would take records from its ring buffer, count its maps as leftovers, or mistake it for a
process they left behind.

Sandbox results for tests 1 to 4 (2026-11-22, kernel 6.18.44, lockdown=integrity, LSMs lockdown,capability,landlock,bpf):
`../results/v3/sensor-security.txt`.

Caveat for test 3: this kernel runs lockdown=integrity, which removes `bpf_probe_write_user`
even for root, so the run cannot separate the two gates. Kernel source puts a
CAP_SYS_ADMIN check (`bpf_token_capable(..., CAP_SYS_ADMIN)`) in front of it in
`bpf_tracing_func_proto()`, so a CAP_BPF + CAP_PERFMON sensor cannot use it on a
lockdown=none host either.
