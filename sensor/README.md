# Reference sensor (yelloweyed + ye-kern)

A small, complete implementation of the telemetry design in the research doc: kernel programs that record process, file, network and kernel events, a reader of the kernel's audit messages for logons, changes of accounts, services and what the security modules denied, and a daemon that writes all of it as JSON Lines to files and, optionally, to syslog, in the shape its configuration file says. It logs only; it never blocks anything.

Version `ref-0.8.0` with loader `ye-kern 0.6.0`, wire ABI 4. What changed since v11 is in `../REVIEW-V12.md`. The configuration file, all options and the list of event types are in `../README.md` ("Configuration", "Event types"); this file is about how the sensor works, what it needs and how it was tested.

**When something does not work: `sudo ./bin/yelloweyed --doctor`, then `TROUBLESHOOTING.md`.**

## First look

To install the sensor with one line, see `../INSTALL.md`. This is the way by hand. The kit carries the binaries it was tested with, so a first look needs no build. Linux only, since the sensor runs nowhere else; bash and fish take the lines as written.

```bash
git clone https://github.com/Truvis/AIP-YellowEyes yelloweye      # or unpack an archive of it
cd yelloweye/sensor
sudo ./bin/yelloweyed --doctor      # can this host run it? checks, loads every program, tests one event per module
sudo ./install.sh --dry-run        # what installing would do; changes nothing
sudo ./install.sh --enable         # install as a service, start it, check that it came up
```

Unpacked like this the two programs belong to you, not to root. The doctor and the sensor run them all the same and say so in a line of their own; the installer copies them to `/usr/local/libexec/yelloweye` as root. Until it has, whoever can act as your account can replace what `sudo` is about to run. For a sensor that stays on a host, unpack as root instead (`sudo git clone https://github.com/Truvis/AIP-YellowEyes /opt/yelloweye`); the runbook, `../DEPLOY-AND-TEST.md`, does that for the tests.

## How it is put together

| Part | Language | Runs as | Job |
|---|---|---|---|
| `ye-kern` | C, static, with the BPF object embedded | starts with CAP_BPF, CAP_PERFMON and CAP_AUDIT_READ, then holds no capability | loads and attaches the programs, freezes the maps, joins the audit multicast group, copies ring-buffer records and audit messages to its stdout as frames |
| `yelloweyed` | Go, standard library only | no capability, empty environment for the child | reads the configuration, decodes frames, attributes events to processes, redacts secrets, filters, counts repeats, writes JSON Lines and syslog, reports its own health |

The process that parses untrusted bytes (argv, file names) holds no privilege, and the process that touched the kernel does no parsing.

## Modules and events

Choose modules with `--modules` (default: all five) and single event types in the configuration file. Health events are always on. A part that is off is removed from the kernel programs when they are loaded.

| Module | ActionType | Hook |
|---|---|---|
| process | ProcessCreated, ProcessExited | `sched_process_exec`, `sched_process_fork`, `sched_process_exit`; existing processes are read once at start with a task iterator |
| file | FileCreated, FileModified, FileDeleted, FileRenamed, FileModeChanged, FileOwnerChanged, FileCapabilitiesChanged, FileAttributesChanged, FileTimesChanged, DirectoryCreated, DirectoryDeleted, SensitiveFileRead, FileRead, RawDeviceOpened; FileAccessDenied | `sys_exit`: successful calls, and for the last one those that ended with `EACCES` or `EPERM` |
| network | ConnectionSuccess, ConnectionFailed, ListeningConnectionCreated, InboundConnectionAccepted, DnsQuery | `inet_sock_set_state` for TCP; `accept` and `bind` at `sys_exit`; `udp_sendmsg` and `udpv6_sendmsg` (fentry, or kprobes where the kernel has no fentry) for UDP and DNS |
| kernel | MemfdCreated, ProcessTraced, ProcessMemoryWritten, ProcessMemoryRead, ProcessSignaled, TerminalInputInjected, FileOpenedByHandle, UnixSocketConnected, CredentialsChanged, BpfProgramLoaded, KernelModuleLoaded, KernelModuleUnloaded, KexecLoaded, FileSystemMounted, FileSystemUnmounted, NamespaceChanged, RootDirectoryChanged, RawSocketCreated, IoUringCreated, SystemTimeChanged, HostnameChanged, SystemCall; OperationDenied | `sys_exit`, `module_load`, and `sched_process_fork` for `clone` into new namespaces |
| logon | LogonSuccess, LogonFailed, LogonSessionEnded, LoginUidSet, PasswordChangeAttempt, UserAccount*, SecurityGroup*, ServiceStarted, ServiceStopped | what PAM, sshd, systemd and the account tools report to the kernel's audit system, at its entrance (`audit_receive`; fentry, or a kprobe), so that auditing need not be on; the kernel's audit multicast group where that cannot run; and the session number of every process |
| logon | SecurityPolicyDenied, SecurityPolicyChanged; AuditConfigChanged, FirewallRulesChanged, PromiscuousModeChanged | what the kernel itself reports to its audit system, from the multicast group. The first two arrive whether auditing is on or not, the last three only while it is |
| health | SensorHeartbeat, SensorDropped | the daemon |

The tracepoint programs are BTF tracepoints (`tp_btf`): they read the kernel's own structures, checked by the verifier, not a copy of the arguments. The logon module only looks at the audit messages: auditd, or whoever else owns the audit socket, keeps everything it had.

Every event carries a per-start sequence number (`ReportId`) and the start identifier (`SensorBootId`), and all but heartbeats, ends of processes and some of the lost ones the acting process as `InitiatingProcess*` columns. Columns and types are in `../sentinel/table.json`; required fields per ActionType in `../sentinel/contract.json`.

`SensorDropped` reasons. Capacity: `ring_full`, `rate_limit`, `output`, `decode`, `recursion`, `no_owner`, `io_uring`, `audit`, `logon_table_full`. Integrity: `unaccounted` (another process read the ring buffer), `selfcheck_failed`, `syscall_skipped`, `object_mismatch`, `proc_read_blocked`. Notice: `rate_limit_started` (names the process). Queries for all of them are in `../sentinel/queries`.

### What keeps the volume down

In the order an event meets them, the cheapest first:

1. What is switched off is not in the loaded program.
2. The system call hook looks one byte up for each call and leaves at once for all but the interesting ones, and for those that failed in a way nobody asked about.
3. A file opened again by the same process, or a datagram to the same peer, within `--seen` seconds (60) is counted in the kernel (`KernelRepeats`) and not sent to user space.
4. A file opened for reading is compared with the watch list in the kernel, by its last component; the daemon then checks the whole path.
5. The per-process rate limits (`--rate`, `--burst`), separate for files, TCP, UDP, DNS and rare system calls, so one flood does not use up another's allowance.
6. The filters of the configuration file and the profile, in the daemon.
7. `repeats`: identical events in a window become one event and a count.

Everything held back at steps 3 to 7 is counted in the heartbeat.

## Which kernels

x86_64 and arm64. `../README.md`, "Kernel support", has the table of what runs where, and `../exec-corpus/results/v13/kernel-lab.md` the 35 kernels it was run on. The loader decides by what the kernel offers, because version numbers mislead: RHEL's 4.18 has nearly all of 5.x's BPF, and Ubuntu's `5.8.0-63-generic` has no BTF where `5.11.0-46-generic` has.

| What the kernel offers | What the loader does |
|---|---|
| BTF, ring buffer, task storage for BPF, iterators | loads the standard programs (`variant` `current`) |
| no task storage for BPF (before 5.11, RHEL 8) | loads the system call programs in a second form, which keeps its marks in hash maps (`variant` `older`) |
| no iterators over tasks with user memory (before 5.18) | reads command lines of running processes from `/proc` (`Snapshot` `lite`) |
| no fentry | UDP and the messages about logons through kprobes; without those too, no UDP events, and failed logons and accounts only while auditing is on (`ActionsNeedAuditing`) |
| programs that can be preempted (7.0 on) | switches preemption off inside the programs and attaches a second copy of those that run often, which covers for one that was skipped |
| no BTF or no ring buffer | with `--fallback`, the proc connector and `/proc`; otherwise exit code 11 or 12 |

By default a sensor that cannot run everything starts with what it can and says so in the journal and in every heartbeat: `ProgramsMissing`, `ModulesMissing`, and `ActionsMissing`, the list of `ActionType` values that cannot arrive from that host. `--strict` makes it refuse to start instead. Nothing is ever left out without being reported.

The loader also compares the arguments of the tracepoints with what the programs read, at every start; a kernel that passes something else loses that program with the reason, instead of the sensor reporting wrong values. `./bin/ye-kern --self-test` checks the loader's decisions, and `python3 -I ../exec-corpus/dev/bpf_floors.py` fails when a program starts to call something newer than the kernel it is promised for. To check a kernel you do not have at hand, copy its `/sys/kernel/btf/vmlinux` and run `sudo ./bin/ye-kern --check-btf FILE` (TROUBLESHOOTING.md, section 5), or boot it with `../exec-corpus/kernel-lab/run.py`.

## Which systemd

The sensor does not need systemd; the unit and `install.sh` do. systemd 247 or later takes the unit as shipped (Debian 11, Ubuntu 22.04, RHEL 9 and later). `install.sh` adds a drop-in for each thing an older one lacks:

| systemd | Drop-in | Why |
|---|---|---|
| 245 and older, as RHEL 8 (239) and Ubuntu 20.04 (245) build it | `10-as-root.conf` | it cannot give an account CAP_BPF and CAP_PERFMON. The service starts as root with CAP_SYS_ADMIN and CAP_AUDIT_READ, which both programs give up after loading. `sudo ./install.sh --as-root` chooses it anywhere |
| before 239, as on RHEL 7 (219) | `05-old-systemd.conf` | the unit's system call filter needs the group `@system-service`, which came with 239; and the installer makes the log directory itself |
| any, on a kernel without BPF for this | `20-fallback.conf` | `--fallback`, with CAP_NET_ADMIN and CAP_SYS_PTRACE for the proc connector and `/proc` |

These were run on the distributions named, with their own systemd ([results](../exec-corpus/results/v12/distributions.md)). On arm64 before Linux 6.4, Debian and Ubuntu get `10-as-root.conf` whatever their systemd: three programs are kprobes there, which these two leave to root. Details: TROUBLESHOOTING.md, "Older systemd".

## Containers

Meant for the host. In a container it needs the three capabilities, `bpf()` through the seccomp profile, and the host's PID namespace (`--pid=host`, `hostPID: true`) or the host's `/proc` mounted and `--procfs DIR`. Without either it runs, says so (`PidNamespace` `own`, `ProcLookups` `off` in the heartbeat) and looks nothing up, at the cost of names for processes that were already running. Logons and accounts are read where the messages enter the kernel, whatever the container's network. What the kernel says itself (`SecurityPolicyDenied` and the four after it in the table) arrives only in the host's network namespace (`--net=host`). `ContainerId` and `UnitName` come from the cgroup path. TROUBLESHOOTING.md, section 3. For a cluster: `../kubernetes/README.md`.

## Build

Needs clang with the BPF target, llvm-strip, libbpf and libelf development files, zlib, zstd, gcc, python3 and Go 1.22 or later. No Go modules are downloaded.

Linux, bash or fish (identical):
```bash
sudo apt-get install -y clang llvm libbpf-dev libelf-dev zlib1g-dev libzstd-dev gcc golang     # Debian, Ubuntu
sudo dnf install -y clang llvm libbpf-devel libbpf-static elfutils-libelf-devel zlib-devel gcc golang   # RHEL, Fedora
sudo pacman -S --needed clang llvm libbpf libelf zlib zstd gcc go                               # Arch, CachyOS
./build.sh
sudo ./bin/yelloweyed --doctor   # can this host run it? checks, loads, and tests one event per module
```

Package names for Arch are [ASSUMPTION: from the usual repository names; not tested]. On Arch-family systems static libbpf and libelf archives may be missing; `build.sh` then links `ye-kern` dynamically and says so.

`bin/` holds the binaries the tests in this kit were run against (x86_64, and arm64 in `bin/aarch64/`, both built on Ubuntu 24.04). `SHA256SUMS` and `BUILDINFO` identify them. Rebuild before using the sensor anywhere that matters. `./build.sh aarch64` cross-builds; its first lines name what that needs.

Build the daemon with `build.sh`, which sets `CGO_ENABLED=0`. A cgo build cannot drop its privileges on all threads and refuses to start, with a message that says so.

## Run

By hand, as root (it drops everything it does not need):
```bash
sudo ./bin/yelloweyed --out-dir /var/log/yelloweye --stdout
```

As a service, with a dedicated account and three capabilities:
```bash
sudo ./install.sh --dry-run     # check this host and say what would be done; changes nothing
sudo ./install.sh --enable      # /usr/local/libexec/yelloweye, user yelloweye, yelloweyed.service; checks that it came up
systemctl status yelloweyed
sudo /usr/local/libexec/yelloweye/yelloweyed --doctor   # tests the running service end to end
sudo ./install.sh --uninstall
```

The installer runs the doctor first and installs nothing if the sensor cannot run on the host (`--force` overrides). The unit does not restart the sensor for causes that trying again cannot change (exit codes 64 and 10 to 13). The service reads `/etc/yelloweye/yelloweyed.json`; check a change with `yelloweyed --config FILE --check-config` before you restart it. Every option is in `../README.md`, "Options".

## Exit codes

| Code | Meaning | The unit restarts it |
|---|---|---|
| 0 | stopped in order | not after `systemctl stop`; yes when something else sent the signal |
| 1 | a failure that may pass: out of descriptors or memory, an output directory that cannot be written, a loader that died | yes, every 5 s |
| 64 | a mistake in the arguments or the configuration file | no |
| 2, or ended by a signal | a crash: a panic in the daemon, or the watchdog's SIGABRT for a sensor that stopped answering | yes |
| 10 | not enough privilege to load BPF programs | no |
| 11 | the kernel has no BTF, and `--fallback` was not given | no |
| 12 | the kernel lacks something the sensor cannot do without (and no `--fallback`), or `--strict` and something is missing | no |
| 13 | the kernel's verifier rejected the process programs | no |

Codes 10 to 13 come from `ye-kern` and are passed on by the daemon, which also writes them into its last heartbeat (`Reason` `kern_exit`, `KernExitCode`, `KernError`). `--doctor` has its own: 0 ready, 3 warnings, 1 cannot run. `ye-kern --check` ends with 3 when the sensor would run degraded.

## Logging and diagnostics

The sensor logs to stderr. Under systemd that is the journal, and the lines carry its priorities (`journalctl -u yelloweyed -p warning`). At the default level: one line at start that says what is running, one at stop, and warnings.

- `SIGUSR1` prints the state once (counters, outputs, what is loaded). `SIGUSR2` switches debug logging on and off. Neither needs a restart: `sudo systemctl kill --kill-whom=main -s USR1 yelloweyed`.
- The log never holds anything a process did: no command lines, file names, addresses or user names, at any level.
- The log cannot stop the sensor. Lines pass through a bounded queue; a stderr that is not read costs log lines (counted, and reported when it moves again), a closed one is ignored. Events keep flowing in both cases.
- `ye-kern`'s own messages come through the daemon, so one stream has everything.
- No core files, and no reading of the sensor's memory by its own account: both programs hold command lines before secrets are removed, so they mark themselves not dumpable at start and the unit sets `LimitCORE=0`. Root can still attach.

## Stopping

SIGTERM, SIGINT and SIGHUP all stop the sensor in order, whichever of the two processes gets them: the loader takes its programs off, drains the ring buffer, the daemon writes what it has, a `SensorHeartbeat` with `Reason` `stop`, and closes its outputs. If syslog did not get everything, the last line on stderr says how much: `yelloweyed: stopped: N of M events were not delivered to syslog ...`. From Linux 6.0 on that takes one to three seconds: the kernel is slow to take the programs about io_uring off its functions. They go first, and everything else is reported until they are gone.

## Syslog output

Files are the output that must not lose events. Syslog is the convenient one, and it is kept from harming the first:

- The daemon never waits for the receiver. Messages go through a bounded queue to a separate writer; a receiver that stalls, restarts or hangs costs syslog messages and nothing else.
- The sensor starts when the receiver is not there, warns on stderr, counts what it could not send (`OutputErrors` in the heartbeat, `SensorDropped` with `Reason` `output`) and reconnects, pausing from 1 s up to 30 s between attempts.
- The count is exact for a full queue, a missing connection, failed writes and whatever is queued at shutdown. It is a lower bound for messages the kernel accepted and the receiver never read: a receiver that dies with unread messages, a TCP connection that breaks with data in flight.
- Over UDP a sender is told about a refused datagram only by the error on its next send, and often not at all. The sensor counts what it is told. Use `unixgram:` or `tcp:` when the sensor's own count matters.
- `SyslogReconnects` in the heartbeat counts broken connections. Above zero while `OutputErrors` is zero means messages may be missing without being counted.
- What the receiver really got is checked on the receiving side: `reportid-gaps.kql` through `LinuxSensorEventsSyslog`.
- The header is the traditional one (RFC 3164) on every transport. rsyslog 8.2312 and syslog-ng 4.3 read it correctly as installed; with the RFC 5424 header that kit v6 sent to network targets, a syslog-ng `network()` source without `flags(syslog-protocol)` filed every message under the program name `1`.
- Measured through real receivers (`../exec-corpus/telemetry/receivers.sh`, `../exec-corpus/results/v7/receivers.md`): over a unix socket and over TCP nothing was missing that the sensor had not counted; over UDP more than half of a 20,000-event burst never arrived and the sensor's count was 0.
- `/dev/log` on a systemd host is journald. It keeps a copy under its limit per service; rsyslog then gets the message from journald (Debian, Ubuntu: handed on without waiting, through a queue of 512 messages) or out of the journal (RHEL: what the journal kept, and at most 20,000 messages in 10 minutes by default). Each step can lose messages the sensor knows nothing of, and the doctor warns where the queue is the kernel's 10 (`--doctor --syslog unixgram:/dev/log`). For volume, give rsyslog a socket of its own or use `tcp:` to a local listener. TROUBLESHOOTING.md, section 6, has both set-ups and the numbers.

## Tests

| What | Command | Result in the sandbox |
|---|---|---|
| Unit tests | `cd daemon && go test .` | 147 tests pass, also with `-race` |
| Planted bugs, daemon | `python3 -I tools/mutation_check.py` | 283 of 283 caught |
| Fuzzing | `cd daemon && go test -run '^$' -fuzz '^FuzzRecord$' -fuzztime 60s` (also `FuzzAudit`, `FuzzAuditRules`, `FuzzConfig`, `FuzzDNS`, `FuzzGlob`, `FuzzHeartbeatFinding`, `FuzzHello`, `FuzzJSONString`, `FuzzKernelVersion`, `FuzzRedact`, `FuzzRelay`, `FuzzSyslogFit`) | no failure in 6.5 million executions, 40 s for each target and two minutes for the largest two |
| Loader decisions | `./bin/ye-kern --self-test` | 10,799 of 10,799: what runs on which kernel, with and without backports, on another architecture, with tracepoints that pass other arguments; the tables; the filter of names |
| Kernel floors of the programs | `python3 -I ../exec-corpus/dev/bpf_floors.py` and `--self-test` | all 61 programs call nothing newer than the kernel they are promised for; the self-test (5 of 5) proves the check can fail |
| System call numbers | `python3 -I ../exec-corpus/dev/syscall_tables.py KERNEL_SOURCE` | 308 rows in three tables, no difference from the kernel's own files |
| Tracepoint arguments, three statements compared | `python3 -I ../exec-corpus/dev/btf_tracepoints.py --sources .` | the programs, the loader and the tool agree on all seven |
| Distribution kernels | `python3 -I ../exec-corpus/kernel-lab/run.py` | 35 kernels, no failure (`../exec-corpus/results/v13/kernel-lab.md`) |
| Diagnostics and fallbacks | `sudo ../exec-corpus/sensor-security/sensor-diagnostics.sh` | 68 of 68: every start failure, every forced fallback, a closed and a stalled log, every signal, the doctor in each situation, a kit unpacked by another account, a PID namespace of its own, system-call filters that answer for the kernel |
| Planted bugs, loader and diagnostics | `sudo python3 -I ../exec-corpus/dev/diagnostics_mutations.py` | 63 of 63 caught |
| Installer logic | `sudo ../exec-corpus/dev/install_selftest.sh` | 50 of 50, against a stand-in `systemctl` and stand-ins for older systemd; `replace-auditd.sh` against stand-ins for auditd |
| Telemetry acceptance | `sudo ../exec-corpus/telemetry/run.sh` | 4,368 expectations, 0 failures, as installed; as a non-root account and with `--verify-entry` as well |
| Loss accounting | `sudo ../exec-corpus/telemetry/stress.sh` | 27 of 27 |
| Syslog outages | `sudo ../exec-corpus/telemetry/outage.sh` | 53 of 53: the files stay complete whatever the receiver does |
| Health queries | `sudo ../exec-corpus/telemetry/health.sh` | 63 checks: 60 pass, 0 fail, 2 blind by design, 1 informational |
| Hardening | `sudo ../exec-corpus/sensor-security/sensor-hardening.sh` | 18 of 18 |
| Lifecycle | `sudo ../exec-corpus/sensor-security/sensor-lifecycle.sh` | 6 of 6: 40 random starts and stops, a soak, and stops under `--verify-entry` |
| Unit and installer under a real systemd | `sudo ../exec-corpus/sensor-security/sensor-systemd.sh` | 46 of 46 under systemd 255 started for the test |
| Syslog through real receivers | `sudo ../exec-corpus/telemetry/receivers.sh` | 97 of 97 with rsyslog 8.2312 and syslog-ng 4.3 |

The raw output of all of these is in `../exec-corpus/results/v12/`, and of those run again for v13 in `../exec-corpus/results/v13/`, whose README says which. On a kernel that refuses the UDP programs, as the sandbox's does, the tests that are about something else switch UDP events, and some of them the logon module, off and say so.

Lab VMs only: the tests run as root and load BPF programs. The diagnostics, hardening, health, lifecycle and systemd tests refuse to run while another sensor is running on the host (`sudo systemctl stop yelloweyed` first); the others warn. Details and numbers are in `../REVIEW-V4.md` (cost, threat model, queries), `../REVIEW-V5.md` (the bug and security pass), `../REVIEW-V6.md` (fallbacks, diagnostics), `../REVIEW-V7.md` (systemd, containers, receivers) and `../REVIEW-V10.md` (kernels, two security reviews, new event types, configuration). The systemd test starts systemd in namespaces of its own and needs the systemd package installed, not systemd as the host's init.

## Known gaps on this hook level

The file, kernel and accept paths hook the syscall, not the kernel object. That is the most portable level and it has limits, all measured in the acceptance test:

- A file opened, created or deleted through io_uring is seen from Linux 6.0 on (arm64: 6.4) and on the current kernel of RHEL 9, by programs on the kernel's own functions for it (`ye_uring`, marker `ViaIoUring`). On older kernels it is not, and nowhere are extended attributes set that way. `IoUringCreated` says who has a ring.
- Delete, rename and mode events carry the path as the caller passed it. A symlinked directory, a symlink to the file or `link/../name` gives the wrong path, and a second thread can rewrite the string between the kernel's read and the sensor's.
- A second thread can replace a just-returned descriptor before the sensor looks at it. Creates confirmed by `O_CREAT|O_EXCL` are then reported as `object_mismatch`; other opens are missed without a trace. A program made for nothing else hid about a quarter of the files it created that way.
- A process under seccomp or a tracer can make a syscall return success without running it. By default such events are written and marked `SyscallFiltered`; with `--verify-entry` they are replaced by an attributed `syscall_skipped`. A call that was already under way in the millisecond the sensor started can be reported that way as well, because nobody saw how it began.
- UDP flows are reported when a datagram is sent, not when it arrives. Of the peers a server answers, eight for each port and window are reported, the rest counted (`UdpReplies`). DNS is read from UDP port 53 only.
- `FileModified` means that a file was opened for writing.
- Of the calls that fail, those the kernel refused (`EACCES`, `EPERM`) are reported, and every result of the calls named under `syscalls`. A file that is not there is no event.
- `accept`, `listen` and `bind` through io_uring are not seen; connections out are, because they are taken below the call.
- `FileRead` leaves `/proc`, `/sys` and the like out. The watch list is looked at before that.
- Only the first 4,095 bytes of argv are captured (`ArgvTruncated`, `ArgvBytes` say so).
- The rate limits (`--rate`, `--burst`) are per process. Many processes get one allowance each, and a process can use up its own before it acts: what is held back is counted and the process is named (`rate_limit_started`), but the events themselves are not written. Process events are never limited.

The fix for the first three is to hook the operation instead of the syscall (fentry or BPF LSM). Which kernels allow that differs a great deal more, so it is not in this version.

## Open defects

The defects v8 found and left open are fixed (`../REVIEW-V10.md`): the empty host name, `SecureBits`, `accept` through `socketcall`, the replaced descriptor of `fchmod`, and the relocation count of `--check-btf`. None is known to be open that is not listed as a gap above.

## What is not tested

These have not met the sensor: Kubernetes on more than one node or with SELinux; Azure Monitor Agent, neither reading the files nor behind the syslog daemon (its forwarding configuration was used, pointed at a listener); syslog over a real network; suspend and resume; lockdown `confidentiality`. arm64 ran in an emulator, not on hardware.

## Licensing note

The BPF program declares GPL, which the helpers it calls require. A static `ye-kern` contains libbpf, libelf (elfutils), zlib, zstd and glibc. The kit ships the full source and the build script. Before distributing binaries outside the firm, have the obligations checked, or link dynamically. [INFERENCE: not legal advice]

## Files

| Path | What it is |
|---|---|
| `bpf/yelloweye.bpf.c`, `bpf/ye_types.h`, `bpf/ye_abi.h` | kernel programs, the minimal CO-RE type declarations they need, and the wire format shared with the daemon |
| `kern/ye-kern.c`, `kern/audit.c`, `kern/procrung.c` | loader and ring-buffer reader, the audit messages, the fallback without BPF |
| `daemon/*.go` | the daemon; `abi_gen.go` is generated from `ye_abi.h` by `tools/gen_abi.py` |
| `daemon/redact_rules.json` | redaction rules, generated from `../sentinel/tools/redaction.py` |
| `daemon/config.go`, `daemon/filter.go`, `daemon/watch.go`, `daemon/shape.go`, `daemon/ecs.go` | the configuration file, filters and repeats, the watch list, the shape of the output, Elastic Common Schema |
| `daemon/files.go`, `daemon/ops.go`, `daemon/syscalls.go` | the events for files, those for rare system calls and refusals, the names of calls, errors and signals (`daemon/syscalls_gen.go`: from the kernel's tables) |
| `daemon/logon.go`, `daemon/policy.go`, `daemon/container.go` | logons and accounts; services, security modules, audit rules and firewall; container and unit names |
| `daemon/auditrules.go` | `--from-audit` |
| `daemon/log.go`, `daemon/diag.go`, `daemon/doctor.go` | the log channel, what runs and what is missing, the doctor |
| `tools/mutation_check.py` | plants bugs in the daemon and requires a test to fail |
| `yelloweyed.json`, `yelloweyed-example.json` | the default configuration, and one with every entry in use |
| `yelloweyed.service`, `install.sh` | hardened unit and installer |
| `replace-auditd.sh` | puts the sensor in the place of auditd, with a configuration made from its rules, and takes it back (`../README.md`, "Replacing auditd") |
| `yelloweyed-as-root.conf`, `yelloweyed-old-systemd.conf`, `yelloweyed-fallback.conf` | the drop-ins the installer adds where they are needed ("Which systemd") |
| `TROUBLESHOOTING.md` | symptom, cause and fix, from faults provoked on the test VM |
