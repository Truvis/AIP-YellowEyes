# Reference sensor (yelloweyed + ye-kern)

A small, complete implementation of the telemetry design in the research doc: kernel programs that record process, file, network and kernel events, and a daemon that writes them as Defender-shaped JSON Lines to files and, optionally, to syslog. It exists so the design can be tested end to end and so yelloweye has working code to compare against. It logs only; it never blocks anything.

Version `ref-0.5.0` with loader `ye-kern 0.3.2`, wire ABI 2. The kernel programs are unchanged since kit v4. Kit v8 changed no code at all: it added comments to every source file, and the rebuilt binaries differ from v7's in line numbers only (`../COMMENTING.md`, `bin/BUILDINFO`). Kit v9 renamed everything, `cmdwatchd` and `cw-kern` to `yelloweyed` and `ye-kern` among the rest, and changed no statement (`../REVIEW-V9.md`). In v7 the loader compares what each tracepoint passes with what the programs read and no longer mistakes a restrictive system-call filter for a kernel without BTF; the daemon knows when it is in a PID namespace of its own, writes the traditional syslog header on every transport, and keeps its memory to itself. Run on one kernel only: 6.18.44, x86_64. The programs were checked against the type information of 46 kernels from 5.8 to 7.0, cloud flavours included (see "Which kernels" and "What is not tested").

**When something does not work: `sudo ./bin/yelloweyed --doctor`, then `TROUBLESHOOTING.md`.**

## First look

The kit carries the binaries it was tested with, so a first look needs no build. Linux only, since the sensor runs nowhere else; bash and fish take the lines as written.

```bash
unzip yelloweye-v9.zip              # or clone the repository into a folder named yelloweye
cd yelloweye/sensor
sudo ./bin/yelloweyed --doctor      # can this host run it? checks, loads every program, tests one event per module
sudo ./install.sh --dry-run        # what installing would do; changes nothing
sudo ./install.sh --enable         # install as a service, start it, check that it came up
```

Unpacked like this the two programs belong to you, not to root. The doctor and the sensor run them all the same and say so in a line of their own; the installer copies them to `/usr/local/lib/yelloweye` as root. Until it has, whoever can act as your account can replace what `sudo` is about to run. For a sensor that stays on a host, unpack as root instead (`sudo unzip yelloweye-v9.zip -d /opt`); the runbook, `../DEPLOY-AND-TEST.md`, does that for the tests. The installer has run against a stand-in `systemctl` only ("What is not tested").

## How it is put together

| Part | Language | Runs as | Job |
|---|---|---|---|
| `ye-kern` | C, static, with the BPF object embedded | starts with CAP_BPF + CAP_PERFMON, then holds no capability | loads and attaches the programs, freezes the maps, copies ring-buffer records to its stdout as frames |
| `yelloweyed` | Go, standard library only | no capability, empty environment for the child | decodes frames, attributes events to processes, redacts secrets, writes JSON Lines and syslog, reports its own health |

The process that parses untrusted bytes (argv, file names) holds no privilege, and the process that touched the kernel does no parsing.

## Modules and events

Choose with `--modules` (default `process,file,network,kernel`). Health events are always on.

| Module | ActionType | Hook |
|---|---|---|
| process | ProcessCreated, ProcessExited | `sched_process_exec`, `sched_process_fork`, `sched_process_exit` (tp_btf); existing processes are read once at start with a task iterator |
| file | FileCreated (also hard links, symlinks, O_TMPFILE), FileDeleted, FileRenamed, FileModeChanged | `sys_exit` (tp_btf), successful calls only |
| network | ConnectionSuccess, ConnectionFailed, ListeningConnectionCreated, InboundConnectionAccepted | `inet_sock_set_state` (tp_btf) and `accept` at `sys_exit`; TCP only |
| kernel | MemfdCreated, ProcessTraced, CredentialsChanged, BpfProgramLoaded, KernelModuleLoaded | `sys_exit`, `module_load` |
| health | SensorHeartbeat, SensorDropped | the daemon |

Every event carries the acting process as `InitiatingProcess*` columns, a per-start sequence number (`ReportId`) and the start identifier (`SensorBootId`). Columns and types are in `../sentinel/table.json`; required fields per ActionType in `../sentinel/contract.json`.

`SensorDropped` reasons. Capacity: `ring_full`, `rate_limit`, `output`, `decode`, `recursion`, `no_owner`. Integrity: `unaccounted` (another process read the ring buffer), `selfcheck_failed`, `syscall_skipped`, `object_mismatch`. Notice: `rate_limit_started` (names the process). Queries for all of them are in `../sentinel/queries`.

## Which kernels

x86_64, with BTF (`/sys/kernel/btf/vmlinux`), Linux 5.8 or later. What runs depends on the kernel, and the sensor decides at start:

| Kernel | What runs |
|---|---|
| 5.18 and later | everything |
| 5.11 to 5.17 | everything; processes that were already running at start get their command lines from `/proc` (`Snapshot` `lite`) |
| 5.8 to 5.10 | the process module, the network module without accepted connections, of the kernel module only module loads. File events and the rest need task storage for BPF, which came with 5.11 |
| older than 5.8, or without BTF | nothing: the sensor ends with exit code 12 or 11 and says why |

By default a sensor that cannot run everything starts with what it can and says so in the journal and in every heartbeat: `ProgramsMissing`, `ModulesMissing`, and `ActionsMissing`, the list of `ActionType` values that cannot arrive from that host. `--strict` makes it refuse to start instead. Nothing is ever left out without being reported.

The floors above come from three places: the loader's rules (`./bin/ye-kern --self-test` checks them), the kernel functions each program calls, read from the compiled object and compared with the version each came in (`python3 -I ../exec-corpus/dev/bpf_floors.py`, a guard that fails when a program starts calling something newer than its floor), and relocation of the programs against the BTF of 46 real kernels, among them the Azure, AWS and GCP kernels of Ubuntu 22.04 and 24.04 (`../exec-corpus/results/v7/core-audit.md`). The loader also compares the arguments of the seven tracepoints with what the programs read, at every start; a kernel that passes something else loses that program with the reason, instead of the sensor reporting wrong values. Only 6.18 ran them. To check a kernel you do not have at hand, copy its `/sys/kernel/btf/vmlinux` and run `sudo ./bin/ye-kern --check-btf FILE` (TROUBLESHOOTING.md, section 5).

There is no fallback for kernels without BTF and none below 5.8, on purpose: `../REVIEW-V6.md`, section 3, has the reasons. On Ubuntu 20.04 that depends on the kernel build: its `5.8.0-63-generic` has no BTF, its `5.11.0-46-generic` has.

## Which systemd

The sensor does not need systemd; the unit and `install.sh` do. systemd 247 or later takes the unit as shipped (Debian 11, Ubuntu 22.04, RHEL 9 and later). Older ones differ in two ways. 245 and older, as RHEL 8 (239) and Ubuntu 20.04 (245) build it, cannot give an account CAP_BPF and CAP_PERFMON: `install.sh` sees that and installs the service to start as root with CAP_SYS_ADMIN, which both programs give up after loading (`yelloweyed-as-root.conf`; `sudo ./install.sh --as-root` chooses it anywhere). And up to 246 the system-call filter is smaller, which the unit and the loader allow for since kit v7. Staged under systemd 255; no older systemd ran it. Details: TROUBLESHOOTING.md, "Older systemd".

## Containers

Meant for the host. In a container it needs the two capabilities, `bpf()` through the seccomp profile, and the host's PID namespace (`--pid=host`, `hostPID: true`) or the host's `/proc` mounted and `--procfs DIR`. Without either it runs, says so (`PidNamespace` `own`, `ProcLookups` `off` in the heartbeat) and looks nothing up, at the cost of names for processes that were already running. TROUBLESHOOTING.md, section 3.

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

`bin/` in the kit holds the binaries the tests in this kit were run against (x86_64, built on Ubuntu 24.04). `bin/SHA256SUMS` and `bin/BUILDINFO` identify them. Rebuild before using the sensor anywhere that matters.

Build the daemon with `build.sh`, which sets `CGO_ENABLED=0`. A cgo build cannot drop its privileges on all threads and refuses to start, with a message that says so.

## Run

By hand, as root (it drops everything it does not need):
```bash
sudo ./bin/yelloweyed --out-dir /var/log/yelloweye --stdout
```

As a service, with a dedicated account and two capabilities:
```bash
sudo ./install.sh --dry-run     # check this host and say what would be done; changes nothing
sudo ./install.sh --enable      # /usr/local/lib/yelloweye, user yelloweye, yelloweyed.service; checks that it came up
systemctl status yelloweyed
sudo /usr/local/lib/yelloweye/yelloweyed --doctor   # tests the running service end to end
sudo ./install.sh --uninstall
```

The installer runs the doctor first and installs nothing if the sensor cannot run on the host (`--force` overrides). The unit does not restart the sensor for causes that trying again cannot change (exit codes 64 and 10 to 13). On a systemd that cannot give an account the two capabilities it installs the service to start as root and says so.

Options that matter:

| Option | Default | Meaning |
|---|---|---|
| `--modules` | all four | which modules to load |
| `--out-dir` | `/var/log/yelloweye` | hourly `events-YYYYMMDDHH.json`, mode 0640; `""` turns file output off |
| `--syslog` | off | `unixgram:/path`, `udp:host:514` or `tcp:host:514`; facility local0, tag `yelloweye`. See "Syslog output" for which path loses what |
| `--syslog-format` | bsd | the header on `udp:` and `tcp:` targets: `bsd` (RFC 3164, which rsyslog and syslog-ng read as installed) or `rfc5424` |
| `--syslog-max` | 8000 | largest message; longer events are shortened and counted (`SyslogShortened`) |
| `--syslog-queue` | 4096 | messages that may wait for a slow receiver (16 to 65,536); when it is full, new messages are dropped and counted. Memory used is at most this times `--syslog-max` |
| `--heartbeat` | 1m | SensorHeartbeat interval; a self-check runs after each one |
| `--rate`, `--burst` | 500, 2000 | file events per second and burst, per process; what is held back is counted |
| `--ring-mb` | 8 | ring buffer size |
| `--reserve-pct` | 25 | share of the ring that file events may not use, so a file flood cannot push out process events |
| `--verify-entry` | off | also hook syscall entry, so a result faked with seccomp or a tracer is reported instead of logged. Adds a second program to every syscall |
| `--redact` | on | remove secrets from command lines (rules in `daemon/redact_rules.json`) |
| `--hash` | off | SHA256 of executed files the daemon can read |
| `--keep-hours` | 0 | delete the sensor's own files after this many hours (AMA needs at least 48) |
| `--strict` | off | do not start unless every program asked for and the startup snapshot can run |
| `--procfs` | | where the host's `/proc` is mounted, for a sensor in a container without the host's PID namespace |
| `--log-level` | info | what goes to stderr (the journal): `error`, `warn`, `info`, `debug`. `--debug` is the last one plus libbpf's own output while loading |
| `--doctor` | | check this host, say what is in the way and how to fix it, exit. With `--json`, `--no-live` |

## Exit codes

| Code | Meaning | The unit restarts it |
|---|---|---|
| 0 | stopped in order | no (it was asked to stop) |
| 1 | a failure that may pass: out of descriptors or memory, an output directory that cannot be written, a loader that died | yes, every 5 s |
| 64 | a mistake in the arguments (until kit v6: 2) | no |
| 2, or ended by a signal | a crash: a panic in the daemon, or the watchdog's SIGABRT for a sensor that stopped answering | yes |
| 10 | not enough privilege to load BPF programs | no |
| 11 | the kernel has no BTF | no |
| 12 | the kernel lacks something the sensor cannot do without, or `--strict` and something is missing | no |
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

SIGTERM, SIGINT and SIGHUP all stop the sensor in order, whichever of the two processes gets them: the loader drains the ring buffer, the daemon writes what it has, a `SensorHeartbeat` with `Reason` `stop`, and closes its outputs. If syslog did not get everything, the last line on stderr says how much: `yelloweyed: stopped: N of M events were not delivered to syslog ...`.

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
| Unit tests | `cd daemon && go test .` | 71 tests pass, also with `-race` |
| Planted bugs, daemon | `python3 -I tools/mutation_check.py` | 132 of 132 caught |
| Fuzzing | `cd daemon && go test -run '^$' -fuzz '^FuzzRecord$' -fuzztime 60s` (also `FuzzJSONString`, `FuzzSyslogFit`, `FuzzRedact`, `FuzzHello`, `FuzzKernelVersion`, `FuzzRelay`, `FuzzHeartbeatFinding`) | no failure in 3.5 million executions over 8 targets |
| Loader decisions | `./bin/ye-kern --self-test` | 86 of 86: what runs on 5.8, 5.15, without module support, on another architecture, with tracepoints that pass other arguments |
| Kernel floors of the programs | `python3 -I ../exec-corpus/dev/bpf_floors.py` and `--self-test` | all 9 programs call nothing newer than the kernel they are promised for; the self-test (5 of 5) proves the check can fail |
| Tracepoint arguments, three statements compared | `python3 -I ../exec-corpus/dev/btf_tracepoints.py --sources .` | the programs, the loader and the tool agree on all seven |
| Diagnostics and fallbacks | `sudo ../exec-corpus/sensor-security/sensor-diagnostics.sh` | 68 of 68: every start failure, every forced fallback, a closed and a stalled log, every signal, the doctor in each situation, a kit unpacked by another account, a PID namespace of its own, system-call filters that answer for the kernel |
| Planted bugs, loader and diagnostics | `sudo python3 -I ../exec-corpus/dev/diagnostics_mutations.py` | 63 of 63 caught |
| Installer logic | `sudo ../exec-corpus/dev/install_selftest.sh` | 21 of 21, against a stand-in `systemctl` and stand-ins for older systemd |
| Telemetry acceptance | `sudo ../exec-corpus/telemetry/run.sh` | 4,168 expectations, 0 failures, in nine configurations: five full, four with programs forced out |
| Loss accounting | `sudo ../exec-corpus/telemetry/stress.sh` | 27 of 27 |
| Syslog outages | `sudo ../exec-corpus/telemetry/outage.sh` | 53 checks, 53 pass: the files stay complete whatever the receiver does |
| Health queries | `sudo ../exec-corpus/telemetry/health.sh` | 57 checks: 54 pass, 0 fail, 2 blind by design, 1 informational |
| Hardening | `sudo ../exec-corpus/sensor-security/sensor-hardening.sh` | 17 of 17 |
| Lifecycle | `sudo ../exec-corpus/sensor-security/sensor-lifecycle.sh` | 5 checks: 5 pass, 0 fail: 40 random starts and stops, then a soak |
| Unit and installer under a real systemd | `sudo ../exec-corpus/sensor-security/sensor-systemd.sh` | 46 of 46 under systemd 255 started for the test: install, notify and watchdog, capabilities, the filter, journald failing, restart rules, the older-systemd cases, the syslog roads, the life cycle |
| Syslog through real receivers | `sudo ../exec-corpus/telemetry/receivers.sh` | rsyslog 8.2312.0: 50 checks pass, 0 fail; syslog-ng 4.3.1: 45 pass, 0 fail; the rows of information are the UDP losses and the two runs that show a receiver's limit |

Kit v8 changed no code and ran these again on its rebuilt binaries; each passed as in the table. Not repeated: the fuzzing, the `-race` build, six of the nine telemetry configurations, 50 of the 63 planted bugs for the loader, and the syslog-ng half of the last row. The rsyslog run counted 48 checks and 7 rows of information, because one of two special events was lost over UDP this time (`../REVIEW-V8.md`, section 3). Kit v9, the rename, ran them again on its own build, and each passed as in the table once an expectation of the installer's self-test had been put right: it compares a directory listing with a fixed text, and `ye-kern` sorts before `yelloweyed` where `cmdwatchd` sorted before `cw-kern`. Not repeated: the fuzzing, the `-race` build, six of the nine telemetry configurations and 50 of the 63 planted bugs for the loader. The last row came out with 47 checks for syslog-ng, because over UDP both special events arrived this time and were judged (`../REVIEW-V9.md`, section 3).

Lab VMs only: the tests run as root and load BPF programs. The diagnostics, hardening, health, lifecycle and systemd tests refuse to run while another sensor is running on the host (`sudo systemctl stop yelloweyed` first); the others warn. Details and numbers are in `../REVIEW-V4.md` (cost, threat model, queries), `../REVIEW-V5.md` (the bug and security pass) `../REVIEW-V6.md` (fallbacks, diagnostics) and `../REVIEW-V7.md` (systemd, containers, receivers, and this pass's findings). The systemd test starts systemd in namespaces of its own and needs the systemd package installed, not systemd as the host's init.

## Known gaps on this hook level

The file, kernel and accept paths hook the syscall, not the kernel object. That is the most portable level and it has limits, all measured in the acceptance test:

- A file opened, created or deleted through io_uring is not seen.
- Delete, rename and mode events carry the path as the caller passed it. A symlinked directory, a symlink to the file or `link/../name` gives the wrong path, and a second thread can rewrite the string between the kernel's read and the sensor's.
- A second thread can replace a just-returned descriptor before the sensor looks at it. Creates confirmed by `O_CREAT|O_EXCL` are then reported as `object_mismatch`; other creates are missed without a trace.
- A process under seccomp or a tracer can make a syscall return success without running it. By default such events are written and marked `SyscallFiltered`; with `--verify-entry` they are replaced by an attributed `syscall_skipped`.
- A connection accepted through `socketcall`, the entry point 32-bit x86 code used for the socket calls before Linux 4.3, gives no `InboundConnectionAccepted`: the table of 32-bit calls has `accept4` and not `socketcall`. A 64-bit process can use it through `int 0x80`. Found and measured in kit v8, not in the acceptance test yet (`../REVIEW-V8.md`, 4.2).
- UDP is not covered. Only the first 4,095 bytes of argv are captured (`ArgvTruncated`, `ArgvBytes` say so). File content changes (FileModified) are not reported.
- The file-event rate limit (`--rate`, `--burst`) is per process. Many processes get one allowance each, and a process can use up its own before it acts: what is held back is counted and the process is named (`rate_limit_started`), but the events themselves are not written. Process, network and kernel events are never limited.

The fix for the first three is to hook the operation instead of the syscall (fentry or BPF LSM). That level could not be loaded in the sandbox, so it is not in this version.

## Open defects

Found while commenting the code for kit v8 and left as they are in that release, which changes comments only. Details, evidence and a suggested fix for each are in `../REVIEW-V8.md`, section 4.

- **A host name that is the empty string.** Every event is then written with `ReportId` 0 and without `DeviceName`, so the loss accounting by `ReportId` sees nothing. If the host has no `/etc/machine-id` either, the sensor ends with a Go panic (`index out of range [6] with length 6`) at its first heartbeat and systemd restarts it without end. Until it is fixed: give the host a name (`hostnamectl set-hostname NAME`).
- **`SecureBits=noroot-locked` in the unit** locks the kernel's noroot flag in the off position; it does not set it. Nothing is exposed by that, since the service is not root and cannot become root, but the line does less than it reads as.
- The smaller ones are listed in the same section: an `fchmod` whose descriptor is replaced before the call returns, the relocation count of `ye-kern --check-btf`, and what the tests and tools get wrong.

## What is not tested

Only kernel 6.18.44 on x86_64 ran the programs. Every fallback was exercised on that one kernel by forcing programs out (`--kern-args --test-fail=...`, `--snapshot-lite`); the loader's decisions for other kernels are checked by its self-test and by relocation against their BTF, which shows that the programs fit, not that the events arrive. Not exercised: any other kernel actually running the sensor (booting other kernels in an emulator was not possible in the test environment); RHEL, SUSE, Debian, Amazon and Arch kernels even for relocation (their packages could not be fetched); arm64 (the syscall programs read x86-64 registers; the installer refuses, the loader would run the process and network modules only); kernels before 5.19 with unprivileged BPF disabled; IPv6; module loading (`KernelModuleLoaded`); any systemd other than 255, and that one as PID 1 of namespaces, not of a machine; Docker and Kubernetes (a PID namespace made with `unshare` stood in); Azure Monitor Agent behind the syslog daemon (its forwarding configuration was used, pointed at a listener); syslog over a real network; suspend and resume; lockdown `confidentiality`; SELinux.

## Licensing note

The BPF program declares GPL, which the helpers it calls require. A static `ye-kern` contains libbpf, libelf (elfutils), zlib, zstd and glibc. The kit ships the full source and the build script. Before distributing binaries outside the firm, have the obligations checked, or link dynamically. [INFERENCE: not legal advice]

## Files

| Path | What it is |
|---|---|
| `bpf/yelloweye.bpf.c`, `bpf/ye_types.h`, `bpf/ye_abi.h` | kernel programs, the minimal CO-RE type declarations they need, and the wire format shared with the daemon |
| `kern/ye-kern.c` | loader and ring-buffer reader |
| `daemon/*.go` | the daemon; `abi_gen.go` is generated from `ye_abi.h` by `tools/gen_abi.py` |
| `daemon/redact_rules.json` | redaction rules, generated from `../sentinel/tools/redaction.py` |
| `daemon/log.go`, `daemon/diag.go`, `daemon/doctor.go` | the log channel, what runs and what is missing, the doctor |
| `tools/mutation_check.py` | plants bugs in the daemon and requires a test to fail |
| `yelloweyed.service`, `install.sh` | hardened unit and installer |
| `yelloweyed-as-root.conf` | drop-in the installer adds where systemd cannot give an account the two capabilities |
| `TROUBLESHOOTING.md` | symptom, cause and fix, from faults provoked on the test VM |
