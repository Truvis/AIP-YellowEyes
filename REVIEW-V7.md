# Yelloweye v7: Research, Testing, Bug Fixes, Security Concepts, Compatibility

TachTech Detection Engineering · Review · 24 November 2026

Scope: the reference sensor in `sensor/` (loader `ye-kern` 0.3.2, daemon `yelloweyed` ref-0.5.0), its unit and installer, the test tooling in `exec-corpus/` and the health queries in `sentinel/`. The kernel programs did not change: `yelloweye.bpf.o` is byte-identical to v4's. The brief was "more research, testing and bug fixing along with security concepts and compatibility".

Tags: [VERIFIED: source], [INFERENCE: basis], [ASSUMPTION: basis], [SPECULATION]. "Sandbox" as a source means a file in `exec-corpus/results/v7/`.

## Bottom line

1. **Kit v6 shipped a regression: a sensor that crashed or hung was not started again (finding 1).** v6 put exit status 2 on the unit's do-not-restart list, meaning "wrong arguments". The Go runtime also exits with 2 after a panic and when systemd's watchdog aborts it. So the two cases the restart rule exists for ended the service for good. v6 had never run under systemd; this pass ran the unit under a real systemd 255 and the watchdog row failed. Fixed: wrong arguments now exit with 64.
2. **On systemd 246 and older the service could not start at all (finding 2).** That is Ubuntu 20.04 (245) and RHEL 8 (239). Their systemd cannot give an account CAP_BPF and CAP_PERFMON, by name or by number, and up to 246 the system-call filter made the loader report a kernel without type information. Read from systemd's sources at eight releases and from Ubuntu's packages, staged under systemd 255, fixed in the installer, the unit and the loader. No older systemd ran here.
3. **In a container without the host's PID namespace, v6 gave wrong answers (finding 3).** The self-check and the doctor failed, and a process of the host could be reported under the name of a container process that had the same number. The sensor now knows where it runs, stops looking things up where the numbers do not match, and says so in every heartbeat.
4. **Syslog: two things the kit said were wrong, and the road through journald is now measured (findings 4 and 6).** The RFC 5424 header v6 sent to network targets made a stock syslog-ng file every event under the program name `1`. The advice to lift journald's limit with `LogRateLimitIntervalSec=0` does nothing. And what reaches rsyslog through `/dev/log` depends on the distribution: a queue of 512 messages on Debian and Ubuntu, a limit of 20,000 messages in 10 minutes on RHEL, neither of which tells the sensor what it dropped.
5. **Command lines could leave the sensor before their secrets were removed (finding 5).** Both programs could be read through `/proc/PID/mem` by their own account, and a crash wrote a core file with the unredacted values in it. Both are closed and tested against the v6 binaries.
6. **Compatibility rests on more evidence (section 3).** The programs were checked against the type information of 46 kernels from 5.8 to 7.0, 44 of them Ubuntu's kernel packages with their cloud flavours, with a new check the loader also makes at every start: that each tracepoint still passes the arguments the programs read by position. The sensor's syslog output went through a real rsyslog and a real syslog-ng. The unit ran under a real systemd.
7. **Security concepts (section 4).** One threat model for the whole sensor: scope, trust boundaries, and for each STRIDE class the control, the principle behind it, the framework reference and the test that fails without it. The accepted risks are listed as such.
8. **State of the final build.** Every suite passes: 4,168 acceptance expectations with 0 failures in nine configurations, 68 diagnostics checks, 46 checks under a real systemd, 95 through two real syslog receivers, 71 unit tests, 132 of 132 and 63 of 63 planted bugs caught, 3.5 million fuzz executions, no race or sanitizer report. The v6 binaries fail 15 rows of this kit's diagnostics test and 2 of its hardening test, which is the intent.
9. **One thing the environment did not let me do.** Booting other kernels in an emulator, to run the programs on more than one kernel, was refused by the environment's safety check. I did not work around it. So the largest gap of v6 is still open: one kernel, 6.18, ran the programs. Section 6 says what that leaves unproven and what would close it.
10. **Not proven.** One kernel, one systemd release, no RHEL, no SELinux, no Docker or Kubernetes, no Azure. The list is in section 6.

## 1. What was checked and how

| # | Area | How | Outcome |
|---|---|---|---|
| 1 | The unit and the installer under a real systemd | systemd 255 started as PID 1 of fresh namespaces on a copy-on-write view of the host (`sensor-security/sensor-systemd.sh`, 46 rows): install, notify and watchdog, capabilities, the system-call filter, journald failing four ways, the restart rules, the life cycle | findings 1, 7, 8 |
| 2 | Older systemd | the settings, the filter and the capability table of eight releases, read from systemd's sources; two Ubuntu packages opened; staged by taking calls out of the filter and by forcing the root drop-in | finding 2 |
| 3 | PID namespaces | sensor and doctor in a namespace made with `unshare`, with a host process and a namespace process sharing a number | finding 3 |
| 4 | Kernels | relocation, tracepoint arguments and helper floors against the type information of 44 Ubuntu kernel packages (generic, aws, azure, gcp, oracle, kvm, lowlatency), BTFHub's file for Ubuntu's 5.8, the test VM's own, and a control that must fail | findings 9, 10; section 3.1 |
| 5 | Receivers | rsyslog 8.2312 and syslog-ng 4.3.1, each transport, the forwarding configuration Azure Monitor Agent installs, pointed at a listener | findings 4, 11 |
| 6 | The road through journald | bursts of 60,000 events down each road under systemd 255; rsyslog stopped for two seconds; RHEL's rsyslog set-up staged | finding 6 |
| 7 | Process memory | the sensor's own account reading `/proc/PID/mem`; core files after a crash of each program | finding 5 |
| 8 | Binaries and their origin | hardening flags of both binaries, a position-independent build of the daemon tried, the toolchain's support status | finding 12; section 4.3 |
| 9 | Threat model | STRIDE over the trust boundaries, each control tied to a test | section 4 |
| 10 | New code | 71 unit tests under the race detector, 8 fuzz targets, the loader built with ASan and UBSan and driven through every failure path, `gcc -fanalyzer`, `clang --analyze` | section 5 |
| 11 | The tests themselves | 132 bugs planted in the daemon, 63 in the loader and the diagnostics paths, 35 in the query models, 24 kinds of damage to sensor output | every one caught |
| 12 | Regression | the whole v6 matrix again on the final build | section 5 |

## 2. Findings

Severity is my judgement for a host-telemetry sensor: High means events are lost or the sensor stops without anyone being told.

| # | Severity | Finding | In which kits | Fixed |
|---|---|---|---|---|
| 1 | High | A crashed or hung sensor is not restarted | v6 only (regression) | yes |
| 2 | High where it applies | The service cannot start under systemd 246 and older | up to v6 | yes; staged, not run on an old systemd |
| 3 | High in containers | Wrong process names, failed self-check and doctor in a PID namespace of its own | up to v6 | yes |
| 4 | Medium | The RFC 5424 header makes a stock syslog-ng lose the program name | up to v6 | yes |
| 5 | Medium | Unredacted command lines readable in memory and in core files | up to v6 | yes |
| 6 | Medium | The road through journald: wrong advice, and losses nobody had measured | up to v6 (the guides) | documented; the doctor warns |
| 7 | Low | The second of two state requests within three seconds is lost | v6 | yes |
| 8 | Low | After journald is stopped and started the sensor's log is gone and nothing says so | v6 | reported in the heartbeat |
| 9 | Guard | Tracepoint arguments were trusted by position | up to v6 | checked at every start |
| 10 | Info | Ubuntu 20.04's 5.8 kernel has no type information | | the doctor says so |
| 11 | Info | UDP loses most of a burst without a trace; rsyslog cuts at 8 KiB | | documented |
| 12 | Info | The Go toolchain the binaries were built with is out of support | every build, this one included | not here; rebuild |

### 2.1 A crashed or hung sensor was not restarted (High, regression in v6)

v6 gave every start failure its own exit code and told the unit not to retry the ones that cannot succeed: `RestartPreventExitStatus=2 10 11 12 13`, with 2 for wrong arguments. But 2 is also what the Go runtime exits with after an unrecovered panic and after SIGABRT, which is the signal systemd's watchdog sends to a service that stopped answering. Under systemd 255, with v6 installed as shipped, a daemon frozen with SIGSTOP was aborted by the watchdog and then stayed down: `failed/failed`, result `watchdog`, exit status 2, 0 restarts, and no sensor process 40 seconds later. [VERIFIED: sandbox, `restart-rule-before-fix.md`; on the final build, the watchdog rows of `sensor-systemd.md`]

Fix: a mistake in the arguments now exits with 64 in both programs, the unit lists `64 10 11 12 13`, and 2 means a crash and is restarted. The test freezes the daemon and then only the loader, kills each of them, and requires the service back each time; a start that cannot succeed (exit 12) must not be retried. Planted bugs for each rule.

This is what "no test under systemd" cost. v6 said so in its list of what was not verified; it did not say that the restart rules were among the things that list covered.

### 2.2 The service could not start under systemd 246 and older (High where it applies)

Two separate causes, both in the unit as shipped up to v6. [VERIFIED: systemd sources at the release tags, `systemd-versions.md`; Ubuntu packages 245.4-4ubuntu3.24 and 249.11-0ubuntu3.23]

- *Capabilities.* The unit runs the sensor as an account with `AmbientCapabilities=CAP_BPF CAP_PERFMON`. systemd knows those names from 246 on. 239 and 245 know them only if the kernel headers they were built with did, and Ubuntu 20.04's package does not: its capability table ends at `cap_audit_read`. v6's troubleshooting guide suggested the numbers 38 and 39 instead; 239 and 245 refuse a number above the last name they know. So there was no way to start the unit as shipped.
- *The system-call filter.* `@system-service` has no `faccessat2` before 247 (and 239 also lacks `pidfd_open`, `pidfd_send_signal` and `rseq`). The unit answered a filtered call with EPERM. The C library inside `ye-kern` uses `faccessat2` to look for the kernel's type information and takes EPERM as the answer, so the loader ended with exit code 11, "the kernel has no BTF", on a kernel that has it.

Fix, in three places. `install.sh` looks at the systemd it finds and, where the two capabilities cannot be granted, installs a drop-in that starts the service as root with CAP_SYS_ADMIN as its only capability (`yelloweyed-as-root.conf`; `--as-root` forces it). Both programs still give up every capability after loading. The unit answers filtered calls with ENOSYS, which is what a C library expects from an older kernel. And `ye-kern` falls back to the older call by itself when the newer one is refused.

Evidence: the three filter rounds and the root drop-in under systemd 255 (`sensor-systemd.md`, the rows on older systemd); the same without systemd, by answering the calls with EPERM through a small seccomp wrapper (`diagnostics.md`, the rows on system-call filters); the v6 binaries through those rows end with exit 11 (`syscall-filter-before-fix.md`); the installer's detection against stand-ins for systemd 245 with and without the names (`install-selftest.md`). **No systemd older than 255 ran here**, so this is a fix by reading and staging.

### 2.3 A PID namespace of its own (High in containers)

Process ids in events are the kernel's: what the host sees. A sensor started in a PID namespace of its own (a container without `--pid=host`) has another number for itself and a `/proc` that numbers other processes. v6 compared event ids with its own `getpid()` and looked names up in that `/proc`. Measured with the v6 binaries: the doctor's network test failed and the installer refused the host; the daemon's self-check failed every time; and a host process was reported with the name of a namespace process that had the same number. The startup snapshot covered only the namespace, because the kernel shows a task iterator only the tasks of its opener's namespace. [VERIFIED: sandbox, `pid-namespace-before-fix.md`] A failed self-check is what `sensor-integrity.kql` reports as possible tampering, so every such host would have been a standing false positive of that rule. [INFERENCE: the query selects `selfcheck_failed`; no workspace was involved]

Fix: the daemon reads which namespace it is in, confirms it with the first event it causes itself, and reports `PidNamespace` (`host`, `own`, `unknown`) and `ProcLookups` (`on`, `off`) in every heartbeat. In a namespace of its own it looks nothing up unless the host's `/proc` is mounted and named with `--procfs`, and the first self-check verifies that mount against the kernel's number for the sensor. The doctor learns its kernel id from its own process event, passes its tests by that, and warns with both ways out. `sensor-health.kql` flags such hosts. Seven unit tests, seven diagnostics rows, a health scenario, and the systemd test, whose guest is such a namespace.

What stays: processes that were running before the sensor started have no name until they start a program, unless `--procfs` is given. Tested with `unshare`, **not with Docker or Kubernetes**.

### 2.4 The syslog header (Medium)

Up to v6 the sensor sent RFC 5424 to `udp:` and `tcp:` targets. rsyslog reads that as installed. A syslog-ng `network()` source reads it only with `flags(syslog-protocol)`; without the flag it took the version digit for the program name. Of 20,456 events a query for the program `yelloweye` found 0, and what went on to the agent's port carried the program name `1` with the rest of the header in front of the JSON. [VERIFIED: sandbox, `receivers-syslog-ng-before-fix.md`] The kit's own parser function selects `ProcessName == "yelloweye"` and parses the message as JSON, so in a workspace it would have returned nothing for such a host. [INFERENCE: `sentinel/functions/LinuxSensorEventsSyslog.kql`, and the Syslog table taking its `ProcessName` from that field, https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-syslog; the agent was not run]

Fix: the traditional header (RFC 3164) on every transport, with the host name on network targets; `--syslog-format rfc5424` for receivers set up for the other. Both receivers now take every message apart as meant, over a unix socket, UDP and TCP (`receivers.md`, `receivers-syslog-ng.md`).

### 2.5 Command lines in memory and in core files (Medium)

The sensor removes secrets from command lines before it writes them. Until then they are in its memory as the kernel delivered them. Both programs dropped their capabilities after loading, which left them as ordinary processes of the account `yelloweye`, readable by that account. Measured on the v6 binaries with a marked secret on a command line: the account read 39,432 KiB of the daemon's memory and found the secret 14 times, and 1,616 KiB of the loader's with 4; a crash of the loader left a core file of 1,700 KiB with the secret 4 times, a crash of the daemon one of 39,592 KiB with 16. Meanwhile the event file had the value removed. [VERIFIED: sandbox, `memory-before-fix.md`]

Who could use that: anything running as the sensor's account, which should be nothing else, and anyone who gets hold of a core file. The second is the practical one: core files are collected, copied and attached to tickets.

Fix: both programs mark themselves not dumpable when they start (`prctl(PR_SET_DUMPABLE, 0)`), which makes `/proc/PID/mem` root's and suppresses core files [VERIFIED: https://man7.org/linux/man-pages/man2/PR_SET_DUMPABLE.2const.html], and the unit sets `LimitCORE=0` as a second lock. Root can still read the memory; root can also read every process the sensor watches.

### 2.6 The road through journald (Medium, mostly documentation)

`--syslog unixgram:/dev/log` is the obvious target and, on a host with systemd, it is journald. Three things were wrong or unknown. [VERIFIED: sandbox, `sensor-systemd.md`, the syslog rows, unless tagged otherwise]

- *The advice was wrong.* v6 said `LogRateLimitIntervalSec=0` in the unit lifts journald's limit per service. It does not: journald kept 27,499 of 60,086 events of a burst with the unit as shipped and 27,499 of 60,091 with that setting. systemd 255 reads a 0 there as "not set" [VERIFIED: https://raw.githubusercontent.com/systemd/systemd/v255/src/core/unit.c, `unit_export_log_ratelimit_interval`]. A very large `LogRateLimitBurst=` does lift it.
- *Debian and Ubuntu: a queue nobody mentions.* journald hands each message on to rsyslog without waiting. What waits for a busy rsyslog is limited by `net.unix.max_dgram_qlen`: 10 in the kernel, raised to 512 by systemd when it boots a host. Shown by stopping rsyslog for two seconds: all 359 events of a run in which 300 arrived meanwhile were delivered afterwards; of the 1,256 of a run with 1,200, 553 were, and journald's own count of what it could not forward was 703, exactly the difference. With the burst: 57,790 of 60,086 events reached rsyslog's file, and the journal kept 27,499 (the loss on the way to rsyslog varies with timing: 482, 1,927 and 2,296 in three runs). Where the value is still 10, which is every new network namespace that systemd may not write to, the same burst lost 13,055 of 60,083 and a quiet run lost 10 of 56 events once in about eight runs.
- *RHEL: another road with its own limit.* There rsyslog reads the journal (`imjournal`). Staged with RHEL's two module lines on Ubuntu's rsyslog: of 62,998 events, the journal kept 22,499 and rsyslog filed 19,987, with `imjournal from <vm:yelloweye>: begin to drop messages due to rate-limiting` in its log; with journald's limit lifted in the unit and `Ratelimit.Interval="0"` for imjournal, all 64,811 arrived. That road also feeds back: rsyslog saves its place in the journal after every 10 messages by writing a file, the sensor records that as file events of `rsyslogd`, and those are messages again. In the last run 4,719 of 64,811 events were of that kind (7 percent on top), held there by the sensor's limit per process. With one more line in the same configuration, a socket of the sensor's own, all 60,082 of 60,082 events arrived and rsyslog caused 0.

In every one of these runs the sensor's own count of what it could not hand over was 0, and its event file was complete. The losses are behind the sensor.

What changed: the guides say which road loses what and give the two that lost nothing here (a socket rsyslog reads itself, TCP on the loopback address); the unit's comment is corrected; `yelloweyed --doctor --syslog unixgram:/dev/log` says the socket is journald's and warns where the queue is shorter than 512. The sensor itself needed no change: it cannot see these losses, and `reportid-gaps.kql` on the receiving side can.

### 2.7 Two state requests within three seconds (Low)

`SIGUSR1` asks for a state dump; the daemon asks the loader for its part and waits up to three seconds. A second request inside that window was taken by the first request's watcher: one dump was lost and a false warning about a silent loader was logged. Requests are numbered now. Unit test, diagnostics row, planted bugs.

### 2.8 The sensor's own log after journald was stopped (Low)

A restart or a crash of journald keeps the sensor's connection to it (systemd holds it). Stopping journald for good and starting it again does not: the sensor's log lines go nowhere until the service restarts. The sensor kept running and writing events through all four cases. What was missing is a sign: the heartbeat now has `LogBroken` and `LogLinesDropped`, and `sensor-health.kql` reports it. [VERIFIED: sandbox, `sensor-systemd.md`, the journald rows]

### 2.9 Tracepoint arguments (Guard)

The process, network and module programs read tracepoint arguments by position. Relocation, which v6's audit relied on, checks the fields of structures. It does not notice a tracepoint whose arguments changed order or type; the program would load and read the wrong thing. No kernel examined does that (46 kernels with these tracepoints: all pass what the programs read; from 6.17 `sched_process_exit` passes one more argument after the one that is read), but nothing would have said so if one did. The loader now compares, at every start and in `--check-btf`, each tracepoint's arguments with what the programs read, leaves a program out when they differ, and says which. `dev/btf_tracepoints.py` is an independent reader of the same data, used as the second opinion and to build kernels that do not exist for the test.

### 2.10 Ubuntu 20.04's 5.8 kernel (Info)

`5.8.0-63-generic`, a hardware-enablement kernel of Ubuntu 20.04, has no `.BTF` section; `5.11.0-46-generic` has one. [VERIFIED: sandbox, the kernel packages from archive.ubuntu.com; in line with https://github.com/aquasecurity/tracee/discussions/713] On such a host the sensor ends with exit code 11 and the doctor says why. The programs would fit: against the type information BTFHub publishes for that kernel the loader's verdict is `degraded`, with process and network events and module loads and without the events that come from system calls, as the floors predict. Using type information from a file is not built (section 3.5).

### 2.11 UDP, and message size (Info)

Over UDP on the loopback address 12,078 of 20,455 events never reached rsyslog and 12,842 of 20,455 never reached syslog-ng, and the sensor's count stayed 0: nobody tells a UDP sender. rsyslog cuts a message at 8 KiB by default; the sensor stays under 8,000 bytes unless `--syslog-max` is raised, and then one message arrived cut. Both are in the guides now.

### 2.12 The toolchain (Info)

The shipped binaries are built with go1.24.7. Go supports a release until two newer ones exist; 1.26 and 1.27 are out, and 1.24's last patch release was 1.24.13 [VERIFIED: https://go.dev/doc/devel/release]. The daemon uses the standard library only and reads no network input (it sends syslog and reads the loader's pipe), so the exposure is small [INFERENCE: from what the code imports and reads], but it is a build with known-unpatched library code. The sandbox has no newer Go and I do not download toolchains. **Rebuild with a supported Go before this goes anywhere that matters** (`sensor/build.sh`); the checksums will then differ from `SHA256SUMS`, which the installer reports as a local build.

### 2.13 Defects in this pass's own code and tests, caught before release

- *The test guest was not a real host in one more way than the test said.* Its network namespace had the kernel's queue length of 10, not the 512 systemd sets. One row failed once in about eight runs (10 of 56 events of a quiet run missing in rsyslog's file), and the burst rows overstated what a host booted by systemd loses many times over. Chasing the flaky row is how the queue in finding 6 was found. The guest now gets 512 and a row checks it.
- *The first version of the namespace fix corrected a wrong assumption too late:* only when a self-check round timed out. For those five seconds lookups went to a `/proc` that numbers other processes. Now at the first event the sensor causes.
- *A planted bug that did not compile* was counted as caught by an early version of the runner. The runners now fail a case that does not build.
- *A planted bug had gone stale.* The signal code it changes was rewritten for finding 7 and the entry was not. The runner reports an entry that no longer applies as a failure, which is how the last full run found it (62 of 63). Rewritten for the new code, it is caught by three rows, and all 63 entries of the list as shipped apply and are caught (`fault-injection.txt`).
- *The receivers test:* its listener mixed the lines of several connections; its scorer expected the wrong behaviour for a 100,000-byte argument; its UDP exemption did not match the run names. All three would have produced false failures, not false passes. And over UDP the scorer left out two checks without a word whenever the two specially shaped events were among those lost, so the number of rows changed between runs; it says so in a row of information now.
- *The memory test put its own marker on a command line of the test,* so the marker was in the event file for a reason that had nothing to do with the sensor. It goes through the environment now.
- *The journal counter of the systemd test* read fields longer than 4,096 bytes as missing (`journalctl -o json` prints them as null without `--all`).

## 3. Compatibility

### 3.1 Kernels

Nothing here ran a kernel. Each row is the loader's verdict (`ye-kern --check-btf`) on a kernel's type information: libbpf's own relocation of every program, the tracepoint comparison of 2.9, and the feature rules. [VERIFIED: sandbox, `core-audit.md`]

Of 44 Ubuntu kernel packages from 5.11 to 7.0 (generic, aws, azure, gcp, oracle, kvm, lowlatency; Ubuntu 20.04 hardware-enablement, 22.04 and 24.04 and their later kernels), all 44 give `ready` with 0 unresolved lookups: 35 with the full startup snapshot and 9 with the short one (5.11 to 5.17, which fall back to `/proc` without loss). Two controls behave as the rules say: the type information BTFHub publishes for Ubuntu's 5.8 gives `degraded` (process and network events and module loads, without the events that come from system calls), and Oracle's UEK 5.4 gives `cannot_run`. The test VM's own 6.18 is `ready`. The full table, one row per kernel, is `core-audit.md`.

What the programs read from each tracepoint, and what the kernels pass:

| Tracepoint | The programs read | The kernel passes | Argument names in the kernel | Kernels | Verdict |
|---|---|---|---|---:|---|
| `sched_process_exec` | `(struct task_struct *, int, struct linux_binprm *)` | `(struct task_struct *, int, struct linux_binprm *)` | p, old_pid, bprm | 46 | ok |
| `sched_process_exec` | `(struct task_struct *, int, struct linux_binprm *)` | `absent` | p, old_pid, bprm | 1 | absent |
| `sched_process_fork` | `(struct task_struct *, struct task_struct *)` | `(struct task_struct *, struct task_struct *)` | parent, child | 46 | ok |
| `sched_process_fork` | `(struct task_struct *, struct task_struct *)` | `absent` | parent, child | 1 | absent |
| `sched_process_exit` | `(struct task_struct *)` | `(struct task_struct *)` | not recorded | 36 | ok |
| `sched_process_exit` | `(struct task_struct *)` | `(struct task_struct *, bool)` | p, group_dead | 10 | ok+1 |
| `sched_process_exit` | `(struct task_struct *)` | `absent` | not recorded | 1 | absent |
| `sys_enter` | `(struct pt_regs *, long)` | `(struct pt_regs *, long)` | regs, id | 46 | ok |
| `sys_enter` | `(struct pt_regs *, long)` | `absent` | regs, id | 1 | absent |
| `sys_exit` | `(struct pt_regs *, long)` | `(struct pt_regs *, long)` | regs, ret | 46 | ok |
| `sys_exit` | `(struct pt_regs *, long)` | `absent` | regs, ret | 1 | absent |
| `inet_sock_set_state` | `(struct sock *, int, int)` | `(struct sock *, int, int)` | sk, oldstate, newstate | 46 | ok |
| `inet_sock_set_state` | `(struct sock *, int, int)` | `absent` | sk, oldstate, newstate | 1 | absent |
| `module_load` | `(struct module *)` | `(struct module *)` | mod | 45 | ok |
| `module_load` | `(struct module *)` | `absent` | mod | 1 | absent |
| `module_load` | `(struct module *)` | `absent` | not recorded | 1 | absent |

`absent` is the control (Oracle's UEK 5.4, whose file has no typed tracepoints) and, for `module_load`, the test VM, whose kernel has no module support. `ok+1` is one more argument after the ones that are read.

Which kernel each program needs, read from the compiled object (the helpers it calls, through its subroutines) and held against what the sensor promises. `dev/bpf_floors.py` fails when a program calls something newer than its promise; it is part of the kit's self-tests. [VERIFIED: sandbox, `program-floors.md`; versions from https://raw.githubusercontent.com/iovisor/bcc/master/docs/kernel-versions.md]

| Program | Kind | Kernel functions it calls (newest first) | Needs | Promised from |
|---|---|---|---|---|
| `ye_exec` | tracepoint with typed arguments | ktime_get_boot_ns (5.8), ringbuf_output (5.8), ringbuf_query (5.8), probe_read_user (5.5), probe_read_kernel (5.5), probe_read_kernel_str (5.5), map_lookup_elem (3.19) | 5.8 | 5.8 |
| `ye_exit` | tracepoint with typed arguments | ktime_get_boot_ns (5.8), ringbuf_output (5.8), ringbuf_query (5.8), probe_read_kernel (5.5), map_lookup_elem (3.19) | 5.8 | 5.8 |
| `ye_fork` | tracepoint with typed arguments | ktime_get_boot_ns (5.8), ringbuf_output (5.8), ringbuf_query (5.8), probe_read_kernel (5.5), map_lookup_elem (3.19) | 5.8 | 5.8 |
| `ye_kmod` | tracepoint with typed arguments | ktime_get_boot_ns (5.8), ringbuf_output (5.8), ringbuf_query (5.8), probe_read_kernel (5.5), probe_read_kernel_str (5.5), get_current_task (4.8), map_lookup_elem (3.19) | 5.8 | 5.8 |
| `ye_snap` | sleepable iterator | copy_from_user_task (5.18), ktime_get_boot_ns (5.8), ringbuf_output (5.8), ringbuf_query (5.8), probe_read_kernel (5.5), probe_read_kernel_str (5.5), map_lookup_elem (3.19) | 5.18 | 5.18 |
| `ye_snap_lite` | iterator | ktime_get_boot_ns (5.8), ringbuf_output (5.8), ringbuf_query (5.8), probe_read_kernel (5.5), probe_read_kernel_str (5.5), map_lookup_elem (3.19) | 5.8 | 5.8 |
| `ye_sys_enter` | tracepoint with typed arguments | task_storage_get (5.11), get_current_task_btf (5.11), map_lookup_elem (3.19) | 5.11 | 5.11 |
| `ye_sys_exit` | tracepoint with typed arguments | task_storage_get (5.11), get_current_task_btf (5.11), ktime_get_boot_ns (5.8), ringbuf_output (5.8), ringbuf_query (5.8), probe_read_kernel (5.5), probe_read_user_str (5.5), probe_read_kernel_str (5.5), get_current_task (4.8), ktime_get_ns (4.1), map_lookup_elem (3.19), map_update_elem (3.19) | 5.11 | 5.11 |
| `ye_tcp_state` | tracepoint with typed arguments | ktime_get_boot_ns (5.8), ringbuf_output (5.8), ringbuf_query (5.8), probe_read_kernel (5.5), get_current_task (4.8), map_lookup_elem (3.19), map_update_elem (3.19), map_delete_elem (3.19) | 5.8 | 5.8 |


The loader does not look at the kernel's version number. It decides by what the type information and the kernel offer, so a distribution kernel with backports is judged by what it has.

### 3.2 systemd

| systemd | Found on | Settings of the unit it does not know (ignored, with a line in the log) | The sensor's system calls outside `@system-service bpf` | CAP_BPF and CAP_PERFMON by name | By number (38, 39) |
|---|---|---|---|---|---|
| 239 | RHEL 8 and its rebuilds | `ProtectKernelLogs`, `ProtectClock`, `ProtectHostname`, `ProtectProc`, `RestrictSUIDSGID` | `faccessat2`, `pidfd_open`, `pidfd_send_signal`, `rseq` | only if the kernel headers it was built with had them | only numbers of capabilities it has a name for |
| 245 | Ubuntu 20.04 | `ProtectProc` | `faccessat2` | only if the kernel headers it was built with had them | only numbers of capabilities it has a name for |
| 246 | - | not checked | `faccessat2` | yes: it defines them itself | any number below 64 |
| 247 | Debian 11 | none | none | yes: it defines them itself | any number below 64 |
| 249 | Ubuntu 22.04 | none | none | yes: it defines them itself | any number below 64 |
| 250 | - | none | none | yes: it defines them itself | any number below 64 |
| 252 | RHEL 9, Debian 12, Amazon Linux 2023 | none | none | yes: it defines them itself | any number below 64 |
| 255 | Ubuntu 24.04 (the test VM) | none | none | yes: it defines them itself | any number up to the limit |


[VERIFIED: systemd sources at each tag; the two Ubuntu packages. The "found on" column is from memory.] The installer decides by looking at the systemd it finds, not by a version table: below 246 it checks whether the library has the capability names.

### 3.3 Containers

The sensor is meant for the host. In a container it works when the container shares the host's PID namespace; without that it now says so and stays correct with less (2.3). The capabilities, the seccomp profile and the mounts such a container needs are the operator's to grant, and no container runtime was run here.

### 3.4 Syslog receivers and roads

| Receiver | Transport | Messages | Header read as meant | Arrived | Forwarded unchanged with the agent's configuration |
|---|---|---|---|---|---|
| rsyslog 8.2312.0 | unixgram | 20,457 | all | 20,457 | 20,457 |
| rsyslog 8.2312.0 | udp | 20,455 | all | 8,377 (12,078 lost, nobody told) | 8,377 |
| rsyslog 8.2312.0 | tcp | 20,459 | all | 20,459 | 20,459 |
| syslog-ng 4.3.1 | unixgram | 20,455 | all | 20,455 | 20,455 |
| syslog-ng 4.3.1 | udp | 20,455 | all | 7,613 (12,842 lost, nobody told) | 7,613 |
| syslog-ng 4.3.1 | tcp | 20,457 | all | 20,457 | 20,457 |

Each run: 200 programs, 11 with arguments that are awkward for a syslog pipeline, a 100,000-byte argument, an event larger than a message may be, and a burst of 20,000 new files. The same object arrived as is in the event file in every message compared. With `--syslog-format rfc5424` both receivers pass as well, syslog-ng with `flags(syslog-protocol)`; with `--syslog-max 16000`, rsyslog cut 1 message. [VERIFIED: sandbox, `receivers.md`, `receivers-syslog-ng.md`]

The road through `/dev/log` under systemd, same burst each time, the sensor's file complete each time:

| Road | Events | Kept in the journal | In rsyslog's file | Lost on the way | Who says so |
|---|---|---|---|---|---|
| `unixgram:/dev/log`, journald handing on to rsyslog (Debian, Ubuntu), queue of 512 | 60,086 | 27,499 | 57,790 | 2,296 | journald's log |
| the same where the queue is the kernel's 10 | 60,083 | 27,461 | 47,028 | 13,055 | journald's log |
| `unixgram:/dev/log`, rsyslog reading the journal (RHEL's set-up, staged) | 62,998 | 22,499 | 19,987 | 43,011 | journald's and rsyslog's logs |
| the same with both limits lifted | 64,811 | 64,811 | 64,811 | 0 | |
| RHEL's set-up with a socket of the sensor's own added | 60,082 | not used | 60,082 | 0 | the sensor would count it |
| `unixgram:` to a socket rsyslog reads itself | 60,080 | not used | 60,080 | 0 | the sensor would count it |
| `tcp:127.0.0.1` to rsyslog | 60,084 | not used | 60,084 | 0 | the sensor would count it |

The second row is from a run of the same test before its guest had the queue of a real host (`sensor-systemd-queue-of-10.md`); the others are from `sensor-systemd.md`. The first row depends on timing: three runs of this test lost 482, 1,927 and 2,296.

### 3.5 What was not built, and why

- **Running the programs on other kernels.** Refused by the environment (section 6). The audit above is the substitute, and it cannot see a verifier that rejects a program or a tracepoint that fires at another moment.
- **Type information from a file**, for kernels without their own (Ubuntu 20.04's 5.8, RHEL 7). libbpf can take it; the loader would need an option, a place to keep the file and a test on such a kernel.
- **A second set of syscall programs for 5.8 to 5.10**, as in v6: still the thing to build if the fleet has 5.10 kernels.
- **A filter for the sensor's own surroundings.** rsyslog saving its place in the journal (2.6) and similar housekeeping are recorded like anything else. The per-process limit caps them; excluding them is a policy decision for the query or the collection rule, not something the sensor should guess.
- **arm64.**

## 4. Security concepts

### 4.1 Scope and trust boundaries

In scope: the two programs of the sensor, the kernel programs and maps, the unit and the installer, the event files, the syslog transport as far as the first receiver, and the health queries that judge the sensor. Out of scope: Azure Monitor Agent, the workspace, and the kernel itself.

Trust boundaries, as in v4 and unchanged: (1) unprivileged processes on the host are hostile and must not be able to stop, blind, forge or read the sensor; (2) root on the host can always do all four, so for root the goal is that it shows downstream; (3) whatever reads the sensor's output (the journal, a receiver, a collector) may stall, die or lie, and must not be able to stop the sensor; (4) the kit's files are data until root runs them, so who can write them matters.

The assets, in order: the completeness of the event stream, its truthfulness, the secrets that pass through the sensor on command lines, and the host's stability.

### 4.2 Threats, controls, and the test behind each

STRIDE, because the questions are about a data flow with clear trust boundaries; an attack tree would add depth on one branch and lose the overview. Framework references: NIST CSF 2.0 subcategories [VERIFIED: https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf, appendix A], CIS Controls v8 safeguards [VERIFIED: https://cas.docs.cisecurity.org/en/latest/source/Controls8/ and the CIS Controls Navigator], MITRE D3FEND techniques [VERIFIED: https://d3fend.mitre.org, the technique pages]. "New" marks what this pass added.

| STRIDE | Threat | Control and principle | Framework | Test that fails without it |
|---|---|---|---|---|
| Spoofing | A process claims to be another: a name set after exec, a descriptor swapped after the call, a ptrace target given as a number of its own namespace | The kernel's own objects are read, not the caller's arguments; a mismatch is reported (complete mediation) | DE.CM-09; D3-SCA, D3-PSA | `sensor-security/` TOCTOU and spoofing tests (v3, v4) |
| Spoofing | A process id means another process where the sensor looks it up (**new**, finding 3) | The sensor establishes which namespace it is in and looks nothing up where numbers do not match (fail-secure: no name is better than a wrong one) | DE.CM-09 | `diagnostics.md`, the PID-namespace rows; `pidns_test.go` |
| Spoofing | Any local user writes a message tagged `yelloweye` to the syslog socket | None on the host; the file transport is root-only, and the guide says not to build detections on syslog alone (accepted, see 4.4) | PR.DS-02 | documented, not testable away |
| Tampering | Root rewrites the sensor's maps or reads its ring buffer | Maps frozen; submitted and received compared and the difference reported (tamper evidence) | PR.DS-10; DE.CM-09 | `sensor-hardening.md`; v4 |
| Tampering | Another account changes the kit, the loader or the output directory before root uses them | Ownership and mode checks on the loader, the kit and the directory, refused with the reason (least privilege, fail-secure) | PR.AA-05, PR.PS-05; CIS 3.3; D3-LFP | `diagnostics.md`, the rows on a kit another account unpacked; `install-selftest.md` |
| Tampering | A filtered system call answers with a misleading error (**new**, finding 2) | The unit answers ENOSYS, and the loader does not take EPERM for "absent" | PR.PS-01 | `diagnostics.md`, the system-call filter rows |
| Repudiation | Activity leaves no event: links, temporary files, a faked syscall result | Covered cases produce events with marks; `--verify-entry` reports a result that seccomp faked | CIS 8.5, 8.8; DE.CM-09 | acceptance test, 4,168 expectations |
| Repudiation | Events are lost and nobody knows | Every loss is counted where it happens and reported in the heartbeat; holes are found downstream by `ReportId` (accountability) | PR.PS-04; CIS 8.2, 8.9, 8.11 | `stress.md`, `syslog-outage.md`, `health-queries.md` |
| Repudiation | Events are lost behind the sensor, on the syslog road (**new**, finding 6) | Cannot be controlled from the sensor: measured, documented, the doctor warns about the worst case, and the gap query sees it | PR.PS-04; DE.AE-03 | `sensor-systemd.md`, the syslog rows |
| Repudiation | The host's clock is set to hide a dead or tampered sensor | The silence and integrity queries decide on arrival time | CIS 8.11 | `health-queries.md` |
| Information disclosure | Secrets on command lines reach the log store | Redaction before output, by rule file, with a self-test | PR.DS-01, PR.DS-02 | redaction corpus; acceptance test |
| Information disclosure | Secrets are read from the sensor's memory or a core file (**new**, finding 5) | Not dumpable, no core files (least privilege, defence in depth) | PR.DS-10; D3-KBPI | `sensor-hardening.md`, memory rows; `memory-before-fix.md` |
| Information disclosure | Event files are read by local users | Directory 0750, files 0640, a reader group; the sensor's own log holds nothing a process did, at any level | PR.AA-05; CIS 3.3; D3-LFP | `sensor-hardening.md`; `diagnostics.md`, the row with the marker |
| Denial of service | A flood of events starves the important ones | Reserve in the ring buffer for process events, a rate limit per process, both reported (graceful degradation) | PR.IR-03, PR.IR-04 | `stress.md` |
| Denial of service | Whatever reads the sensor's output stalls or dies: stderr, journald, a receiver | Bounded queues that drop and count; the sensor never waits for a reader | PR.IR-03 | `diagnostics.md`, the log-channel rows; `syslog-outage.md`; `sensor-systemd.md`, the journald rows |
| Denial of service | The sensor crashes or hangs and stays down (**new**, finding 1) | Restart on every exit that can be cured by one, watchdog, no restart loop on the ones that cannot | PR.IR-03 | `sensor-systemd.md`, the restart rows; `restart-rule-before-fix.md` |
| Denial of service | A malformed record or an out-of-memory condition stops the daemon | `recover()` with a counter, bounded caches, memory limits in the unit that throttle before they kill | PR.IR-04 | fuzzing, 3.5 million executions; unit tests |
| Elevation of privilege | A bug in the sensor is a bug with the kernel's keys | Two capabilities instead of root where systemd can grant them; both programs drop everything after loading; no network; a system-call filter; a private view of the file system (least privilege, separation of duties: the loader loads, the daemon parses) | PR.AA-05, PR.PS-01; CIS 5.4; D3-SCF, D3-KBPI | `sensor-hardening.md`; `sensor-systemd.md`, the rows on the service (exposure score, capability sets, seccomp) |
| Elevation of privilege | The root drop-in for old systemd widens that (**new**, finding 2) | CAP_SYS_ADMIN as the only capability in the bounding set, dropped after loading like the others; a test that a process of the unit cannot regain it | PR.AA-05 | `sensor-systemd.md`, the row on regaining the capability |
| Elevation of privilege | Memory corruption in the loader | Stack protector, FORTIFY_SOURCE, full RELRO, position-independent; ASan and UBSan through every failure path | PR.PS-06; CIS 10.5; D3-SFCV, D3-SAOR | `sanitizers.txt` |

### 4.3 The binaries and where they come from

`ye-kern` is a static position-independent executable with stack protector, `FORTIFY_SOURCE=2` and full RELRO, and contains libbpf, libelf, zlib, zstd and glibc at the versions in `sensor/bin/BUILDINFO`. `yelloweyed` is a static Go binary, standard library only, not position-independent. I tried the position-independent build: without cgo it is a dynamic executable that needs the system's loader, and in a test it loaded a library named in `LD_PRELOAD`, which the static build cannot do. A fixed address in a memory-safe program is the smaller risk [INFERENCE: Go's memory safety leaves little for address randomisation to protect; the loader, where it matters, has it], so the build stays as it is.

Two builds on this machine gave byte-identical files; the checksums are in `SHA256SUMS` and the installer compares them. That proves the files match this build, not that the build is trustworthy: there is no signature and no provenance record, and the toolchain is out of support (2.12). For anything beyond a lab: build from source in your own pipeline with a supported Go, record the result, and sign what you install (GV.SC-07, PR.PS-02, PR.PS-06).

### 4.4 Accepted risks

- **Root on the host** can stop, blind or forge. The health queries are the control, and they run where root on the host cannot reach.
- **Syslog can be forged by any local user** and loses messages on roads the sensor cannot see. Files are the transport of record.
- **Hooking system calls** leaves the races of v4 open (a second thread swapping a descriptor or rewriting a path). The fix is a hook on the kernel operation, which this sandbox cannot load.
- **The root drop-in**, where systemd cannot grant the two capabilities (245 and older as distributions build it), runs the loader's start as root with CAP_SYS_ADMIN instead of as an account with two narrower capabilities. The alternative there is no sensor.
- **No signature on the binaries** (4.3).

## 5. Results on the final build

Everything below ran on the binaries in `sensor/bin` (yelloweyed sha256 `668670c65bb50f079a32d951e8350240a7c9d5b9ce6c488e77fe0621b57fe448`, ye-kern `307e570befaa85755c9417366a72478a2358ba557eab4539614c6af9dc4f4ebd`).

| Suite | Result | File |
|---|---|---|
| Unit tests (`go test`, also `-race`) | 71 pass | |
| Planted bugs, daemon | 132 of 132 caught | `fault-injection.txt` |
| Planted bugs, loader and diagnostics | 63 of 63 caught | `fault-injection.txt` |
| Planted bugs, query models | 35 of 35 caught | `fault-injection.txt` |
| Damaged sensor output against the acceptance scorer | 24 kinds reported, 1 control passed | `fault-injection.txt` |
| Fuzzing, 8 targets | 3,480,601 executions, 0 failures | `fuzz.txt` |
| Loader self-test | 86 of 86 | `diagnostics.md` |
| Diagnostics test | 68 pass, 0 fail, 0 skipped | `diagnostics.md` |
| The unit and the installer under systemd 255 | 46 pass, 0 fail, 0 skipped | `sensor-systemd.md` |
| Installer self-test (stand-in `systemctl`, stand-ins for systemd 245) | 21 of 21 | `install-selftest.md` |
| Syslog through rsyslog 8.2312.0 | 50 pass, 0 fail, 6 rows of information | `receivers.md` |
| Syslog through syslog-ng 4.3.1 | 45 pass, 0 fail, 6 rows of information | `receivers-syslog-ng.md` |
| Acceptance, five full configurations | 4,168 expectations each, 0 failures | `telemetry-default.md` and four more |
| Acceptance, four degraded configurations | 0 failures | `telemetry-no-*.md`, `telemetry-process-only.md` |
| Loss accounting | 27 of 27 | `stress.md` |
| Syslog outages | 53 checks: 53 pass, 0 fail | `syslog-outage.md` |
| Health queries | 57 checks: 54 pass, 0 fail, 2 blind by design, 1 informational | `health-queries.md` |
| Hardening | 17 of 17 | `sensor-hardening.md` |
| Lifecycle | 5 checks: 5 pass, 0 fail | `sensor-lifecycle.md` |
| Exec corpus through the sensor | 30 of 30 | `exec-corpus-reference-sensor.md` |
| Type information of 44 Ubuntu kernel packages, two controls and the test VM | 44 `ready`, 0 unresolved lookups; the controls as the rules say | `core-audit.md`, `tracepoints.md`, `program-floors.md` |
| Race detector (daemon) through acceptance, outage and diagnostics tests | 0 reports | `sanitizers.txt` |
| ASan and UBSan (loader) through acceptance, stress and diagnostics tests | 0 reports | `sanitizers.txt` |
| `gcc -fanalyzer`, `clang --analyze` on the loader | 0 warnings, 0 findings | `sanitizers.txt` |
| Older harnesses and the kit self-tests | 37 passed, 0 failed; 30 passed, 0 failed; 30 passed, 0 failed; all KQL parses and type-checks against the kit schema; self-test: 5 of 5 checks passed | `kit-selftests.txt` |
| The v6 binaries through this kit's diagnostics and hardening tests | 15 and 2 rows fail, each added for a finding | `diagnostics-v6-binaries.md`, `memory-before-fix.md` |

Acceptance by configuration:

| Configuration | Expectations met | Declared missing and absent | Failures | Whole-run checks |
|---|---|---|---|---|
| default | 4,168 | 0 | 0 | 19 of 19 |
| `--verify-entry` | 4,168 | 0 | 0 | 19 of 19 |
| as account `yelloweye` with two capabilities | 4,168 | 0 | 0 | 19 of 19 |
| short snapshot forced | 4,168 | 0 | 0 | 19 of 19 |
| `--debug` | 4,168 | 0 | 0 | 19 of 19 |
| `ye_sys_exit` forced out | 283 | 3,885 | 0 | 19 of 19 |
| `ye_tcp_state` forced out | 4,158 | 10 | 0 | 19 of 19 |
| both forced out | 273 | 3,895 | 0 | 19 of 19 |
| `--verify-entry` with `ye_sys_enter` forced out | 4,168 | 0 | 0 | 19 of 19 |

"Expectations met" includes the documented limits of hooking syscalls (known gaps, races the test lost), as in v4 to v6. Files: `telemetry-*.md`.


The daemon's event path was measured again: 1.44 to 1.55 µs per record in three runs, 7 allocations. v6's file has 1.30 to 1.33 µs, but the test VM is slower today (the redaction code, unchanged, also measures a fifth more), so both daemons were run back to back: v6 1.63 to 1.70 µs, this one 1.49 to 1.59 µs. No slowdown from this pass's changes. [VERIFIED: sandbox, `bench-daemon.txt`] The cost in the kernel did not change because the kernel programs did not.

## 6. What is not verified

- **Any kernel but 6.18.44 running the programs.** I set out to boot Ubuntu's kernels in an emulator (QEMU without KVM, which this VM lacks) and run the acceptance test in each. The environment's safety check refused that, and I did not look for another way. What stands in its place is the audit of section 3.1, which answers "do the programs fit this kernel's layout and tracepoints" and not "does the verifier accept them and do the events arrive". Closing it takes one VM per kernel on your side: `sudo ./sensor/bin/yelloweyed --doctor` answers in a minute, `sudo ./telemetry/run.sh` in five.
- **systemd older than 255.** Finding 2 is fixed by reading sources and staging. The first start on Ubuntu 20.04 or RHEL 8 is a test, not a formality.
- **RHEL, AlmaLinux, Rocky, Amazon Linux, Debian, Arch and CachyOS kernels.** The package hosts I tried for them (Debian's, AlmaLinux's, Amazon's, the kernel.org mirrors) are not reachable from the sandbox, and I did not go looking for others, so not even their type information was examined. `ye-kern --check-btf /sys/kernel/btf/vmlinux` on one host of each kind gives the row of 3.1.
- **RHEL's rsyslog and SELinux.** The `imjournal` road was staged with Ubuntu's rsyslog. Whether SELinux lets rsyslog create a socket for the sensor, or the sensor write to it, was not tested.
- **journald handing on to syslog-ng** instead of rsyslog, and Azure Monitor Agent behind either. The agent's forwarding configuration was used, pointed at a listener.
- **Docker and Kubernetes.** A namespace made with `unshare` stood in.
- **Azure.** Nothing ran in a workspace; the queries are checked against the Kusto language service and against models.
- **arm64.**
- The end-to-end benchmarks were not rerun; they are in `results/v4`, and the kernel programs they measured are byte-identical.

## 7. Self-review

Assumptions I made: that x86_64 and Ubuntu LTS with its cloud kernels come first, RHEL 8 and 9 and CachyOS second, and that a sensor in a container is one that shares the host's PID namespace or should say when it does not. You did not answer which three distribution and kernel combinations matter most; that answer would have decided where the next hour goes, and still will.

Where this is most likely wrong:

- *Finding 2's fix.* It was never run on the systemd it is for. The detection reads a library file by name; a distribution that builds systemd differently could fool it. `--as-root` is the manual override, and the first lines of `install.sh`'s output say which way it decided.
- *The RHEL statements.* The limit and the feedback were measured on Ubuntu's rsyslog 8.2312 with RHEL's module lines. RHEL ships other rsyslog versions; the defaults are from rsyslog's current documentation, and I did not see RHEL's run.
- *The queue.* 512 is what systemd writes at boot. A host tuned otherwise, or a kernel that changes the default, changes the numbers; the mechanism is from the kernel's and systemd's sources and from the stall test.
- *The audit of 46 kernels is 45 kernels of one vendor and the test VM.* It says nothing about a vendor that carries other patches.
- *Severity.* Finding 1 is High because the unit's whole purpose in a crash is to restart; but a Go panic in this daemon has not been seen in any test, and the event loop recovers from panics in handlers. What it would have cost in practice is a sensor that stays down after the watchdog fires.

What the tests cannot see: anything that needs a second kernel, a second systemd, or a real container runtime. What the planted bugs cannot see: a requirement nobody wrote a test for. Three of this pass's findings (1, 4 and 6) were of that kind, and all three came from running something real for the first time (a systemd, a receiver, a journald) instead of a stand-in; finding 2 came from reading systemd's sources instead of its manual. That is the argument for the VM per kernel in section 6.

Failure modes of the fixes: the tracepoint check leaves a program out when a kernel passes other arguments, which turns a wrong event into a missing one; that is the intended trade, and the heartbeat names what is missing. Not dumpable also keeps a debugger of the same account out; root's still works. ENOSYS for filtered calls means a call that is filtered on purpose looks like a missing kernel feature to the program; for this unit's filter that is the right answer.
