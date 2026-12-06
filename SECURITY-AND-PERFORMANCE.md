# Yelloweye v3: Security, Performance and Cost Addendum

Companion to *Linux Telemetry Sensor: snoopy, the Alternatives, and a Defender-Style Design for
Sentinel* (rev 3) and to `DEPLOY-AND-TEST.md`. Every number here was measured on 2026-11-22 in the
kit's sandbox: 2 vCPU, 8 GB, kernel 6.18.44, Ubuntu 24.04.5, glibc 2.39, bpftrace 0.20.2,
systemd 255, lockdown=integrity, LSMs `lockdown,capability,landlock,bpf`. Raw outputs are in
`exec-corpus/results/v3/`.

## Bottom line

1. **Kit v2 had a local privilege escalation in its own test tooling, now fixed.** Any local user
   could pre-create `/tmp/xc`, and root's `tests.sh` then ran that user's script as root
   (reproduced: `uid=0(root)`). Kit v3 works only from a validated root-owned directory and
   passes all 29 checks of a selftest that attacks it as an unprivileged user. Use v3; discard v2 copies.
2. **Syscall-entry hooks are not evidence.** With one thread flipping a path buffer, a
   `sys_enter_openat` hook recorded the wrong file for 34% of 200,000 opens, with no privileges.
   The `struct file` behind the returned fd was right every time. Name things from kernel objects.
3. **Capture identity once, at exec.** An unprivileged process rewrote its argv and comm after
   exec (ATT&CK T1036.011); everything re-read later showed the disguise. The exec-time capture kept
   the real command line, secret-looking argument included.
4. **The sensor needs only CAP_BPF + CAP_PERFMON**, as a non-root account under a hardened unit
   (`systemd-analyze security`: 9.4 UNSAFE for a naive unit, 1.0 OK for ours). Attach with
   tp_btf/raw_tp/LSM programs, because tracefs is root-only.
5. **Exec telemetry is cheap; per-event delivery is what breaks.** Under an exec storm the eBPF
   hook cost 6% of throughput and auditd 16 to 20%. Under an open storm, one perf-buffer record
   per event cut the workload to 27% of its speed and still lost 2.9% of events, while in-kernel
   aggregation lost none.
6. **Cost is dominated by per-record identity columns, not command lines.** On synthetic data,
   `FilePath`, `SensorBootId`, `DeviceId` and `Computer` are 35% of billable bytes. The DCR
   transform now drops AMA's `FilePath` (about 10%) and redacts secrets from command lines.
7. **Two Microsoft documentation traps:** DCR transforms support `replace()` but not
   `replace_regex()`, and `replace()` takes the regex first; and an Auxiliary-plan table fed by AMA
   file collection may only have `TimeGenerated` and `RawData`.

---

## 1. The kit's own tooling

### 1.1 The v2 privilege escalation

`build.sh` staged the marker targets under the fixed path `/tmp/xc`, and root's `tests.sh` executed
them. `mkdir -p` succeeds on a directory someone else already owns, so an unprivileged user who
created `/tmp/xc/bin` first kept write access to every target. Replay: `plainuser` creates
`/tmp/xc/{bin,launch,out}`; root runs `build.sh`; `plainuser` replaces `mark-T01` with
`#!/bin/sh` plus `id > /tmp/pwned.txt`; root runs `tests.sh`; the file reads
`uid=0(root) gid=0(root) groups=0(root)` (`results/v3/lpe-poc-before.txt`).
[INFERENCE: CWE-377, insecure temporary file, is the closest class.] The same pattern existed in
the v2 runbook, which ran `gen_events.py` as root from `/tmp/sentinel`; that is fixed too.

### 1.2 What v3 enforces

`exec-corpus/lib/xcbase.sh` is sourced by every script that runs as root. `XC_BASE` (default
`/var/lib/exec-corpus`) is created with `mkdir -m 0700` or, if it exists, must be a real directory
owned by root and not group- or world-writable. Every ancestor must be root-owned and not
writable by others, except root-owned sticky directories such as `/tmp`, where other users cannot
rename what root owns. POSIX ACLs that grant write show in the group bits and are refused with
them [INFERENCE: acl(5) mask semantics; untested here because `setfacl` was absent]. Paths may only contain `[A-Za-z0-9._/+-]`, so they are safe in `snoopy.ini`, a regex, awk
and `/bin/sh -c`. A `noexec` mount is refused by name, and a real exec probe after staging also
catches fapolicyd, SELinux, AppArmor or IPE denials. Output directories are deleted only if they
carry the kit's `.xc-owned` marker. The launchers take the base from the environment, check it
themselves and have no default path. `build.sh` uses prebuilt binaries only when `SHA256SUMS`
matches (`FROM_SOURCE=1` skips them), warns when the kit itself is writable by a non-root account,
and stops on world-writable kit files.

| Attack, run as `nobody` (`dev/security-selftest.sh`) | v3 result |
|---|---|
| v2 attack replayed: `/tmp/xc` pre-planted with 23 payloads, default settings | Payload never ran; targets staged in `/var/lib/exec-corpus/bin` (0700) |
| `XC_BASE` set to the attacker's directory | Refused: owned by uid 65534 |
| `XC_BASE` is an attacker-controlled symlink | Refused: symlink |
| Root-owned base inside an attacker-owned directory | Refused: unsafe ancestor |
| Group-writable base | Refused |
| Base on a `noexec` tmpfs | Refused: names the mount options |
| Space, `;`, newline (ini injection), `..`, relative path | Refused |
| Launcher run directly with `XC_BASE='/x;touch …'` | Refused by the launcher (system()/popen() safety) |
| `OUT` pointing at a foreign directory, at a symlink to `/etc`, or at `/` | Refused; nothing deleted |
| A staged directory loosened after build | `tests.sh` refuses |
| World-writable kit file / user-owned kit file / tampered prebuilt | Fatal / warning (fatal with `STRICT_KIT=1`) / rebuilt from source |

29 of 29 passed (`setfacl` was absent, so the ACL case was skipped). The host-safety selftest still
passes 37 of 37 with the new paths.

### 1.3 Fuzzing the parsers and the validator

Both read text other processes control: every user's argv reaches the audit, eBPF and snoopy
logs, and the validator reads whatever the sensor writes. Property-based fuzzing (hypothesis,
1,500 examples per property) plus the regressions it led to:

| Component | Input | v2 behaviour | v3 |
|---|---|---|---|
| `score.py` strace parser | `execve(0x55d0…, …) = -1 EFAULT` (strace prints a pointer for unreadable paths) | AttributeError, scoring aborts | Parsed |
| `score.py` strace parser | `execveat` without a quoted path | AttributeError | Parsed |
| `score.py` snoopy parser | whitespace-only command | IndexError | Parsed |
| `score.py` sensor parser | `TimeGenerated` without a zone | TypeError (naive vs aware datetime) | Assumed UTC, counted, warned |
| `score.py` sensor parser | 100,000-deep JSON array | RecursionError | Skipped |
| `score.py` report | lone surrogate (`\ud800`) in a matched path | UnicodeEncodeError writing `results.md` | Escaped |
| `validate_events.py` | `"ActionType": ["…"]` | TypeError (unhashable) | Error reported |
| `validate_events.py` | 100,000-deep nesting | RecursionError | Error reported |
| `validate_events.py` | lone surrogate in a key / in a value | UnicodeEncodeError / **accepted** | Rejected |
| `validate_events.py` | duplicate key, `NaN`, `Infinity` | Rejected only by coincidence of type checks | Rejected explicitly |

RFC 8259 says receivers' behaviour is unpredictable for duplicate names and unpaired surrogates,
and that NaN and Infinity are not permitted, so a gate in front of AMA must refuse them.
[VERIFIED: https://www.rfc-editor.org/rfc/rfc8259] Fuzzing also confirms the validator still passes
every synthetic event and catches every single-column type break.

---

## 2. Sensor design: can the telemetry be trusted?

### 2.1 Time-of-check to time-of-use on syscall arguments

The Phantom attack (DEF CON 29) showed that a user-mode program with no special privileges can
evade syscall monitoring by changing pointer arguments after a tracer reads them.
[VERIFIED: https://infocondb.org/con/def-con/def-con-29/phantom-attack-evading-system-call-monitoring]
The follow-up showed it stays reliable with seccomp, SELinux and AppArmor enforced.
[VERIFIED: https://forum.defcon.org/node/241839] `sensor-security/phantom_open.c` reproduces the
simple version: one thread opens `phantom-<8 bytes>` in a loop while another flips those 8 bytes
between `decoy000` and `SECRET00` with single aligned stores.

| 200,000 opens | SECRET00 | decoy000 |
|---|---|---|
| Ground truth (`fstat` on each fd) | 138,367 | 61,633 |
| Hook at `sys_exit_openat`, `struct file` behind the fd | 138,367 | 61,633 |
| Hook at `sys_enter_openat`, path copied from user memory | 137,863 | 62,137 |

The totals look close; the per-event truth does not: 68,666 opens (34.3%) were recorded as the
other file, 34,585 of them SECRET00 opened but logged as the decoy. A real attacker biases the flip
and retries until the log shows only the decoy. Design rules for yelloweye: take file names from the
opened file (BPF LSM `file_open`, the fd's `struct file` at exit, or fanotify), and exec paths from
`bprm->file`, never from `sys_enter_*` arguments. One BPF-specific cost surfaced: comparing strings
in the program pushed the verifier past its one-million-instruction limit; compare fixed-width
words or hashes instead.

### 2.2 Identity spoofing after exec

`argv_spoof.c` overwrites its own argv area and calls `prctl(PR_SET_NAME)`, which any process may
do. ATT&CK tracks it as T1036.011, Overwrite Process Arguments, with BPFDoor as a procedure example.
[VERIFIED: https://attack.mitre.org/techniques/T1036/011/] Exec-time capture
(`sched_process_exec`, argv from the new `mm`) recorded
`./argv_spoof spoof-marker --db-password=NotARealSecret123`. At the next file open, re-reading the
same memory gave `[kworker/u8:2-events_unbound]`, `comm` was `kworker/u8:2`, and
`/proc/self/cmdline` matched the disguise. Rules: capture argv once at exec, key later events to
`ProcessUniqueId`, never re-read `/proc` for attribution; a later mismatch between exec-time argv and
`/proc/<pid>/cmdline` is itself a detection. ATT&CK's detection strategy for this technique lists
eBPF tracepoints among its data sources. [VERIFIED: https://attack.mitre.org/detectionstrategies/DET0164]

### 2.3 Least privilege

`bpf_caps.c` loads a tracepoint program with the raw `bpf()` syscall, attaches it through
`perf_event_open`, attaches a raw-tracepoint program to `sched_process_exec` by name, and tries to
load a program calling `bpf_probe_write_user`, the helper eBPF rootkits use to rewrite user memory.
[VERIFIED: https://i.blackhat.com/USA21/Wednesday-Handouts/us-21-With-Friends-Like-EBPF-Who-Needs-Enemies.pdf]

| Identity | Load | perf attach | raw_tp attach | `bpf_probe_write_user` |
|---|---|---|---|---|
| root | OK | OK | OK | refused |
| root without CAP_SYS_ADMIN | OK | OK | OK | refused |
| uid 65534 + CAP_BPF + CAP_PERFMON | OK | OK | OK | refused |
| uid 65534, the unit's model (`no_new_privs`, bounding set {BPF, PERFMON}) | OK | OK | OK | refused |
| uid 65534 + CAP_BPF only, + CAP_PERFMON only, or neither | EPERM | | EPERM | EPERM |

CAP_BPF and CAP_PERFMON exist since Linux 5.8. [VERIFIED: https://man7.org/linux/man-pages/man7/capabilities.7.html]
Kernel source requires CAP_BPF for any load when unprivileged BPF is disabled and CAP_PERFMON for
tracing program types, LSM included.
[VERIFIED: https://raw.githubusercontent.com/torvalds/linux/master/kernel/bpf/syscall.c]
`bpf_probe_write_user` sits behind a CAP_SYS_ADMIN check (`bpf_token_capable`) and then a lockdown
check. [VERIFIED: https://raw.githubusercontent.com/torvalds/linux/master/kernel/trace/bpf_trace.c]
This kernel runs lockdown=integrity, which refuses the helper even for root, so the run alone cannot
separate the two gates; the source says a CAP_BPF + CAP_PERFMON sensor cannot reach it on a
lockdown=none host either. Two practical consequences: tracefs is mode 0700, so uid 65534 with both
capabilities still got `Permission denied` reading tracepoint ids, which means a non-root sensor
attaches with tp_btf/raw_tp/LSM programs rather than classic tracepoints; and both capabilities
still let the sensor read all kernel memory through BPF, so the account is privileged. What the
non-root model removes is write and control power. [INFERENCE]

### 2.4 Watching other BPF

A root attacker can load BPF of their own (ebpfkit, TripleCross) or detach the sensor.
[VERIFIED: https://github.com/Gui774ume/ebpfkit] Every load in the capability test was visible two
ways: a `sys_enter/exit_bpf` observer recorded uid, comm and result, and the kernel wrote AUDIT_BPF
records (`prog-id=… op=LOAD`, and `op=UNLOAD`) with a full SYSCALL record (pid, uid, exe) while no
audit rules were loaded. The kernel emits these whenever audit is not off.
[VERIFIED: https://raw.githubusercontent.com/torvalds/linux/master/kernel/bpf/syscall.c]
yelloweye should emit `BpfProgramLoaded` for every load not its own and treat an unload of its own
program IDs as tampering. BPF tokens (6.9) let a privileged process delegate BPF rights into a user
namespace through a bpffs mount, so log `BPF_TOKEN_CREATE` and bpffs mounts with `delegate_*`
options. [VERIFIED: https://docs.ebpf.io/linux/concepts/token/] Signed BPF programs were accepted in
6.18 [VERIFIED: https://lwn.net/SubscriberLink/1042625/1f1af3e850d0b33b], but an unsigned program loads as before; the kernel only records a verdict an LSM can enforce,
and the LSM policy pieces (IPE, Hornet) were still on the lists in May 2026.
[VERIFIED: https://kernel.org/doc./html/next/bpf/signing.html]
[VERIFIED: https://kernsec.org/pipermail/linux-security-module-archive/2026-May/057539.html]
Do not plan on signature enforcement yet.

### 2.5 The unit

`exec-corpus/sensor-security/yelloweye.service` runs the sensor as `yelloweye` with primary group
`yelloweye-logreaders`, `AmbientCapabilities` and `CapabilityBoundingSet` of CAP_BPF and
CAP_PERFMON, `NoNewPrivileges`, `ProtectSystem=strict`, private `/tmp`, `/dev` and network,
`RestrictAddressFamilies=AF_UNIX`, `MemoryDenyWriteExecute`, `LogsDirectory` 0750 with `UMask`
0027 (the reader-group model from rev 2), and `SystemCallFilter=@system-service bpf perf_event_open`.
The last part matters: `bpf` is in `@privileged` and `perf_event_open` in `@debug`, so a unit that
allows only `@system-service` cannot load anything (checked with `systemd-analyze syscall-filter`).
Exposure: 9.4 UNSAFE for the naive unit, 1.0 OK for this one; `systemd-analyze verify` is clean.
[VERIFIED: https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html] Deliberate
exceptions: `ProtectProc` and `ProcSubset` stay default (the sensor names every process and reads
`/proc/sys/kernel/random/boot_id`), `PrivateUsers` would move the capabilities out of the initial
user namespace, and `MemoryHigh` throttles instead of `MemoryMax` killing, because a killed sensor
is a blind one. [INFERENCE]

### 2.6 Log integrity on the host

A root attacker can edit the JSONL before AMA reads it. The kit's controls are detective: per-boot
`ReportId` gaps (`reportid-gaps.kql`) and heartbeat silence (`sensor-silence.kql`), both proven with
synthetic data. If a local tamper-evident copy is required, journald's Forward Secure Sealing seals
persistent journal files once `journalctl --setup-keys` has created a key.
[VERIFIED: https://man.archlinux.org/man/journald.conf.5.txt] That would be a second output, not a
replacement for AMA. [INFERENCE]

---

## 3. Performance

### 3.1 Exec storm: what each observer costs

`bench/bench.py`: fork + execv of `/usr/bin/true`, 10,000 per run in 2 parallel loops (both CPUs
busy), 3 runs per row. "Extra in-kernel" is the children's system time per exec above the
no-observer row; "observer CPU" is the observer's own processes.

| Observer | Execs/s | vs none | Extra in-kernel per exec | Observer CPU per 1k execs | Captured |
|---|---|---|---|---|---|
| none | 2,153 | 1.00x | | 0 ms | |
| auditd, execve rule, backlog 64 | 1,729 | 0.80x | +24 µs | 102 ms | 10,000 ×3, 0 lost |
| auditd, execve rule, backlog 8192 | 1,807 | 0.84x | +22 µs | 102 ms | 10,000 ×3, 0 lost |
| eBPF, one printf per exec | 2,014 | 0.94x | +13 µs | 23 ms | 10,000 ×3, 0 lost |
| eBPF, in-kernel count only | 2,182 | 1.01x | about 0 | 0 ms | 10,000 ×3 |
| snoopy via `/etc/ld.so.preload` | 1,737 | 0.81x | +61 µs | (in each process) | 10,000 ×3 |
| fixture sensor (bpftrace to Python to JSONL) | 1,724 | 0.80x | +24 µs | 158 ms | 10,000 ×3 |

auditd lost nothing even with the kernel's default backlog of 64, because when the backlog is full
the kernel makes the auditing process wait (`backlog_wait_time`) and consults the failure flag only
after that. [VERIFIED: https://man7.org/linux/man-pages/man8/auditctl.8.html] The 16 to 20%
throughput loss is that back-pressure: under audit, a busy host slows down rather than losing
events. The fixture's cost is its user-space writer (one open, write and close per event), not
its hook. snoopy is as expensive as auditd and sees 8 of 30 exec paths.

### 3.2 Open storm: where per-event delivery breaks

`bench/loss-check.sh`: 2,000,000 open/close pairs from one process against three shapes of the
same `sys_enter_openat` hook.

| Hook shape | Opens/s | Delivered | Lost |
|---|---|---|---|
| none | 1,506,902 | | |
| one record per event, perf buffer 64 pages/CPU (default) | 411,743 | 1,941,090 | 58,910 |
| one record per event, perf buffer 1,024 pages/CPU | 316,270 | 2,000,000 | 0 |
| in-kernel count, nothing sent per event | 1,238,871 | 2,000,002 | 0 |

A bigger buffer stopped the loss but not the cost; only keeping events in the kernel did both.
bpftrace documents `BPFTRACE_PERF_RB_PAGES` (default 64) for exactly this.
[VERIFIED: https://dyn.manpages.debian.org/bookworm/bpftrace/bpftrace.8.en.html]

### 3.3 Recommendations for yelloweye

1. Use the BPF ring buffer (5.8+) with reserve/commit: one buffer shared by all CPUs, ordered
   delivery, no staging copy, and a failed reservation tells the program early to skip the work.
   Batch wakeups with `BPF_RB_NO_WAKEUP` plus a forced wakeup every N events or bytes, since no flag
   is the safe but chattier default. [VERIFIED: https://nakryiko.com/posts/bpf-ringbuf/]
2. Filter and aggregate before the buffer: drop allow-listed (inode, uid) pairs from a map user
   space maintains, dedupe repeated opens per (process, inode) with an LRU map, and summarise
   connection bursts per (process, 5-tuple) per window. The open-storm rows are the case for this.
   [INFERENCE]
3. Count drops in a per-CPU map and emit `SensorDropped`; the contract already has the event.
4. Write with one buffered file handle per hour and no per-event open, close or fsync; the fixture's
   158 ms per 1,000 events is the cost of not doing so. [INFERENCE from the bench]
5. Enrich file and network events from a process cache filled at exec and keyed by
   `ProcessUniqueId`. That is faster than `/proc` and, per 2.2, the only correct source. Do the
   startup snapshot with a BPF task iterator rather than `/proc` reads that need CAP_SYS_PTRACE.
   [INFERENCE]
6. If auditd stays for compliance, give it `-b 8192` and decide deliberately between waiting
   (`backlog_wait_time`) and dropping (`-f`); don't collect exec twice without a reason.

---

## 4. Sentinel cost and data protection

### 4.1 What is billed

Azure Monitor bills per GB of 10^9 bytes, computed for Analytics and Basic tables from the string
representation of the column values written; `_ResourceId`, `_SubscriptionId`, `_ItemId`,
`_IsBillable`, `_BilledSize`, `_TenantId` and `Type` are excluded.
[VERIFIED: https://learn.microsoft.com/en-us/azure/azure-monitor/logs/cost-logs] Column names
therefore don't count, but values repeated on every record do. `sentinel/tools/volume_estimate.py`
applies that rule to a sample, adds AMA's `Computer` and `FilePath`, and projects per ActionType.
Example, synthetic events with a profile per host per day of 40,000 process starts, 40,000 exits,
120,000 file creates and 15,000 connections [ASSUMPTION: replace with canary rates]: 0.081 GB per
host per day, 32 GB per day for 400 hosts, 53% of it file creates. Top columns by billable bytes:
`FilePath` 9.9%, `SensorBootId` 8.9%, `DeviceId` 7.9%, `Computer` 7.9%, `SHA256` 6.5%. The command
lines are not where the money goes.

The DCR transform now ends with `project-away FilePath`: AMA writes the source file's path on every
record, it carries no information, and no shipped query uses it. Further options, not applied
because they change the schema: shorten `SensorBootId` (8 hex characters are unique per device),
drop `Computer` (it duplicates `DeviceName`), and route file events to a separate table.

### 4.2 Transformation cost and table plans

For Analytics and Basic tables, a transform that filters more than 50% of incoming data is
charged for the excess, but with Microsoft Sentinel enabled there is no cost for transformation to
Analytics tables, however much is filtered. Auxiliary tables are charged for all data processed.
[VERIFIED: https://learn.microsoft.com/en-us/azure/azure-monitor/data-collection/data-collection-transformations]
Rev 2's runbook suggested Auxiliary for file and network events. That needs a correction: with AMA
text or JSON file collection, an Auxiliary table may only have `TimeGenerated` and `RawData`, so
every Defender-shaped column would become query-time parsing.
[VERIFIED: https://learn.microsoft.com/en-gb/azure/azure-monitor/logs/create-custom-table-auxiliary]
The runbook now says: split file events into a Basic-plan table, which keeps the columns, if they
dominate and are only hunted. [INFERENCE: a cost decision, not a requirement]

### 4.3 Redacting secrets from command lines

Exec telemetry captures passwords people type as arguments (2.2 captured one). The primary control
belongs in the sensor, because whatever the DCR redacts has already left the host and crossed AMA.
The DCR transform is the second line. `sentinel/tools/redaction.py` holds one rule list and
compiles it into `dcr.template.json`: URL credentials, `Authorization:` headers, `--password`,
`--token`, `--api-key`-style flags, `*PASSWORD*=`/`*TOKEN*=`-style assignments, `curl -u`,
`mysql -p…` (only when the line mentions mysql), `sshpass -p`, JWTs and AWS access key IDs. Under
Google RE2 it redacts 21 of 21 positive cases and leaves 14 of 14 look-alikes unchanged
(`ls -p`, `grep -ri password`, `--password-file=`, `--token-ttl=`, `passwd alice`, …). Go's `regexp` uses RE2
syntax, so the sensor can reuse the patterns [INFERENCE: from the Go package documentation, not re-fetched]. [INFERENCE: Kusto's
documentation does not name its engine; the patterns avoid lookaround and pattern backreferences]

The trap: the supported-function list for transforms includes `replace` and not `replace_regex`.
[VERIFIED: https://learn.microsoft.com/en-us/azure/azure-monitor/data-collection/data-collection-transformations-kql]
The Kusto documentation calls `replace()` a deprecated alias of `replace_regex(source, regex,
rewrite)`, [VERIFIED: https://learn.microsoft.com/en-us/kusto/query/replace-regex-function] but
Microsoft's own Kusto.Language analyzer defines it with parameters `regex` (a constant) and
`rewrite` first and the text last. [VERIFIED: `@kusto/language-service-next`, function symbol for `replace`]
Swap them and the transform type-checks but redacts nothing. The kit's selftest now fails if the
template drifts from `redaction.py`, if a transform calls a function outside the documented list
(negative control: `replace_regex` and `todynamic` are caught), or if the redaction corpus fails;
25 of 25 pass. `gen_events.py --fake-secret` and a runbook check prove it end to end in a workspace.

---

## 5. Corpus additions

| Row | Start method | Finding |
|---|---|---|
| T24 | `#!` script via `execv()` | auditd's `exe` is the interpreter (`/usr/bin/dash`); `sched_process_exec` reports the script, with argv rewritten to `{sh, script, args}`. Record both. |
| T25 | `vfork()` + `execve()` | Seen by every kernel observer, and by snoopy (it wraps `execve`). |
| T26 | `execveat(AT_FDCWD, "mark-T26")` | `sched_process_exec`, the syscall hook and the fixture sensor all report the relative path; auditd resolves it. `ExecPath` must come from `bprm->file`. `validate_events.py` now warns on relative paths. |
| T27 | `unshare --pid --fork` | Seen by every kernel observer; snoopy misses it (`execvp`). |
| T28 | musl static binary | Seen by every kernel observer; snoopy misses it (no loader). |

Totals of 30: strace, auditd, eBPF `sched_process_exec` and the fixture sensor 30; snoopy 8.

---

## 6. What changed in kit v3

- `exec-corpus/lib/xcbase.sh` and the `XC_BASE` refactor of every script and launcher; prebuilt
  binaries rebuilt (plus `launcher_musl`), `SHA256SUMS` verified at build, `BUILDINFO`, `FROM_SOURCE`.
- `exec-corpus/dev/security-selftest.sh` (29 checks), `dev/fuzz_score.py`; `score.py` hardened.
- `exec-corpus/sensor-security/`: TOCTOU, argv spoofing, capability and BPF-visibility tests,
  hardened and naive units.
- `exec-corpus/bench/`: `bench.py`, `execstorm.c`, `loss-check.sh`, `openstorm.c`.
- Corpus T24 to T28 in `launcher.c`, `launcher_static.c`, `tests.sh`, `score.py`.
- `sentinel/tools/redaction.py`, `volume_estimate.py`, `fuzz_validate_events.py`;
  `validate_events.py` strict JSON and relative-path warnings; `gen_events.py --fake-secret`;
  `dcr.template.json` transform; `selftest_kit.py` now 25 checks.
- `DEPLOY-AND-TEST.md`: no more root tools from `/tmp`, 30-row pass criteria, redaction and
  `FilePath` checks, the Auxiliary correction.

## 7. Self-review

**Assumptions.** The volume profile is invented to show the method; only canary data gives real
GB per day. The bench ran on one 2-vCPU VM, so ratios matter more than absolute rates.

**Limits of the evidence.** This kernel has no kprobes and bpftrace could not use fentry, so the
TOCTOU "correct" view is the fd's `struct file` at `sys_exit_openat`, not BPF LSM `file_open`
[INFERENCE: both read the opened file object]. Lockdown=integrity hides the CAP_SYS_ADMIN gate on
`bpf_probe_write_user`; that row rests on kernel source. The DCR transform was type-checked against
the real schema by Microsoft's analyzer and checked against the documented function list, but has
not run in Azure; the runbook's redaction check is the first real execution. No loss appeared in
the exec storm, so exec loss thresholds on large hosts are unmeasured.

**Most likely to be wrong.** The exact Kusto regex engine (patterns were tested under RE2 and kept
to features common to RE2-style engines); whether `replace()` keeps its legacy argument order in
the transformation service, which the runbook's redaction check will settle in minutes; and the
claim that the hardened unit runs a libbpf loader unmodified, which was emulated with `setpriv`
because the sandbox has no systemd as PID 1.

## References

Every URL is cited inline where used. Primary sources: Linux kernel source (`kernel/bpf/syscall.c`,
`kernel/trace/bpf_trace.c`), kernel documentation (BPF signing), man7.org (`capabilities(7)`,
`auditctl(8)`), freedesktop.org (`systemd.exec(5)`), Microsoft Learn (Azure Monitor cost,
transformations, transformation KQL, Auxiliary tables, `replace_regex`), RFC 8259, MITRE ATT&CK
(T1036.011, DET0164), DEF CON and Black Hat talk records, the ebpfkit repository, docs.ebpf.io,
Andrii Nakryiko's ring buffer write-up, and the bpftrace man page.
