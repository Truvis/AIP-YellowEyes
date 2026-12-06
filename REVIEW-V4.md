# Yelloweye v4: Performance, Security and Telemetry Review

TachTech Detection Engineering · Review · 22 November 2026

Scope: the reference sensor in `sensor/` (kernel programs, loader, daemon), its outputs (files and syslog), and the Sentinel queries and functions in `sentinel/`. Order as requested: performance and optimization, then security, then whether the telemetry is logged correctly. Everything below ran in one sandbox: kernel 6.18.44, x86_64, 2 vCPUs, a shared and noisy VM. Nothing ran in Azure.

Tags: [VERIFIED: source], [INFERENCE: basis], [ASSUMPTION: basis], [SPECULATION]. "Sandbox" as a source means a result in `exec-corpus/results/v4/`.

## Bottom line

1. **Performance.** With all modules on, the sensor adds 13 to 18 ns to a syscall it has no interest in, 2.5 to 2.7 µs to an exec, about 0.5 µs to a file event, and uses about 1.9 µs of CPU per event in user space. Per-event CPU is 20% lower than at the start of this round. Batching ring-buffer wakeups is the one setting that matters: without it the same exec workload costs 25 times the CPU. [VERIFIED: sandbox]
2. **Security.** Nine weaknesses were closed and tested. The syslog transport stays forgeable by any local user (section 2.5), so files remain the transport to build detections on. Four weaknesses remain in the sensor and cannot be closed at the syscall level: a second thread can make the sensor miss or misname a file event (it won 14 to 43% of create races and 1 to 25% of delete races across eight test runs), io_uring file operations are invisible, symlinked paths are logged as passed, and a process can fake a syscall result unless `--verify-entry` is on. All four are measured in the acceptance test. Where the sensor can tell, the output says so (`object_mismatch`, `SyscallFiltered`, `PathSource`); io_uring leaves nothing. [VERIFIED: sandbox]
3. **Telemetry.** 4,154 expectations across 32 activities: 0 failures in four configurations (default, `--verify-entry`, unprivileged account with two capabilities, old-kernel snapshot path). Files and syslog carried the same 4,613 events. Under overload every lost event is counted: written plus reported lost equals what the load generator did, to the event. [VERIFIED: sandbox]
4. **Two things I found late and fixed.** The silence and integrity queries were windowed on the sensor's own clock, so setting the host clock defeated both; they now use arrival time. And ATT&CK v19 (April 2026) replaced T1562.001 with T1685, so the detection write-up uses the current ID. [VERIFIED: sources in sections 2.2 and 3.4]
5. **Not proven.** One kernel, one architecture, no systemd, no Azure. The list is in the self-review.

## 1. Performance and optimization

### 1.1 What the sensor costs

**Syscall tax.** The file, network and kernel modules attach to the raw `sys_exit` tracepoint, which runs after every syscall on the host. `bench/syscall-tax.py` measures that directly: `getpid()` and a 1-byte read in a pinned loop, configurations interleaved so drift hits each equally, 13 passes of 3,000,000 calls. The figure is the median of per-pass differences against "no sensor". Three runs, the first on an intermediate build:

| Configuration | getpid, added ns | 1-byte read, added ns |
|---|---|---|
| process module only | +6.5, -0.6, -1.9 | +1.4, -1.8, -1.3 |
| all modules | +13.6, +13.2, +18.3 | +18.7, +10.1, +9.7 |
| all modules, `--verify-entry` | +44.4, +25.8, +35.1 | +26.6, +22.1, +13.4 |

The process module hooks no syscall, and measures as zero. The no-sensor `getpid` itself took 96 to 117 ns on this VM, so run-to-run spread is about 10 ns. Read the table as "about 15 ns per syscall, about 30 with `--verify-entry`". [VERIFIED: sandbox, `bench-syscall-tax-run1.md`, `-run2.md`]

**Kernel programs.** Average run time from `kernel.bpf_stats_enabled=1`, which itself adds 20 to 40 ns per run:

| Program | When | ns per run |
|---|---|---|
| `ye_sys_exit` | a syscall the sensor ignores | 32 to 35 |
| `ye_sys_exit` | file create and delete loop, events produced | 333 to 348 (306 before this round) |
| `ye_sys_exit` | the same loop, rate limit holding most events back | 81 to 96 |
| `ye_sys_enter` | every syscall, with `--verify-entry` | 29 to 42 |
| `ye_exec` | each exec: argv, path, credentials | 2,500 to 2,700 |
| `ye_fork`, `ye_exit` | each fork, each exit | 560 to 1,170, 490 to 720 |
| `ye_tcp_state` | each TCP state change | 71 to 103 (one run at 505) |

A file event costs about 0.5 µs in the kernel, up from about 0.45: that is the price of the object validation added in this round (section 2.2). An exec on this VM takes about 1 ms, so `ye_exec` is about 0.3% of it. [VERIFIED: sandbox, `bench-sensor-run1.md`, `-run2.md`]

**User space.** CPU used by `ye-kern` plus `yelloweyed`, per event written:

| Workload | Before | Now | Wakeup per record |
|---|---|---|---|
| file events (600,000 in a loop) | 2.42 µs | 1.90 to 1.93 µs | 4.3 to 6.0 µs |
| TCP events (120,000) | 2.08 to 2.42 µs | 1.42 to 1.92 µs | 8.5 µs |
| exec and exit (18,000) | 5.55 µs | 3.9 to 4.4 µs | 113 to 117 µs |

At 1,000 events a second the sensor uses about 0.2% of one core. The last column is the same sensor with `--wake-bytes 0`, where the kernel wakes the reader for every record. The default of 65,536 bytes is what keeps the cost flat. The exec row is coarse: CPU time is read in 10 ms ticks over a short run. [VERIFIED: sandbox]

**Capacity and loss.** 600,000 file events in a tight loop with the rate limit off: none dropped, on the default 8 MiB ring. With the default limit (500 per second per process, burst 2,000) the same loop had 593,157 events held back and counted. [VERIFIED: sandbox]

**What I could not measure.** Added latency on open, create, connect, fork and exec. The no-sensor baseline for the create loop moved between 4.5 and 12.6 µs from run to run, which is larger than any effect of the sensor. Only the wakeup-per-record case stood out of that noise: create 14 to 15 µs against 7 to 8, connect 24 to 25 µs against 12. Measure these on real hardware before quoting them. [VERIFIED: sandbox]

**Volume.** In the benign and build runs an event averaged 911 bytes on disk and 535 billable bytes (FileCreated 536, ProcessCreated 942, heartbeat 998). 200,000 events per host per day is about 0.107 GB per host per day. [VERIFIED: `sentinel/tools/volume_estimate.py` over sandbox output]

### 1.2 Optimizations made

| Change | Before | After |
|---|---|---|
| JSON string encoder: lookup table, plain ASCII runs copied in one piece | 162 ns per string | 61 to 63 ns, no allocation |
| Redaction: literal pre-filter decides which regular expressions run at all | 15 to 16 µs per command line | 2.9 to 3.1 µs |
| Decode, attribute, redact and render one record | 1.74 µs | 1.23 to 1.34 µs, 7 allocations |
| Loss counters read from a memory-mapped BPF array | about 200 `bpf()` calls a second when idle | none |
| Timestamps: fixed-layout formatter | part of the pipeline figure | |
| Ring reserve: file events may not use the last 25% of the ring | a file flood pushed out all process events (0 of 100 kept) | 100 of 100 kept |
| Syscall handlers as global BPF functions | verifier hit the 1,000,000 instruction limit after two more handlers | 148,880 instructions for `ye_sys_exit` |

[VERIFIED: sandbox, `go test -bench`, stress run]

### 1.3 Considered and not done

- **Direct BTF pointer reads instead of `BPF_CORE_READ` in the tracepoint programs.** Saves roughly 100 ns per event. [INFERENCE: one fewer helper call per field] Not done: the helper form loads on every verifier version, and the kit has only seen one kernel.
- **`Kern` block in every heartbeat.** 382 of a heartbeat's 1,120 bytes describe the loader and never change after start. Sending them only with the start heartbeat would save about 0.55 MB per host per day at the default interval. Not done: `sensor-health.kql` reads them from the newest heartbeat, and the saving was 0.5% of volume in the sample. Worth doing in yelloweye.
- **Capturing argv beyond 4,095 bytes.** Not done: more text for the redactor to get wrong. `ArgvBytes` records the true length.
- **`--verify-entry` on by default.** Not done: it doubles the syscall tax. Turn it on for hosts where forged events matter more than 15 ns per syscall.

### 1.4 Query review

Reviewed against Microsoft's KQL guidance: filter on datetime columns first, prefer case-sensitive operators, filter before parsing JSON, use `lookup` when the right side is small. [VERIFIED: https://learn.microsoft.com/kusto/query/best-practices and https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-best-practices]

| Query | Finding | Change |
|---|---|---|
| `reportid-gaps.kql` | sorted a full day of all hosts' events and walked it with `prev()` | two aggregations and a `lookup`; duplicates counted separately; newest 15 minutes left out; 2 minutes of slack at the window edges |
| `sensor-silence.kql` | read every event of 7 days to find the newest per host | reads heartbeats only; decides on arrival time |
| `LinuxDeviceTimeline` | `=~` on DeviceName; `ProcessTraced` shown with an empty command line | `==`; detail fixed |
| new: `sensor-health`, `sensor-integrity`, `sensor-loss`, `sensor-rate-limited`, `reportid-gaps-locate` | | filter on `ActionType` before `parse_json` |
| new: `LinuxSensorEventsSyslog(lookback)` | a computed `TimeGenerated` cannot limit a scan | the function filters the Syslog table's own time column, with slack |

Whether the new gap query is cheaper could not be measured without a workspace. [INFERENCE: it replaces a global sort with hash aggregation]

## 2. Security review

### 2.1 Method

STRIDE over the parts that hold or move data: kernel programs and maps, `ye-kern`, `yelloweyed`, the ring buffer, the output files, the syslog path, and the queries that judge the sensor's health. Each finding was reproduced with a test that fails when the fix is removed. Trust boundaries: unprivileged processes on the host are hostile; root on the host can always blind or forge, so for root the goal is that it shows.

### 2.2 Closed in v4

| # | STRIDE | Weakness | Fix | Evidence |
|---|---|---|---|---|
| 1 | Spoofing | `ptrace` target logged as the number the caller passed, which is a pid inside the caller's namespace | target taken from the kernel's own list of the caller's tracees | `kern_ptrace_ns` 3 of 3 |
| 2 | Spoofing | the object behind a returned descriptor was assumed (memfd, BPF program, accepted socket, created file) | the object is checked; a mismatch is flagged or reported with the process | `file_fdswap`, unit tests |
| 3 | Tampering | root could rewrite the sensor's maps: syscall table, rate limit, configuration | every map except the ring buffer is frozen | 9 maps refuse update and writable mapping |
| 4 | Tampering | another process reading the ring buffer took events without a trace | submitted and received are compared; the difference is reported | 913 taken, 913 reported |
| 5 | Repudiation | TCP simultaneous open, `O_TMPFILE` then `linkat`, hard links and symlinks produced no event | handled; reported as `FileCreated` with `Unnamed`, `HardLinkOf`, `SymlinkTarget` | `file_link` 11 of 11, `net_selfconnect` 2 of 2 |
| 6 | Denial of service | a file flood filled the ring and process events were lost | ring reserve | stress: 100 of 100 against 0 of 100 |
| 7 | Denial of service | one malformed record could stop the daemon; the process cache grew without bound | `recover()` with a counter; cache capped at 131,072 with eviction | fuzzing: 2.4 million executions, no failure; unit tests |
| 8 | Tampering, repudiation | output: a full disk overstated loss and silenced the sink for up to an hour; the syslog sink changed the event other sinks still had to write; group-writable output directory accepted | exact accounting and self-recovery; shortening works on a copy; directory and file checks | full disk: 206 written + 1,374 counted = 1,580 |
| 9 | Repudiation | the silence and integrity queries trusted `TimeGenerated`, which the host sets; a clock set ahead hid a dead sensor, a clock set back hid tampering | both decide on `ingestion_time()` | health run: both evasions reported, both controls blind |

Finding 9 rests on two documented behaviours: Azure Monitor keeps a `TimeGenerated` up to two days old or one day ahead of the time of receipt [VERIFIED: https://learn.microsoft.com/en-us/azure/azure-monitor/logs/log-standard-columns], and Microsoft's own pattern for late data in scheduled rules filters on `ingestion_time()` [VERIFIED: https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay]. It was tested in the query models, not in a workspace.

### 2.3 Open, and why

All of these come from hooking the syscall instead of the kernel operation; the first two rows are the same weakness seen from two sides. The fix is the fentry or BPF LSM level, which this sandbox refuses to load, so it is not shipped.

| Weakness | Measured | What the output shows |
|---|---|---|
| A second thread replaces a just-returned descriptor before the sensor reads it | sensor beaten in 14 to 43% of 3,000 creates, over eight runs (median 34%) | creates made with `O_CREAT\|O_EXCL`: an `object_mismatch` report naming the process. Other creates: nothing. A swapped-in descriptor that itself carries the "created" mark: a wrong `FileCreated` |
| A second thread rewrites the path string between the kernel's read and the sensor's | wrong name in 1 to 25% of 300 deletes, over eight runs (median 4%) | nothing; `PathSource: syscall_arg` marks every such path as caller-supplied |
| Paths through symlinks, and `link/../name` | always | the name as passed, not where the file was |
| io_uring OPENAT and UNLINKAT | always | nothing [VERIFIED: sandbox; the same blind spot was shown against commercial sensors, https://www.theregister.com/2025/04/29/linux_io_uring_security_flaw/] |
| seccomp or a tracer returns success for a syscall that never ran | always | default: the forged event, marked `SyscallFiltered`. With `--verify-entry`: an attributed `syscall_skipped` instead |

The race rates are lower bounds from a 2-vCPU VM; published work makes such races reliable. [VERIFIED: https://infocondb.org/con/def-con/def-con-29/phantom-attack-evading-system-call-monitoring] Two more, by design: root can stop the sensor, unload its programs or write its own events file, and UDP, file content changes and argv past 4,095 bytes are not collected.

### 2.4 Hardening checks

`sensor-security/sensor-hardening.sh`, 15 of 15. After start neither process holds a capability, whether started as root or as uid 994 with CAP_BPF and CAP_PERFMON; either capability alone fails to load the programs; killing either process leaves nothing attached; a planted symlink is not followed; all 55 syscalls the sensor makes are inside the unit's filter; `systemd-analyze security` rates the unit 0.9. [VERIFIED: sandbox, `sensor-hardening.md`] The older checks still pass: harness leaves the host unchanged 37 of 37, tooling refuses unsafe paths 29 of 29.

### 2.5 The syslog path

- Log Analytics removes every semicolon from syslog messages. [VERIFIED: https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-syslog] A command line such as `sh -c 'a; b'` would arrive changed. The sensor writes the JSON escape `\u003b` for every semicolon in syslog output, and `parse_json` restores it. A semicolon in the header's host name is replaced.
- journald keeps 10,000 messages per 30 seconds per service by default, rsyslog's imjournal 20,000 per 600 seconds, and rsyslog cuts messages at 8 KiB. [VERIFIED: https://www.freedesktop.org/software/systemd/man/253/journald.conf.html, https://docs.rsyslog.com/doc/reference/parameters/imjournal-ratelimit-interval.html, https://www.rsyslog.com/doc/rainerscript/global.html] The sensor keeps messages under 8,000 bytes and counts what it shortens. It cannot see what a relay drops afterwards: `reportid-gaps.kql` can. Files are the lossless transport; syslog is the convenient one.
- AMA forwards local syslog to itself over TCP 127.0.0.1:28330 with a 25,000-message queue. [VERIFIED: same AMA page] None of the relay behaviour was tested here.
- **Open, by design: syslog events can be forged by any local user.** `/dev/log` accepts a message with the tag `yelloweye` from anyone (`logger -t yelloweye -p local0.info '{...}'`), and the parser can only select by tag. A forger can add events and heartbeats; the events file can be written by root only. [INFERENCE: from how local syslog works; not exercised against AMA] A forged event has to guess `SensorBootId` and collides with real `ReportId`s sooner or later, which `reportid-gaps.kql` shows as `DuplicateRows`, but that is a tripwire, not authentication. Use the file transport for anything a detection depends on.

## 3. Is the telemetry logged correctly?

### 3.1 Against the original ask

| Asked for | Delivered | Evidence | Open |
|---|---|---|---|
| view Linux events the way Defender shows them | Defender column names; `LinuxDeviceProcessEvents`, `FileEvents`, `NetworkEvents`, `LinuxDeviceTimeline` | type-checked against the schema | not run in a workspace |
| load a module that logs those syscalls | `--modules process,file,network,kernel`, each one separately testable | 32 activities, 0 failures | one kernel |
| output to a log file | hourly JSON Lines, 0640 | 4,613 records, 0 contract errors, 0 warnings | |
| syslog that can go to Sentinel | syslog sink; parser function with the table's 46 columns and types | 4,613 of 4,613 messages identical to the file events; schema equality checked by the analyzer | AMA, rsyslog and journald not exercised |

### 3.2 Acceptance results

`exec-corpus/telemetry/run.sh` performs 32 activities with known ground truth and compares. An expectation is a positive (this event, these fields, exactly once), a negative (no event for a failed call), or an evasion attempt.

| Configuration | Pass | Fail | Known gap | Phantom | Race lost | Skipped |
|---|---|---|---|---|---|---|
| default | 2,721 | 0 | 7 | 12 | 1,113 | 3 |
| `--verify-entry` | 2,945 | 0 | 7 | 17 | 889 | 3 |
| uid 994, CAP_BPF + CAP_PERFMON | 2,804 | 0 | 7 | 9 | 1,030 | 3 |
| snapshot fallback forced | 2,785 | 0 | 7 | 18 | 1,049 | 3 |

Pass and race-lost move against each other from run to run because the races are races. "Phantom" is an event that should not exist; all are the known ones of section 2.3. The three skipped need IPv6 or loadable modules, which the sandbox lacks. The 16 whole-run checks passed in all four: one JSON object per line, contract clean, ReportId 1 to N with no gap, heartbeats at start and stop, self-check passed, zero loss counters, every event names its process, paths absolute, planted secrets absent from every output byte, syslog equal to files. [VERIFIED: sandbox, `telemetry-*.md`]

By area, default run:

| Area | Activities | Result |
|---|---|---|
| process | fork, exit, argv edge cases, credential change, argv and comm overwritten after exec, pid namespace | 24 pass; 1 gap (argv past 4,095 bytes) |
| file | create, mount crossing, hostile names, 3.7 KB paths, delete, rename, chmod, chroot, 32-bit syscalls, link, symlink, io_uring, races | 0 fail; gaps and phantoms as in 2.3 |
| network | TCP connect, accept, listen, refused, IPv4-mapped, simultaneous open, io_uring | 17 pass; 1 gap (UDP); 2 skipped (IPv6) |
| kernel | memfd, ptrace, ptrace across pid namespaces, BPF load, module load | 13 pass; the module-load event itself skipped (no module support) |

### 3.3 Loss accounting

`telemetry/stress.sh`, 20 of 20. One process creates and deletes 50,000 files under the default limit: 1,118 creates written plus 48,882 held back equals 50,000, and the same for deletes; the process is named. With the reader stopped and a 1 MiB ring: 17,197 creates dropped and counted, and all 100 programs run during the flood were logged. Without the reserve: none of the 100. [VERIFIED: sandbox, `stress.md`]

### 3.4 Health queries

Six queries tell an operator whether telemetry is complete: gaps in transit (plus one that locates a gap), what the sensor lost and why, who hit the rate limit, sensors gone silent, sensors tampered with, and a one-row-per-host summary. No KQL engine runs in a sandbox, so each query was (a) parsed and type-checked with Microsoft's analyzer and (b) run as a Python model over real sensor output from 12 situations (`telemetry/health.sh`): 48 checks, 45 pass, 0 fail, 2 blind by design, 1 informational. 26 of 26 faults planted in the models made the score fail. The two alert candidates are written up in `sentinel/queries/ADS-sensor-health.md`, mapped to ATT&CK T1685 (Defense Impairment). ATT&CK v19 retired the Defense Evasion tactic and the T1562 IDs in April 2026. [VERIFIED: https://attack.mitre.org/techniques/T1685/, https://attack.mitre.org/resources/updates/updates-april-2026/]

The two blind cases: events lost at the very end of a session leave no gap (the silence query covers it), and seccomp-faked syscalls are not reported without `--verify-entry`.

## 4. What changed in the kit

| Path | Change |
|---|---|
| `sensor/` | new: the reference sensor, its unit tests, fuzz targets, mutation check, unit file, installer, README |
| `exec-corpus/telemetry/` | new: acceptance (`run.sh`), loss accounting (`stress.sh`), health queries (`health.sh`), benign workload |
| `exec-corpus/sensor-security/sensor-hardening.sh`, `maptamper.c` | new |
| `exec-corpus/bench/sensorbench.py`, `syscall-tax.py` | new |
| `exec-corpus/dev/telemetry_mutations.py`, `health_mutations.py` | new: fault injection for the two scorers |
| `sentinel/queries/` | gap and silence queries rewritten; five new queries; ADS write-up |
| `sentinel/functions/LinuxSensorEventsSyslog.kql`, `tools/gen_syslog_parser.py` | new: the syslog transport |
| `sentinel/tools/query_model.py` | new: the queries as Python, for testing |
| `sentinel/tools/kqlcheck/kqlcheck.js` | knows the Syslog table; checks the parser returns the table's columns |
| `sentinel/tools/redaction.py`, `validate_events.py`, `gen_events.py` | one false positive fixed (`-u text:text` outside curl); relative-path warning covers the right columns; synthetic heartbeats carry the real fields |
| `exec-corpus/results/v4/` | every result quoted here |

Earlier results (`results/`, `results/v2`, `results/v3`) are unchanged.

## 5. Running it

On a lab VM, as root, from a root-owned copy of the kit (bash and fish identical):
```bash
cd /opt/yelloweye/sensor && sudo ./build.sh
cd ../exec-corpus
sudo ./telemetry/run.sh
sudo ./telemetry/stress.sh
sudo ./telemetry/health.sh
sudo ./sensor-security/sensor-hardening.sh
```
`DEPLOY-AND-TEST.md` phase 2b has the packages, the other configurations and what a pass looks like.

## 6. Self-review

**Assumptions.**
- "Syslog sent into Sentinel" means the same JSON in a syslog message, parsed at query time by a function. [ASSUMPTION: stated when this round started; an ingestion-time split in the DCR would be the alternative and was not built]
- Build decisions were mine to take. Each is listed in 1.3 or 2.3 with the reason.

**Most likely to be wrong.**
- The health queries. A Python model that agrees with me is not the Kusto engine. `ingestion_time()`, `lookup` and `arg_max` behave as documented, and I have not seen them run on this table.
- Anything about kernels other than 6.18. The snapshot fallback was forced by a flag, not by an old kernel.
- The latency story for everything heavier than a bare syscall: the VM could not resolve it.
- The race rates. They are what two rarely-concurrent vCPUs produced.

**Failure modes to watch on a real host.**
- A build on Arch-family systems will likely link `ye-kern` dynamically. [ASSUMPTION: static libelf and zlib archives are usually absent there]
- `selfcheck_failed` will fire whenever the ring is full of file events. That is correct and will look like noise until capacity is sized.
- With journald in the path, the syslog transport loses events above 10,000 per 30 seconds unless the unit's rate limit is lifted.

**Not tested.** fentry and BPF LSM hooks (the sandbox refuses them), IPv6, kernel module loading, arm64, any kernel but 6.18.44, kernels before 5.18 and before 5.19 on real kernels, systemd as service manager (watchdog, notify), journald and rsyslog rate limits, AMA, Azure, Secure Boot and lockdown. The stand-in for `ingestion_time()` in the models is "arrives when written".

**Defects found in my own tooling this round.** A generator that skipped an ABI constant without failing the build; a scorer that was off by one because of who created a file; a fault-injection script that overwrote the real result file with a failing one (hence `--no-report` in `health_score.py`); and a build that embedded its own directory in the BPF object, so a rebuild elsewhere gave different files. All four are fixed. After the last fix two builds in different directories are byte-identical, and every test that executes the loader was rerun on that build. The benchmarks were not: the disassembly of the programs is identical before and after, only embedded file names changed.

## References

Microsoft: [KQL best practices](https://learn.microsoft.com/kusto/query/best-practices) · [advanced hunting best practices](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-best-practices) · [standard columns](https://learn.microsoft.com/en-us/azure/azure-monitor/logs/log-standard-columns) · [ingestion delay in scheduled rules](https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay) · [syslog collection with AMA](https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-syslog) · [Syslog table](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/syslog)

Linux: [seccomp filter](https://www.kernel.org/doc/html/v6.6/userspace-api/seccomp_filter.html) · [journald.conf](https://www.freedesktop.org/software/systemd/man/253/journald.conf.html) · [rsyslog imjournal rate limit](https://docs.rsyslog.com/doc/reference/parameters/imjournal-ratelimit-interval.html) · [rsyslog global parameters](https://www.rsyslog.com/doc/rainerscript/global.html)

Threat reporting and frameworks: [ATT&CK T1685](https://attack.mitre.org/techniques/T1685/) · [ATT&CK v19 release notes](https://attack.mitre.org/resources/updates/updates-april-2026/) · [Talos on TeamTNT](https://blog.talosintelligence.com/teamtnt-targeting-aws-alibaba-2/) · [Unit 42 on Rocke](https://unit42.paloaltonetworks.com/malware-used-by-rocke-group-evolves-to-evade-detection-by-cloud-security-products) · [Phantom Attack, DEF CON 29](https://infocondb.org/con/def-con/def-con-29/phantom-attack-evading-system-call-monitoring) · [io_uring blind spot](https://www.theregister.com/2025/04/29/linux_io_uring_security_flaw/)
