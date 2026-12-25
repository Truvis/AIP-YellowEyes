# ADS: sensor silenced, sensor tampered with

Two analytics over the sensor's own health events, written in the Alerting and Detection Strategy layout. Queries: `sensor-silence.kql`, `sensor-integrity.kql`. Supporting views that are not alerts: `sensor-health.kql`, `sensor-loss.kql`, `sensor-rate-limited.kql`, `reportid-gaps.kql`.

Tags: [VERIFIED: source], [INFERENCE: basis], [ASSUMPTION: basis], [SPECULATION].

## Real-world reference

Intruders with root on Linux hosts stop, kill and uninstall the host's security and monitoring agents before doing anything noisy.

- Cisco Talos describes TeamTNT shell scripts that kill agent processes, stop and disable agent services through `systemctl` and `init.d`, remove agent packages with `yum` and `apt-get`, and switch kprobes for the agent's functions on or off. The targets named are Alibaba's aegis, aliyun-service and cloudmonitor, Tencent's qcloud agents and the BMC Helix agent. The post gives this in prose; the decoded script is linked from it, not shown. [VERIFIED: https://blog.talosintelligence.com/teamtnt-targeting-aws-alibaba-2/]
- Unit 42 describes Rocke malware uninstalling five cloud security and monitoring products by following the vendors' own uninstall procedures. [VERIFIED: https://unit42.paloaltonetworks.com/malware-used-by-rocke-group-evolves-to-evade-detection-by-cloud-security-products]
- ATT&CK lists TeamTNT under Disable or Modify Tools for disabling and uninstalling cloud monitoring agents. [VERIFIED: https://attack.mitre.org/techniques/T1685/]

No public report describes an attack on an eBPF sensor's ring buffer, or a process faking syscall results to mislead a syscall-level sensor. Those two signals are built on mechanisms, not incidents: any root process can open a BPF map by id and read a ring buffer (reproduced with `maptamper steal`), and a seccomp filter can return success for a syscall "without executing the system call". [VERIFIED: https://www.kernel.org/doc/html/v6.6/userspace-api/seccomp_filter.html] [SPECULATION: that an intruder would bother]

## Categorization

ATT&CK v19: T1685 Disable or Modify Tools, tactic Defense Impairment (TA0112). [VERIFIED: https://attack.mitre.org/techniques/T1685/] In v18 and earlier this was T1562.001 under Defense Evasion; v19 retired that tactic and merged T1562, T1562.001 and T1562.006 into T1685. [VERIFIED: tactic split, https://attack.mitre.org/resources/updates/updates-april-2026/] [INFERENCE: the merge of the three IDs is from secondary reporting on the release; the T1685 page does not name its predecessors]

## Observables, from the reporting to this sensor

| Reported procedure | What this sensor emits |
|---|---|
| `systemctl stop` or `disable` of the agent, package removal | `ProcessCreated` for the command while the sensor still runs, then a last `SensorHeartbeat` with `Reason: stop`, then nothing |
| agent process killed | SIGTERM: as above. SIGKILL of `yelloweyed`: no last heartbeat. SIGKILL of `ye-kern`: last heartbeat with `Reason: kern_exit` |
| kprobes switched off under the agent | processes, files, TCP and kernel events go on, because they come from tracepoints [INFERENCE: the kprobes switch disarms kprobes only]. UDP, DNS and the messages about logons and accounts come through kprobes on kernels without fentry (arm64 before Linux 6.4 among them) and would go quiet there without a `selfcheck_failed`, because the self-check is about files. The self-check exists for the rest of this class: hooks disabled while the process lives give `selfcheck_failed` |
| host firewalled off, agent stopped, disk filled | heartbeats stop arriving; the last one has `Reason: interval` |

## Analytic 1: sensor silenced (`sensor-silence.kql`)

**Goal.** Know within 15 minutes that a host which was reporting has stopped, and whether it said goodbye.

**Strategy.** A dead man's switch. The sensor writes a heartbeat every minute. The query takes each host's heartbeats of the last 7 days and reports the hosts whose newest heartbeat arrived more than 15 minutes ago, with the `Reason` of the last one.

**Technical context.** Silence is decided on `ingestion_time()`, not `TimeGenerated`. `TimeGenerated` comes from the host's clock, and Azure Monitor keeps a value up to a day in the future. [VERIFIED: https://learn.microsoft.com/en-us/azure/azure-monitor/logs/log-standard-columns] A root user who sets the clock ahead and then kills the sensor would otherwise keep the host looking alive until real time caught up.

**Required telemetry.** `SensorHeartbeat` events in `LinuxSensorEvents_CL` (or through `LinuxSensorEventsSyslog`, where `CollectorTime` takes the place of `ingestion_time()`). Nothing else.

**Test corpus and results.** Real output of the reference sensor, produced by `exec-corpus/telemetry/health.sh`, scored through the Python model of the query (`tools/query_model.py`). Sandbox, kernel 6.18.

| Case | Kind | Expected | Result |
|---|---|---|---|
| stopped with SIGTERM | positive | row, `LastReason` stop | pass |
| `yelloweyed` killed with SIGKILL | positive | row, `LastReason` interval or start | pass |
| `ye-kern` killed with SIGKILL | positive | row, `LastReason` kern_exit | pass |
| sensor running, 5 seconds and 14 minutes after its last event | negative | no row | pass |
| the same, 16 minutes after | control | row | pass |
| stopped and started again | negative | no row (2 sessions, 1 stop heartbeat) | pass |
| host clock set 20 hours ahead, then killed | evasion | row | pass |
| the same decided on `TimeGenerated` | control | no row: shows why arrival time is used | pass |

**Blind spots.**
- Root can append forged heartbeats to the events file, continuing the sequence. Nothing on the host can prevent that; the collector reads whatever is in the file. [INFERENCE: from the file-based design]
- On the syslog transport any local user can forge heartbeats, because anyone may write to `/dev/log` with the sensor's tag. Run this analytic on the file transport. [INFERENCE: from how local syslog works]
- A sensor that runs but sees nothing still sends heartbeats. That case belongs to analytic 2 (`selfcheck_failed`) and to `sensor-health.kql`.
- `LastReason` is taken from the heartbeat with the newest sensor timestamp. After a clock change it can be an older heartbeat. Silence itself is unaffected.

**False positives and tuning.** Planned shutdowns, decommissioned hosts, patch reboots longer than the threshold, agent or network outages. Join against a maintenance or asset list, or raise the threshold for classes of hosts. A `stop` during a change window is expected; a `stop` outside one is the interesting case. With a longer `--heartbeat`, raise the threshold to at least five intervals plus ingestion delay. [ASSUMPTION: ingestion delay of a few minutes for AMA file collection; measure it with `smoke-test.kql`]

**Validation.** On a lab host: `sudo systemctl stop yelloweyed`, then `sudo systemctl kill -s KILL yelloweyed` after a restart. Atomic Red Team's T1562.001 test 1 (Disable syslog: `systemctl stop rsyslog`, `systemctl disable rsyslog`) is the same procedure against another service; substitute the sensor's unit. [VERIFIED: test content as rendered at https://cyberbuff.github.io/TheAtomicPlaybook/tactics/defense-evasion/T1562.001.html; numbering in the current repository not checked]

**Response.** Check `LastReason`. For `stop`: who ran it. The sensor logged the command before it stopped, so look at `LinuxDeviceProcessEvents` on that host in the minutes before `LastHeartbeat` for `systemctl`, `pkill`, package managers. For no goodbye: is the host up (other log sources, cloud control plane), is the agent up. Treat an unexplained stop on a server as containment-worthy until explained. NIST SP 800-61 phase: Detection and Analysis.

**Related public content.** Elastic's "Attempt to Disable Syslog Service" watches for the stop command itself (`systemctl` with stop, disable or kill and a syslog unit name). [VERIFIED: https://www.elastic.co/guide/en/security/8.18/attempt-to-disable-syslog-service.html] That is the complement of this analytic, not a substitute: a command-line rule misses `kill` from a shell builtin, a glob, or a kill by a tool with another name; the heartbeat does not care how the sensor died. The command-line rule for this sensor is not in the kit.

## Analytic 2: sensor tampered with (`sensor-integrity.kql`)

**Goal.** Surface the five conditions in which the sensor itself says its picture is wrong.

**Strategy.** The sensor counts what leaves the kernel programs and what it receives, checks its own file events once per heartbeat, and validates the object behind each returned descriptor. A mismatch becomes a `SensorDropped` event with a `Reason`. The query selects the five integrity reasons, groups by host, reason and process, and assigns a severity.

| Reason | Meaning | Severity | Names a process |
|---|---|---|---|
| `unaccounted` | records were submitted by the kernel programs and never reached the sensor: another process read the ring buffer | High | no |
| `selfcheck_failed` | the sensor created and deleted a file and did not see both events | High | no |
| `syscall_skipped` | a syscall returned success without having run (needs `--verify-entry`) | Medium | yes |
| `proc_read_blocked` | on kernels without BPF programs only: reading about a process in `/proc` did not come back, which a process can bring about for itself | Medium | yes |
| `object_mismatch` | the descriptor returned by a create, a memfd, a BPF load or an accept held something else when examined | Low | yes |

**Technical context.** The window is on arrival time, following Microsoft's pattern for ingestion delay in scheduled rules. [VERIFIED: https://learn.microsoft.com/en-us/azure/sentinel/ingestion-delay] `TimeGenerated` only bounds the scan, at lookback plus 2 days, because Azure Monitor accepts a `TimeGenerated` up to 2 days older than the time of receipt. [VERIFIED: https://learn.microsoft.com/en-us/azure/azure-monitor/logs/log-standard-columns] A clock set back before the tampering does not move the events out of the window.

**Required telemetry.** `SensorDropped` events. `syscall_skipped` only exists when the sensor runs with `--verify-entry`.

**Test corpus and results.** Same method as analytic 1.

| Case | Kind | Expected | Result |
|---|---|---|---|
| a second thread swaps the descriptor of a create | positive | `object_mismatch`, process `ye-acts`, Low | pass (74 to 381 reports per run) |
| seccomp filter fakes `unlink` and `ptrace`, sensor with `--verify-entry` | positive | `syscall_skipped`, process `ye-acts`, Medium | pass (2 reports, about `ptrace` and `unlink`) |
| another process reads the ring buffer for 3 seconds | positive | `unaccounted`, High, count equals what was taken | pass (913 taken, 913 reported) |
| rate limit so small that the sensor's own test events are held back | positive | `selfcheck_failed`, High | pass |
| ordinary admin, backup and build activity (`benign.sh`) | negative | no row | pass |
| `go build` with a cold cache (multi-threaded file creation, 1,058 creates) | negative | no row | pass |
| one process creates and deletes 20,000 files (rate limited) | negative | no row: capacity loss is not tampering | pass |
| idle sensor | negative | no row | pass |
| host clock set 30 hours back, then the ring read | evasion | `unaccounted` reported | pass |
| the same windowed on `TimeGenerated` | control | no row: shows why arrival time is used | pass |
| seccomp-faked syscalls, sensor without `--verify-entry` | evasion | not reported | blind: the forged events are written, marked `SyscallFiltered` |

**Blind spots.**
- Without `--verify-entry` a faked result is logged as a real event with `SyscallFiltered: true` in `AdditionalFields`. Hunt on that flag instead; every process under seccomp or a tracer carries it, so it is context, not an alert.
- A descriptor swap on a create that did not use `O_CREAT|O_EXCL` is missed without a report. A swapped-in descriptor that itself carries the kernel's "created" mark yields a wrong `FileCreated`. Both need a hook on the operation, not the syscall.
- Root can unload the sensor's programs or kill it; that is analytic 1. Root can also stop the sensor, read nothing, and write its own events file.
- `selfcheck_failed` needs the file module. With `--modules` not including `file` there is no self-check.

**False positives and tuning.** None in the four negative runs, which is a small sample: 4,213 events. [VERIFIED: `exec-corpus/results/v4/health-queries.md`] Expect `selfcheck_failed` whenever file events are truly being lost: a ring buffer full of file events, or a rate limit below two events per heartbeat for the sensor itself. Both mean the sensor is blind for file events at that moment, so the alert is correct; fix the capacity. `object_mismatch` could come from a program that closes or replaces descriptors from another thread right after creating files. None was found; if one appears, exclude it by `InitiatingProcessFolderPath`.

**Validation.** `sudo exec-corpus/telemetry/health.sh` on a lab VM reproduces every row above against the installed build. No Atomic Red Team test covers these.

**Response.** `unaccounted`: something with root or CAP_BPF is reading the sensor's ring buffer. Look for `BpfProgramLoaded` and unusual root processes on that host around `FirstSeen`; treat the host's telemetry from that moment as incomplete. `selfcheck_failed`: check `sensor-loss.kql` for the same host first; without matching capacity loss, treat as tampering. `syscall_skipped` and `object_mismatch`: the row names the process; look at what it did before and after. NIST SP 800-61 phase: Detection and Analysis.

## What was and was not executed

The KQL was parsed and type-checked with Microsoft's Kusto.Language analyzer against the table schema (`tools/kqlcheck`). The logic was run as Python models over real sensor output: 63 checks, 60 pass, 2 blind by design, 1 informational, and 39 of 39 planted faults in the models made the score fail (`exec-corpus/dev/health_mutations.py`). The queries themselves were run over the same events by `tools/kqlcheck/kqlrun.js`, which follows Microsoft's documentation of the language, and returned the same rows as the models (`exec-corpus/telemetry/query_cross_check.py`). They have not run in a Log Analytics workspace. `ingestion_time()` in particular is modelled as "arrives when written", since nothing was ingested.
