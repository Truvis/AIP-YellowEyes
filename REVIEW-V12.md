# Yelloweye v12: In the Place of auditd, and Six Reviews

TachTech Detection Engineering · Review · 25 December 2026

Scope: does everything in the kit work and hold; can the sensor take the place of auditd, with as many raw details as there are and a way to leave out what nobody wants; and what does that cost. The versions are `yelloweyed` ref-0.8.0 with `ye-kern` 0.6.0, wire ABI 4.

Tags: [VERIFIED: source], [INFERENCE: basis], [ASSUMPTION: basis], [SPECULATION]. "Lab" as a source means a file in `exec-corpus/results/v12/`.

## Bottom line

1. **The sensor can take auditd's place.** One command reads the audit rules a host has, turns them into the sensor's configuration, stops auditd and leaves auditing on without rules; another gives the place back (section 1) [VERIFIED: lab, `replacing-auditd.md`].
2. **What the usual baselines look for is covered.** With the example rules for the STIG, OSPP, PCI DSS and NISPOM, 106 of the 109 keys that auditd wrote for 70 acts are on the sensor's events too, and the other three are one harmless act (section 2) [VERIFIED: lab, `auditd-compare.md`]
3. **Everything is on as installed, with every raw detail**, and what is too much is taken away with a profile, by event type, or by rules on any column. There are 66 event types, 21 more than in v11 (section 3).
4. **To record the same, it costs a fraction of what auditd costs**: 1.35 µs more, and not 34.3 µs, for a program that creates a file and deletes it, and about a 17th of the processor time for whoever writes it down (section 4) [VERIFIED: lab, `cost.md`]
5. **Six reviews by readers who had not written the code found 113 defects**, eighteen of them serious, and 18 places where it could be cheaper. All but those named in section 7 are fixed, and the fixes of programs have tests that were shown to fail without them (section 5).

## 1. Replacing auditd

`sensor/replace-auditd.sh --show` prints what becomes of each rule and changes nothing. Without the option it does the following, in this order, so that there is no moment without a recorder: the configuration made from the rules is checked and put in place, the sensor is started with it, and only when it runs is auditd stopped and disabled. `/etc/audit` is not touched, and `--undo` starts auditd from it again.

It refuses where auditd sees more than the sensor would: on a kernel that cannot run the BPF programs, where another program gets its events from auditd, and where a rule asks for something the sensor does not record or was not understood. `--force` is for those who have read why, and it does not go as far as a host without either: with the sensor not running, auditd is not touched.

**What stays of auditing.** A small unit loads one rule at each start, `-a never,task`, and switches auditing on. Changes of the audit rules, of the firewall and of a network card's mode are reported by the kernel only while auditing is on; and that one rule is what takes the work for auditing out of every system call of every process [VERIFIED: https://github.com/torvalds/linux/blob/9d6d8bdd5ad5f97fc1894cdf89a6aeb3184d49d3/kernel/auditsc.c].

**On real distributions.** Eleven publishers' cloud images come with auditd running. In each the lab gave auditd four rules with keys and `-f 2`, put the sensor in its place, did it a second time, started the host again, took it back with `--undo`, did it once more with the one line, and removed the sensor. After each step it looked at what runs, what the kernel's auditing is set to, and whether the acts the rules are about have their keys. Ten images pass: Fedora 44, Rocky Linux 9, Oracle Linux 9, AlmaLinux 8, 9 and 10, Amazon Linux 2 and 2023, and openSUSE Leap 15.6 and 16.0. On the eleventh, CentOS 7, the script has to refuse, because its kernel cannot run the BPF programs, and it does [VERIFIED: lab, `replacing-auditd.md`].

**The panic flag.** Some baselines set `-f 2`: the kernel stops the host when it loses an audit record. Left like that with no daemon to take the records, a host would have stopped itself sooner or later. The script sets `-f 1` now, says that it did, and `--undo` puts the 2 back. One of the later reviews found this (section 5).

The lab found five defects of the script itself, all fixed:

- Run a second time, it took the one rule it leaves behind for the rules of the host and made a configuration without a single tag out of it. It counts rules that record something now.
- On AlmaLinux 10, whose image has auditd running without `auditctl` (a package of its own there), it said that there was nothing to replace.
- On Rocky Linux 9 it refused, because setroubleshoot is a plugin of auditd there. It mentions that now and goes on: the denials are events of the sensor.
- On Fedora 44 it once took auditd's unit for absent, stopped auditd without disabling it, and auditd was back after the next start. It asks systemd in another way now, looks afterwards whether auditd is disabled, and ends with an error if not.
- On openSUSE Leap 15.6 auditd's unit switches auditing off once auditd has ended, after the script had switched it on, so changes of the firewall and of audit rules were not reported until the next start. It is switched on again after that.

**What it is not.** A baseline that asks for auditd by name goes on asking for it. The README has the list of what auditd can do and the sensor cannot.

## 2. Does it see what auditd sees?

`exec-corpus/auditd/compare.py` lets both record the same 70 acts at the same time: auditd with a set of rules, the sensor with the configuration that `--from-audit` makes of them. A key that auditd has on an act and the sensor has not is a failure, unless it is on the list of known differences with its reason.

| Rules (auditd 3.1.2) | Rules loaded | Acts with a key from auditd | Keys on both sides | Only auditd | Only the sensor |
|---|---|---|---|---|---|
| STIG | 35 | 34 | 34 | 1 | 10 |
| OSPP v4.2 | 34 | 27 | 27 | 0 | 1 |
| PCI DSS v3.1 | 25 | 25 | 25 | 1 | 3 |
| NISPOM | 35 | 21 | 20 | 1 | 7 |
| containers (41) | 4 | 5 | 5 | 0 | 5 |
| injection (42) | 7 | 2 | 2 | 0 | 6 |
| networking (71) | 1 | 7 | 1 | 6 | 0 |

"Only auditd" is one act in the first four: a program that asks for the state of the clock (`adjtimex` without a change), which `SystemTimeChanged` is not about. In the last it is connections to Unix sockets that are on no list. "Only the sensor": the kernel stops at the first rule that fits, and the sensor gives an event the key of every one. Two more files (32, 43) are about things none of the acts does.

Of the 235 rules in the files that the audit project ships with auditd, `--from-audit` says about each what becomes of it: 173 covered, 45 partly, 11 settings of auditd with nothing to do, 3 not covered (every system call that ends in `EINVAL`, and failures of `close`) and 3 exceptions not carried over. Of the STIG's 36 rules 32 are covered and 4 partly. An earlier state of this said "covered" for 209 of them. The events were the same, but it kept quiet about what an event type leaves out of a call: a time service's small adjustments of the clock, a debugger's single requests, files in `/proc` that no list names. It says so now, rule by rule.

**Exceptions.** A rule that says `never` turned into a filter that dropped more than auditd left out: what was refused as well, a whole event type for one of the calls behind it, and also where a rule before it asked for the same. Now only what can be said exactly is dropped, and the list names what is still reported.

What auditd recorded and v11 did not, and what covers it now:

| auditd | Now |
|---|---|
| Refused calls (`-F exit=-EACCES`, `-EPERM`) | `FileAccessDenied`, `OperationDenied` |
| Directories, device nodes, truncation, times, attributes and ACLs | `DirectoryCreated`, `DirectoryDeleted`, `FileCreated` for nodes, `FileModified` with `Truncated`, `FileTimesChanged`, `FileAttributesChanged` |
| Any file read (`-p r`) | `SensitiveFileRead` for what is on the watch list, `FileRead` for everything (off until asked for) |
| Signals, `process_vm_readv`, `clone` into new namespaces, connections to Unix sockets | `ProcessSignaled`, `ProcessMemoryRead`, `NamespaceChanged`, `UnixSocketConnected` |
| Any system call by number | `"syscalls"`: `SystemCall` with the arguments and the result |
| SELinux, AppArmor and seccomp; services; audit rules; firewall; promiscuous mode | `SecurityPolicyDenied`, `SecurityPolicyChanged`, `ServiceStarted`, `ServiceStopped`, `AuditConfigChanged`, `FirewallRulesChanged`, `PromiscuousModeChanged` |

And three that neither auditd's usual rules nor v11 had: `RawDeviceOpened` (a disk, `/dev/mem` or flash opened past the file system), `TerminalInputInjected` (`TIOCSTI`) and `FileOpenedByHandle`.

## 3. Everything on, then less

The profile `verbose` is the default now. It has every event type but `FileRead`, no rules and no counting of repeats, and each event has its raw details: inode, device, owner and mode of a file, the flags it was opened with, all ids and the capabilities of the process, the thread, and the SHA-256 of programs. `balanced` and `minimal` are one word away, and `"detail": "basic"` leaves the raw details out of any of them.

The same work, written with each profile, and by auditd with the rules for the STIG at the same time [VERIFIED: lab, `volume.md`]:

| Work | minimal | balanced | verbose, detail basic | verbose | auditd with the STIG rules |
|---|---|---|---|---|---|
| unpack 500 files and delete them | 1006 events, 758 KB (14 KB compressed) | 1510 events, 1143 KB (21 KB compressed) | 2514 events, 1961 KB (35 KB compressed) | 2514 events, 2576 KB (43 KB compressed) | 1502 events, 1100 KB |
| compile and link 10 C files | 74 events, 84 KB (4 KB compressed) | 126 events, 115 KB (5 KB compressed) | 138 events, 128 KB (6 KB compressed) | 138 events, 158 KB (7 KB compressed) | 16 events, 15 KB |
| 100 commands of a shell script | 101 events, 115 KB (4 KB compressed) | 203 events, 159 KB (6 KB compressed) | 203 events, 159 KB (6 KB compressed) | 203 events, 194 KB (7 KB compressed) | 0 events, 0 KB |
| 500 TCP connections, both ends | 1001 events, 870 KB (12 KB compressed) | 1002 events, 870 KB (12 KB compressed) | 1002 events, 870 KB (12 KB compressed) | 1002 events, 1062 KB (15 KB compressed) | 0 events, 0 KB |
| one event on average | 857 bytes | 824 bytes | 828 bytes | 1058 bytes | 752 bytes |

The raw details make an event about a quarter larger (828 to 1,058 bytes). Compressed, as shippers send it, that is between 15 and 52 bytes an event for work like this, because so much repeats.

Limits were needed with that, and v11 had none: the event files stay under 4 GB and leave 256 MB of the disk free whatever happens (the oldest hour goes, and the heartbeat says so), a single column is cut at a length and marked, and the memory of the sensor has a ceiling.

**Hunting queries.** `sentinel/queries/hunting/` has 13, each with the events it has to find and those it must not, run by an interpreter for KQL over the syntax tree of Microsoft's own parser. They are where the new event types become findings: [`README.md`](README.md#sentinel-integration) has the list with ATT&CK techniques.

## 4. What it costs

| Operation | nothing | auditd, STIG rules | auditd, rules for about what Yelloweye reports | Yelloweye as installed | Yelloweye without the limit for one process |
|---|---|---|---|---|---|
| a system call that does nothing (`getppid`) | 80 ns | 160 ns | 180 ns | 97 ns | 95 ns |
| `read` of one byte | 111 ns | 197 ns | 187 ns | 125 ns | 122 ns |
| `open` and `close` of a file | 550 ns | 915 ns | 925 ns | 762 ns | 703 ns |
| the same with `O_CREAT` | 567 ns | 971 ns | 16.0 µs | 832 ns | 826 ns |
| create and delete a file | 4.55 µs | 21.1 µs | 38.8 µs | 5.22 µs | 5.90 µs |
| a TCP connection to the same host | 10.4 µs | 11.2 µs | 21.5 µs | 11.4 µs | 11.9 µs |
| `fork`, `exit`, `wait` | 138 µs | 126 µs | 188 µs | 149 µs | 146 µs |
| start `/bin/true` | 1.24 ms | 1.15 ms | 1.43 ms | 1.17 ms | 1.28 ms |

The numbers are the fastest of 15 rounds each, because everything else on a machine only makes them slower. auditd is 3.1.2 and writes to its log without waiting for the disk (`flush = NONE`). The column "rules for about what Yelloweye reports" is [`auditd/as-verbose.rules`](exec-corpus/auditd/as-verbose.rules).

As installed, the sensor reports up to 500 events a second of one kind from one process, after a burst of 2,000, and says who was cut short; the loops for files and connections go far beyond that. The last column has that limit off (`--rate 0`), so that both write everything: then two events for a file that comes and goes cost its program 1.35 µs with Yelloweye and 34.3 µs with auditd, and the recording programs 6 and 99 seconds of processor time for a million files. Starting processes varies by more from round to round than either adds, except for auditd with the longer rules.

With the few rules of the STIG auditd is cheap for whatever they are not about, and still slows every system call of every process by 80 ns, against 17 ns.

What was made cheaper, measured with the same benchmark before and after:

| | v11 | v12 |
|---|---|---|
| The programs of the kernel side, added to a system call that is nobody's business (`getppid`) | 27 ns | 17 ns |
| The same, added to `open` and `close` of a file that is only read | 196 ns | 212 ns |
| Taking secrets out of a usual command line | 3.8 µs | 0.33 µs |
| A text into JSON | 75 ns | 50 ns |
| The daemon's whole work for one record | 1.71 µs | 1.91 µs |

The last row went up: a record is looked at for more now (limits for each column and member, names that must not break the JSON, more columns that rules can ask for).

One proposal was dropped: collecting events longer before they are written to disk. The kernel side wakes the reader once 64 KiB are waiting or 100 ms have passed, so there is little left to collect.

## 5. What the reviews found

Four reviewers read a part each and tried to break it: the daemon, the kernel programs with the loader, the installer with the shipper, and the Sentinel side with the documents. When their findings were fixed and the new event types were in, two more read what had been written since: one the kernel side, one the daemon and the scripts. They found 30 more, six of them serious (13 to 18 below).

| # | Weight | Defect | What changed |
|---|---|---|---|
| 1 | High | Any account could flood the ring with forged events about BPF programs: that call had no rate limit | it has one, like the others, and the notice that names the process |
| 2 | High | While somebody floods the host the loader never came back from emptying the ring: no statistics, no audit messages, no signal to stop | it takes a share at a time |
| 3 | High | A path seen through another process's mount namespace (`/proc/PID/root/etc/shadow` of a container) was reported as a path of the host | such paths are marked, and rules that leave out by path do not apply to them |
| 4 | High | `LogonSuccess` for programs of services that change their login id | only what opens sessions for people makes a logon; the rest is `LoginUidSet` |
| 5 | High | The command line of a running process was read without a limit at the start | 4,096 bytes, like everywhere else |
| 6 | High | Nothing limited the size of the event files | see section 3 |
| 7 | High | Passwords in command lines: of the 85 lines in the new list of cases v11's rules left the secret in 50 (`--db-password X`, `MYSQL_PWD=X`, `curl -su user:X`, `redis-cli -a X`, passwords with spaces), and they changed harmless ones such as `date -u +%H:%M` | the rules were rewritten in the sensor and in Sentinel, with one list of cases for both |
| 8 | High | The query for holes reported missing events on hosts where nothing was missing, because counted repeats carry an older time | such rows no longer decide where a window begins |
| 9 | High | Emptying a log was dropped by the default rules | it is an exception to them, in every profile |
| 10 | High | A second deployment to Sentinel did not replace the functions, for want of an `etag` in the request [INFERENCE: from Microsoft's specification of the interface; not tried against Azure] | the request has it |
| 11 | High | A shipper to an object store never caught up after an outage, once more than 512 MB were waiting | while more than 20 MB wait, an object ends at 1,000 events at the latest, so the many open ones stay small: 220 MB from three days take it at most 128 MiB of memory (826 MiB without the change), 2 GB took 72 MB |
| 12 | High | The shipper's own watchman started a program every second, which the sensor then reported: about 130,000 events a day | the loop does its work with what bash has itself and starts two programs a minute |
| 13 | High | New in v12: the events of 32-bit programs that use the one call for all sockets could carry the arguments and the result of another call | they come from the call itself |
| 14 | High | A file emptied by opening it for reading with `O_TRUNC` had no event | `FileModified` with `Truncated` |
| 15 | High | A file could be emptied unseen within a minute after the same process had opened it in a harmless way: the second time was a repeat | what empties a file has a window of its own |
| 16 | High | New in v12: after auditd was replaced, a host with `-f 2` could stop itself | section 1 |
| 17 | High | New in v12: `AdditionalFields` was cut in the middle of its own JSON when a name was full of control characters, and as an object that made the whole line unreadable | it is never cut; each member in it is, by the length it has when it is written |
| 18 | High | New in v12: exceptions of auditd (`never`) dropped more than auditd did | section 2 |

Twenty of the findings are about the installer and the shipper. The rest of them, in short: removing the sensor left the shipper and its secrets behind when the destination had a dot or a capital letter in its name; a proxy broke signing in to Google and Microsoft; a relay lost events while the destination refused them, and now closes its port; an update of the programs on a full disk could leave none; an update never reached the shipper; a share that was not mounted took the events into its empty directory; and `get.sh` had one exit code for "no events yet" and for "no shipper at all".

Smaller ones, by area:

- **Daemon.** A truncated path no longer matches a rule that drops. A dead output is reported once a minute and not every second. A clock that is set back does not silence repeats. Half a line left by a crash is closed before the next event. The cache of hashes looks at the change time of a file. An unknown parent has no invented ids. A process that leaves the cache is not confused with the one that gets its number.
- **Kernel programs.** Opening a watched secret for reading and writing is a `SensitiveFileRead` too. DNS queries sent in several pieces are read. A socket that listens without having been bound has its port. 32-bit programs on arm64 no longer turn an error into a success. The end of a process is reported once. An alarm that records were stolen from the ring is given only when they cannot still be on their way.
- **From the last two.** Whoever fills the disk no longer makes the sensor delete the events of the last 24 hours. A stolen key put at a path below `/proc` in a namespace of its own is a watched file again. A signal to another process, or typing into another terminal, is not a repeat of the one before. `O_CREAT|O_DIRECTORY` no longer hides a new file. No kind of audit message can crowd out the others. The name of a firewall table, or a command line that systemd quotes, cannot pass for who did it. Hashing programs takes at most a quarter of every second. One login cannot push the processes of others out of the sensor's memory. A thread cloned into namespaces of its own, DNS names sent in crumbs, and disks and input devices with numbers given out at start are reported.
- **From the tests on the finished build.** Of a script on a command line, the `;` or `&&` right behind a password went away with the password, so the log showed two commands as one (found by fuzzing). On a file system of a few megabytes the space ran out before the sensor looked again, and an event was cut in the middle. And the change of row 11 did nothing for Azure Blob Storage, nor did a refused event get its small requests there: the shipper has Vector check a changed configuration first, and without its secrets Vector finds fault with every one for Azure. It reads them now (228 MB waiting: 827 MiB of memory before, 126 MiB after), and the journal says when a changed configuration is not taken.
- **The loader** puts a filter on its own system calls once the programs are attached. The unit allows neither asynchronous I/O nor the kernel's keys, and no program but the two of the sensor can be executed in it.
- **Sentinel.** The health queries tell two hosts with the same name apart, count an event that arrives twice once, and sort by severity. `sensor-missing.kql` finds hosts with an Azure Monitor Agent and no sensor. Over syslog the two queries that go by arrival time could not work as the runbook said; the parser has a column for it now.

## 6. Tests

All of it ran on the build that is in `sensor/bin`, except for three files that say so (`volume.md`, `cost.md` and `auditd-compare.md` are from a build a few hours older).

| What | Result | File |
|---|---|---|
| Real distributions: the one line, a login, 31 kinds of acts, a shipper, a restart, an update, the removal | 23 of 23 images (21 releases, two of them also on arm64), 946 checks, 0 wrong | `distributions.md` |
| In the place of auditd on real distributions | 11 of 11 images, 575 checks, 0 wrong | `replacing-auditd.md` |
| 35 kernels of distributions, 3.10 to 7.3 | 35 of 35 without a failure: 29 run every program, 6 the fallback | `kernel-lab.md` |
| The same acts seen by auditd and by the sensor | 9 sets of rules, 146 rules, 70 acts each: 114 keys on both sides, 9 only auditd has, all with a reason that is known | `auditd-compare.md` |
| Every event type, column by column | 4,335 expectations, 0 wrong; as an account without root and with `--verify-entry` too | `telemetry-default.md` |
| Settings | 11,628 configurations checked, 125 mistakes tried, 67 live runs that cover every pair of 29 settings, here and on Ubuntu 24.04: 0 wrong | `config-matrix.md` |
| Shipper | 60 of 60: 15 destinations in 20 set-ups, in both formats, with two versions of Vector; every event arrived | `shipping.md` |
| Events a destination refuses, and planted bugs in `run.sh` | 14 of 14: held up for the time that is set, then passed over with what shared a request with it, and the rest arrives. `guard.py`: 24 of 24, and 36 of 36 planted bugs caught | `shipping.md` |
| Other agents: Fluent Bit, the OpenTelemetry Collector, rsyslog and Filebeat | 4 of 4 agents in both formats: every event arrived | `agents.md` |
| Load, outages, real syslog servers | 27 of 27, 53 of 53, 97 of 97 | `stress.md`, `syslog-outage.md`, `receivers.md` |
| Failures at the start, signals, the doctor; hardening; start and stop | 68 of 68, 18 of 18, 5 of 5 | `diagnostics.md`, `sensor-hardening.md`, `sensor-lifecycle.md` |
| Installer and unit | 50 of 50 against stand-ins, 46 of 46 and 59 of 59 under systemd 255 | `install-selftest.md`, `sensor-systemd.md`, `oneline.md` |
| Containers | 12 of 12: seen from the host, and the sensor in a container on Debian and Alpine | `docker.md` |
| KQL | 171, 36 and 165 passed, 0 failed; 63 checks of the health queries: 60 pass, 0 fail, 2 blind by design, 1 informational | `kit-selftests.txt`, `health-queries.md` |
| Planted bugs: does a test notice? | 283 of 283 caught (daemon), 63 of 63 (loader and diagnostics); 34 of 34 (acceptance test), 39 of 39 and 141 of 141 (queries) | `fault-injection.txt` |
| Fuzzing | No failure in 6.5 million executions | `kit-selftests.txt` |
| Documents | 692 checks (381 links, 165 options, 77 shell blocks, 36 shipper settings, 15 configurations, 18 documents for leftovers): 0 wrong | `docs-check.txt` |

Output and conditions: [`exec-corpus/results/v12/README.md`](exec-corpus/results/v12/README.md), which also lists what was not run again.

## 7. What was not tested, and what stays open

- **A compliance baseline.** Whether an auditor takes the sensor's events for what a rule of auditd would have recorded is the auditor's decision. The STIGs name the audit service.
- **What auditd sees and the sensor does not**, on purpose or for its cost: every call of a program whatever it does, failures other than a refusal, keystrokes, `close`, the requests of a debugger after it has attached. The list is in `README.md`, "What auditd can and Yelloweye cannot".
- **File work through io_uring.** `IoUringCreated` says who has a ring; what is done with it to files is not seen.
- **No live Azure, no account at a SIEM vendor, no Azure Monitor Agent, no Kubernetes, no real hardware.** The lab emulates the processor. The request that replaces functions at a second deployment was checked against Microsoft's specification only.
- **Defender for Endpoint and the sensor on one host** were not tried together.
- **Signed BPF programs.** The sensor's have no signature. The kernel can check one, and loads programs without one as before [VERIFIED: https://www.kernel.org/doc/html/latest/bpf/signing.html]. A security policy that insists on signatures would refuse them [INFERENCE: not tried].
- **All destinations of the shipper run under one account.** A service cannot open the secrets of another, but that is no wall against somebody who has taken one of them over.
- **A relay** (syslog in, SIEM out) can lose events while its destination refuses them, because syslog cannot be asked again.
- **The one line trusts GitHub**, as in v11: the checksums show damage and not who made the kit. Signed releases need a key that somebody keeps.
- **There is no test run on GitHub** for changes to this repository. The tests that need no root (`go test`, the Sentinel side, the documents) would fit into one.
