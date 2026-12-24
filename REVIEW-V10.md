# Yelloweye v10: More Kernels, More Event Types, and a Configuration File

TachTech Detection Engineering · Review · 24 December 2026

Scope: the whole kit. Five questions: does the sensor run on as many distributions and kernels as possible; what is wrong with its security; what can be faster; which of the activity Defender for Endpoint shows on Linux is missing; and can an operator decide what is logged, and in which form, before it goes to a SIEM. The versions are `yelloweyed` ref-0.6.0 with `ye-kern` 0.4.0, wire ABI 3.

Tags: [VERIFIED: source], [INFERENCE: basis], [ASSUMPTION: basis], [SPECULATION]. "Sandbox" as a source means a file in `exec-corpus/results/v10/`, "lab" the table `exec-corpus/results/v10/kernel-lab.md`.

## Bottom line

1. **It was started on 35 distribution kernels, 3.10 to 7.3, on x86_64 and arm64.** v9 had run on one. On 29 of them every module runs; on the other six, which cannot run the BPF programs, a new fallback reports processes, changed credentials and logons (section 1) [VERIFIED: lab].
2. **Two independent reviews found 30 defects, and 30 were fixed**: 15 in the C and BPF code, 15 in the Go code and the installer. Most were in code written for this version, five were older. The heaviest: high bits in a system call's argument hid a `bpf()` or raw socket call, and `install.sh` stopped without a word on a kernel that can run only part of the programs (section 2). The defects `REVIEW-V8.md` had left open are fixed too.
3. **There are 45 event types where v9 had 17.** New: logons, failed logons, account and group changes, UDP flows, DNS queries, reads of credential files, files opened for writing, owners and capabilities of files, mounts, namespaces, kexec, clock and host name, and containers by id (section 3).
4. **One JSON file says what is logged and what it looks like**: a profile, a switch per event type, filters, repeats, watched files, and for each output its columns, names, added fields, or the Elastic Common Schema (section 4). What is switched off is switched off in the kernel.
5. **More is recorded, and it costs less in the daemon and more at a file open.** The daemon needs 1,565 ns for a record (v9: 2,084). A system call the sensor has no interest in costs what it did. Opening a file for reading costs 50 to 60 ns more than under v9 and creating one 70 to 80, which is the price of the two new file event types (section 5).
6. **What was not tested is listed in section 7.** The largest item: the lab boots a distribution's kernel with the kit's own user space. The distributions' own systemd, PAM and SELinux policies have not met the sensor, and arm64 ran in an emulator.

## 1. Kernels

The lab (`exec-corpus/kernel-lab/`) downloads a distribution's kernel package, boots it in QEMU with a small initramfs, runs the sensor and the acceptance test's activities in it, and scores the events outside. A kernel passes when every expected event is there and none is wrong.

| Kernel | What runs | How |
|---|---|---|
| 5.18 and later; RHEL 9 and 10 | every module | as in v9 |
| 5.8 to 5.17, with BTF | every module. v9 had no file events before 5.11 | a second variant of the system call programs that keeps its notes in a hash map where the kernel has no task storage |
| RHEL 8.4 and later (4.18; tested with the AlmaLinux and Rocky Linux builds) | every module. v9 refused | the same variant; file creations come from two kprobes, because this kernel does not say in the open file whether it was created |
| 7.0 and later | every module | see below |
| 3.10 to 5.7, and kernels without BTF | processes, credentials, logons | `--fallback`: the kernel's proc connector, and `/proc` |
| arm64 | the same | a build of its own; `sensor/build.sh aarch64` makes it on an x86_64 host |

**Linux 7.0 made tracepoint programs preemptible.** When a task is preempted inside a program, the kernel skips that program for every other task on the CPU until the first one is back. v9 would lose events there, and an attacker with a low-priority process can stretch the gap. The programs now switch preemption off for the time they run, where the kernel offers that, and each has a second copy behind the first that does the work when the first was skipped. On the 7.x kernels in the lab the acceptance test then has no failure. The kernel's count of skipped programs cannot tell which of them the second copy made up for, so the heartbeat reports it under another name, `RecursionMissesAtMost`, and not as a loss.

**Installing.** `install.sh` asks the loader what the kernel can do and installs the drop-in that fits: ambient capabilities, root with a bounding set for systemd before 246, a unit without the newer settings for systemd 219, or the fallback.

## 2. Security

Two reviewers read the code without seeing each other's findings or the author's opinion. One had the C and BPF side, one the Go side and the installer. Each finding was then checked against the code before it was changed. The column "since" says whether v9 had the defect.

### 2.1 Kernel programs and loader

| # | Weight | Defect | What changed | Since |
|---|---|---|---|---|
| 1 | High | Arguments the kernel takes as 32 bits were compared as 64. `bpf(0x100000005, ...)` loaded a program without an event, and so did a raw socket or anything through `int 0x80` | arguments are cut to what the kernel uses, for each call and for the 32-bit entry | v9 or older |
| 2 | High, 7.0+ | A network interrupt inside the first copy of the TCP program made the second copy drop another process's connection | the mark between the copies names the socket and the change of state | v10 |
| 3 | High, RHEL 8 | On overlayfs a new file was reported as modified, and an existing one could be reported as new | the kprobes moved to where the kernel ties a new file to its name | v10 |
| 4 | High | A datagram to an IPv6 address with the same leading bytes hid an IPv4 destination from the "already reported" table | the address family is part of the key | v10 |
| 5 | Medium | A process that binds a port below its peer's counted as a server that answers, and its flows were not reported | such flows are reported as a sample and marked; the rest is counted (`UdpReplies`) | v10 |
| 6 | Medium | `setxattrat` (Linux 6.13) and three x32 numbers were missing; an attribute name that vanished during the call hid a change of capabilities | the numbers are in the tables; a name that cannot be read is reported as a mismatch | v10 |
| 7 | Medium, fallback | A process could make a read from its `/proc` entry hang and stop the sensor; another program could switch the proc connector off unnoticed | a child process reads `/proc` and is given one second; the loader checks every few seconds that its own test event arrives | v10 |
| 8 | Medium | The startup snapshot filled the ring buffer in one go and could push out live events | it is read in small steps, and an incomplete one is reported as incomplete | v9 or older |
| 9 | Medium | A loop of `setfsuid` could fill the ring buffer, the share reserved for process events included | every type except processes and the loading of kernel code has a limit per process and stays out of the reserve | v9 or older |
| 10 | Medium, 7.0+ | The UDP programs had no second copy, and one program that could not load switched the protection off for all | second copies for UDP; the protection is only given up if the process programs need it, and then reported | v10 |
| 11 | Low | A third program in the same process, or a file on another btrfs subvolume, could be taken for one already reported | the key has the count of programs the process ran and the address of the inode | v10 |
| 12 | Low | `--check` said "ready" where logons could not be read | the check opens the audit socket too | v10 |
| 13 | Low | With `--verify-entry` a forged return value above 0 passed | any success without the call having run counts | v9 or older |
| 14 | Low | The rate limit let several times its rate through when threads raced | the arithmetic no longer underflows | v9 or older |
| 15 | Low | A `sendto` with an address length of 0 reported old stack contents as a peer | the length is checked first | v10 |

### 2.2 Daemon, configuration and installer

| # | Weight | Defect | What changed | Since |
|---|---|---|---|---|
| 1 | High | `install.sh` ended silently when the loader's check answered with anything but "ready" | the answer is read whatever the exit code | v10 |
| 2 | High | A malformed query to port 53 was dropped without a trace | it is a `DnsQuery` with the marker `MalformedName` | v10 |
| 3 | High | The profile's own filter for files written by system programs also dropped writes to unit files, udev rules, autostart entries and `.ssh` | the filter has exceptions for places that start programs, never applies to `/proc` and `/sys`, and a filter by path does not match a process in a user namespace of its own | v10 |
| 4 | High | Any process without a login id can give itself one, and that was reported as a logon of root | only a login program in a system directory counts as one; anything else is `LoginUidSet` | v10 |
| 5 | Medium | A watched file reached under another path was dropped and counted nowhere | counted (`OpensNotWatched`), and written with a marker when the process has its own user namespace | v10 |
| 6 | Medium | High bits in the flags of `mount` hid it | cut to 32 bits, as the kernel does | v10 |
| 7 | Medium | `--check-config` said "fine" about options the service then refused | every option is checked; an unreadable file is reported and the built-in settings are used | v10 |
| 8 | Medium | Two changes to one account within a moment became one event, and changing a uid was called a change of password | the operation and its result are part of the comparison, and the event type follows the operation | v10 |
| 9 | Medium | The source of a mount can hold a password and was written as it was | it is redacted like a command line | v10 |
| 10 | Low | Six kinds of mistake in a configuration file passed without a word (a name twice in different case, `null`, unknown members, a network with host bits, and others) | each is an error that names the line | v10 |
| 11 | Low | A user could choose the unit name that is reported | the outermost unit is reported | v10 |
| 12 | Low | A second session that read the same secret counted as a repeat; the table of repeats had no limit in bytes | the session is part of the comparison; 32 MB | v10 |
| 13 | Low | An output with a list of event types of its own looked as if events had been lost | what an output was not to get is counted (`WithheldByOutput`), and `ReportId` cannot be dropped | v10 |
| 14 | Low | Added ECS fields could collide with real ones, and columns without an ECS name were lost | collisions are refused; such columns are written under `yelloweye.` | v10 |
| 15 | Low | One failed password was two events, one from PAM and one from sshd | one | v10 |

### 2.3 What v8 had left open

The empty host name (4.1), `accept` through `socketcall` (4.2), `SecureBits` (4.3), the replaced descriptor of `fchmod`, the relocation count of `--check-btf`, `RingHighWater` for the interval instead of since the start, and the points about the test tools in 4.5 are fixed. `ContainerId` and `FileModified`, which were in the contract and not written, are written.

`--check-btf` had one more defect, found while the lab used it: it called a good kernel unfit, because it counted lookups that are for other kernels as missing.

### 2.4 Privileges

The service has one capability more, `CAP_AUDIT_READ`, which lets it listen to audit messages and nothing else [VERIFIED: https://man7.org/linux/man-pages/man7/capabilities.7.html]. It no longer has a network namespace of its own, because the kernel sends these messages only in the host's; `IPAddressDeny=any` and the list of address families keep it off the network. `systemd-analyze security` rates the unit 1.6 of 10 for that, 0.1 more than v9. A service that is to have the smaller set runs with `--modules process,file,network,kernel` and a drop-in without the capability. As before, both processes drop every capability after start, except in the fallback, where the loader keeps `CAP_SYS_PTRACE`: without it `/proc` does not say which program another account runs.

The configuration file is trusted input that can blind the sensor. It is refused when it or its directory belongs to anybody but root or the sensor's own account, or can be written by others, and when it is a symbolic link. What it leaves out is in every heartbeat: `ConfigHash`, `ActionsOff`, `FilteredByRule`.

## 3. Event types

The list is in `README.md`, "Event types". What was added follows what Defender's tables have for the same activity (`DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents`, `DeviceLogonEvents`, `DeviceEvents`) and what Linux intrusions touch.

- **Column names are Defender's** where its documentation has one [VERIFIED: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicelogonevents-table and the pages of the other four tables]. **Values of `ActionType` for Linux are not in that documentation.** `ProcessCreated`, `FileCreated`, `ConnectionSuccess`, `LogonSuccess` and `LogonFailed` are its words; `SensitiveFileRead`, `DnsQuery`, `LoginUidSet`, `FileOwnerChanged` and others are this kit's [ASSUMPTION: chosen by the pattern of the documented ones].
- **Logons come from the messages sshd, login, sudo, su and the account tools send to the kernel's audit log**, which the kernel passes on to any listener. auditd need not be installed, needs no rules, and is not disturbed. On a host without auditing, logons are derived from new session numbers.
- **`FileModified` is one event for a file and a program within a minute**, not one for each write.

## 4. Configuration

`/etc/yelloweye/yelloweyed.json`; everything has a default, and with no file the sensor behaves like the file `install.sh` puts there. `README.md`, "Configuration", describes every entry, and a test of the daemon builds each example of that chapter.

Three things keep the volume down, and each is counted:

1. **Not asked for**: a switched-off type is not collected in the kernel, so it costs next to nothing.
2. **Repeats**: the same connection, read or write of the same program within a window is one event with a count.
3. **Filters**: conditions on columns, by name and pattern, `drop` or `keep`, the first match decides. There are no regular expressions: a pattern of stars and question marks takes bounded time whatever the command line holds.

Before v10 the way to change the output was a data collection rule in Azure, after the events had been paid for in transport. Now each output has a shape: columns to keep or leave out, other names, added fields, `AdditionalFields` as an object, or ECS. The default is the Defender form, so existing queries keep working.

## 5. Cost

| Measured | v9 | v10 |
|---|---|---|
| Daemon, one record from frame to line | 2,084 ns, 7 allocations | 1,565 ns, 5 allocations |
| System call of no interest | 35 ns (41) | 35 ns (41) |
| Open for reading, a file nobody watches | 37 ns (39) | 89 ns (100) |
| Open that creates a file | 60 ns (70) | 131 ns (150) |

The first row is the daemon's benchmark; the others are the time the program `ye_sys_exit` ran for one call, as the kernel counts it (`exec-corpus/bench/exit-cost.py`): the lowest of 30 passes, the median in brackets, on a virtual machine [VERIFIED: sandbox, `bench.md`]. The time for an open is spent on the question whether the file is on the watch list; the kernel asks a 4,096-bit filter of names first, which answers for nearly every file. With `SensitiveFileRead` and `FileModified` switched off this work is not done.

**A start takes longer.** From the start of `yelloweyed` to the first heartbeat, with the snapshot written, it takes 0.25 s where v9 took 0.14 s: there are more programs to load. On a kernel that refuses one of the programs it is about 1 s, because the loader then loads each program alone to find the one at fault. This sandbox's kernel is such a one; none of the 29 kernels in the lab that run every module is. Nothing is reported for that time except what the startup snapshot finds still running. [VERIFIED: sandbox, five starts each]

What made the daemon faster in spite of more columns: the time stamp is formatted once for each millisecond, file modes are written without a loop, and the buffer for `AdditionalFields` starts at the size most events need.

## 6. Tests

| Test | Result |
|---|---|
| 35 distribution kernels, the telemetry acceptance test in each | no failure |
| Telemetry acceptance on the sandbox host, three configurations | 4,237 expectations each, 0 failures |
| Loss accounting; syslog outages; rsyslog; health queries | 27 of 27; 53 of 53; 50 of 50 with rsyslog 8.2312; 57 checks, 0 fail |
| Diagnostics; hardening; lifecycle; installer | 68 of 68; 17 of 17; 5 of 5; 24 of 24 |
| The unit under systemd 255 | 46 of 46 |
| Unit tests of the daemon, also with the race detector | 101 pass |
| Planted bugs | 170 of 170 caught (daemon); 12 of 12 tried of 63 (loader and diagnostics) |
| Fuzzing, 12 targets | no failure in 2.5 million executions |
| Sentinel side, offline | 30 of 30, Microsoft's Kusto analyzer included |

Output and conditions: `exec-corpus/results/v10/README.md`, which also lists what was not run again.

**Two things the planted bugs brought to light in this round.** Nothing tested that a configuration file of another account is refused, although the code did it, and six more of the new pieces had no test that would notice their absence: repeats kept apart by session, the end of the repeat window, `AdditionalFields` as an object, the count of failed attempts beyond the logon table, the doctor's word on backport kernels, and the unit that started a container. They have one now.

## 7. What was not tested, and what stays open

- **A distribution's own user space.** The lab uses the distribution's kernel and nothing else of it. sshd, PAM, sudo and useradd were tested with recorded and constructed messages in the format of Ubuntu and RHEL, not on a RHEL host.
- **SELinux and AppArmor policies, lockdown `confidentiality`, Docker, Kubernetes, a live Azure Monitor Agent, a real systemd 219 or 239, arm64 hardware.**
- **This sandbox's kernel has no kprobes and refuses the two UDP programs.** The tests on this host ran with UDP events switched off; the UDP and DNS events were tested in the lab.
- **Known limits, by design of the hook level**: see `README.md`, "Known gaps". The ones that matter most for detections: file operations through io_uring are not seen (that a process has a ring is); DNS over TCP, TLS or HTTPS is not decoded; paths of deletes, renames and mode changes are as the caller wrote them; `mount_setattr` and namespaces made by `clone` are not reported; log messages about logons say what their sender wants, and the sender is in the event.
- **The fallback is a fallback.** It reads about a process a moment after the kernel mentions it. A process that lives shorter than that, or rewrites its command line at once, is reported without it or with the forged one.

## 8. Upgrading from v9

`README.md`, "Upgrading", has the steps. The Sentinel table gets four columns, and the functions and queries know the new event types: deploy that side again. Queries written for v9 run unchanged. One thing to look at: `balanced`, the default profile, writes more types than v9 did. `minimal` is closer to v9's volume.
