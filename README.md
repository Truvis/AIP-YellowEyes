<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="branding/logo-light.svg">
  <img alt="Yelloweye" src="branding/logo-light.svg" width="480">
</picture>

# Yelloweye

**Yelloweye is an eBPF telemetry sensor for Linux that writes Microsoft Defender-shaped events for Microsoft Sentinel.** Kernel programs record process, file, network and kernel activity, what the kernel refused included, and the kernel's audit messages add logons, changes of accounts, services started, and what SELinux, AppArmor and seccomp denied. A small daemon with no privileges turns them into JSON Lines whose columns carry Defender for Endpoint names (`DeviceProcessEvents` style). As installed it logs everything it can see, with every detail, and one configuration file says what to leave out and what an event looks like before it leaves the host. It stands in for auditd as a source of events: [one command](#replacing-auditd) turns the rules a host has into its configuration. Azure Monitor Agent (AMA) then ships them into one Sentinel table, or the kit's own shipper takes them to another SIEM, a bucket or a queue. Yelloweye only watches: it never blocks, kills or changes anything on the host.

```bash
curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-YellowEyes/main/get.sh | sudo bash
```

That checks the host, installs the sensor as a service and starts it, on x86_64 and arm64, with systemd. With the events going to S3 as well (or [Splunk, Elastic, Kafka and eleven others](shipping/README.md)):

```bash
curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-YellowEyes/main/get.sh | sudo bash -s -- \
  --ship s3 --set S3_BUCKET=my-logs --set S3_REGION=eu-central-1
```

What a host needs, every option, and how to do it without piping a script into a shell: [`INSTALL.md`](INSTALL.md).

This repository holds the whole kit:

| Part | What it is |
|---|---|
| [`get.sh`](get.sh), [`INSTALL.md`](INSTALL.md) | The one-line installer, and the guide to it |
| [`sensor/`](sensor/) | The reference sensor: BPF programs, the `ye-kern` loader, the `yelloweyed` daemon, a hardened systemd unit and the installer |
| [`sentinel/`](sentinel/) | The Sentinel side: the custom table, the data collection rule (DCR), six Defender-shaped functions, a syslog parser, health queries, and tools that render, validate and deploy all of it |
| [`shipping/`](shipping/) | The way to everywhere else: a shipper for 15 kinds of destination (S3, Azure Blob, Google Cloud Storage, Kafka and Event Hubs, Splunk, Elastic, OpenSearch, LogScale, Google SecOps, Loki, Datadog, syslog, HTTP, a share, Sentinel without AMA), and configurations for Fluent Bit, Filebeat, the OpenTelemetry Collector, rsyslog and Splunk's forwarder |
| [`exec-corpus/`](exec-corpus/) | The evidence. A host-safe test corpus that measures what *any* Linux sensor sees and misses (strace, auditd, eBPF, snoopy and Yelloweye side by side), plus the sensor's acceptance, loss, outage, hardening and lifecycle tests, labs that boot real distributions and their kernels, and tests of every combination of settings and of every destination, with the result files |
| [`branding/`](branding/) | The name, the logo files, and the tools that draw and check them |

> [!IMPORTANT]
> **Status: kit v13 (2027-01-01). It has been tested in a lab, not run in production.** The sensor ran on 35 distribution kernels (3.10 to 7.3, x86_64 and arm64), and the one-line installer on the cloud images of 21 distribution releases with their own systemd, sshd, PAM and SELinux or AppArmor, all in an emulator. Every change is tested on GitHub as well, on Ubuntu 22.04 and 24.04 with their cloud kernels, x86_64 and arm64, and as a node of Kubernetes. What that does not cover: real hardware and load, a cluster of several nodes, a live Azure Monitor Agent, and the cloud services that the shipper was only tested against stand-ins for. Read [Known gaps](#known-gaps) first.

## Contents

- [Why Yelloweye exists](#why-yelloweye-exists)
- [How it works](#how-it-works)
- [Installation](#installation)
- [Configuration](#configuration), with [recipes](#recipes)
- [Output](#output)
- [Sending the events on](#sending-the-events-on)
- [Sentinel integration](#sentinel-integration)
- [Replacing auditd](#replacing-auditd)
- [Yelloweye compared with auditd](#yelloweye-compared-with-auditd)
- [Next to Defender for Endpoint](#next-to-defender-for-endpoint)
- [Testing and evidence](#testing-and-evidence)
- [Known gaps](#known-gaps)
- [Building from source](#building-from-source)
- [Upgrading](#upgrading)
- [Repository layout and documentation map](#repository-layout-and-documentation-map)
- [Licensing](#licensing)

---

## Why Yelloweye exists

Linux servers that do not run Microsoft Defender for Endpoint still need process, file and network telemetry in Sentinel. It should arrive in a shape that existing hunting content can use without a rewrite, and come with proof that it is complete. The existing options each fail one of those tests, and the kit measures how:

| Option | What goes wrong | Evidence |
|---|---|---|
| **snoopy** (`LD_PRELOAD` into every process) | Saw **8 of 30** exec methods. It missed `execvp`, `execl`, `posix_spawn`, `fexecve`, raw `syscall()`, fileless memfd execution, static binaries, Go and Python's `subprocess`, among others. It also costs about as much as auditd. | [`exec-corpus/README.md`](exec-corpus/README.md#sandbox-results-2026-11-22-kernel-61844-ubuntu-24045-glibc-239-musl-124-lockdownintegrity), [`SECURITY-AND-PERFORMANCE.md` §3.1](SECURITY-AND-PERFORMANCE.md#31-exec-storm-what-each-observer-costs) |
| **auditd** (Linux Audit) | Records what somebody has written a rule for, in the right order, and nothing before that: the STIG alone takes 36 of them. With one for programs it sees every exec (30 of 30), but under an exec storm it cost **16 to 20%** of throughput. One event is split across several records that share an ID, the output is not Defender-shaped, and only one daemon can own the kernel's audit socket. How to put this sensor in its place: [Replacing auditd](#replacing-auditd); what each does better: [the comparison](#yelloweye-compared-with-auditd). | [`SECURITY-AND-PERFORMANCE.md` §3.1](SECURITY-AND-PERFORMANCE.md#31-exec-storm-what-each-observer-costs) |
| **A generic eBPF script** (one perf-buffer record per event) | Under 2,000,000 opens, the workload dropped to **27%** of its normal speed and the sensor still **lost 2.9%** of events. | [`SECURITY-AND-PERFORMANCE.md` §3.2](SECURITY-AND-PERFORMANCE.md#32-open-storm-where-per-event-delivery-breaks) |
| **A naive eBPF sensor** (names read at syscall entry, `/proc` re-read for context) | Recorded the wrong file for **34%** of opens under a two-thread race (the "Phantom" TOCTOU attack). Re-reading `/proc` later reported an attacker's disguised command line (ATT&CK T1036.011). | [`SECURITY-AND-PERFORMANCE.md` §2.1 and §2.2](SECURITY-AND-PERFORMANCE.md#2-sensor-design-can-the-telemetry-be-trusted) |

Yelloweye was designed against those failures:

1. **Defender-shaped output.** Columns are named as in `DeviceProcessEvents`, `DeviceFileEvents` and `DeviceNetworkEvents`. A hunting query written for Defender runs against `LinuxDeviceProcessEvents` once the table name is changed, as far as it uses the columns both share, and [`defender-union.kql`](sentinel/queries/defender-union.kql) queries Defender-managed hosts and Yelloweye hosts together.
2. **Names come from kernel objects, not from attacker-controlled memory.** The executable comes from the file the kernel actually loaded, file names come from the `struct file` behind the returned descriptor, and argv is captured once, at exec, from the new process image.
3. **Every loss is counted.** Each event carries a per-start sequence number (`ReportId`), and anything the sensor drops is reported as a `SensorDropped` event with a reason. In the stress test, events written plus events reported lost equals what the load generator did, to the event.
4. **Least privilege.** Only `CAP_BPF`, `CAP_PERFMON` and `CAP_AUDIT_READ`, held only long enough to load the programs and open the audit socket. The process that parses untrusted bytes (argv, file names) holds no capability, and the process that touched the kernel does no parsing.
5. **It says what it cannot see.** On a kernel that cannot run everything, every heartbeat lists the event types that cannot arrive (`ActionsMissing`). Nothing is silently left out.
6. **Everything first, then less.** No rules have to be written to see something. What is too much is left out with a smaller profile, by event type, or by rules on any column, and every heartbeat says how much each rule dropped. A flood in one process uses up that process's own allowance. What is switched off is not even loaded into the kernel.
7. **Measured, not asserted.** Every measurement in this README links to the test and the result file in this repository that produced it. Facts about auditd and the kernel link to primary sources.

---

## How it works

### Architecture

```mermaid
flowchart TB
  subgraph kernel["Linux kernel"]
    direction LR
    TP["BTF tracepoints and function entries<br/>sched_process_exec / fork / exit, sys_exit,<br/>inet_sock_set_state, udp_sendmsg, module_load"] --> BPF["BPF programs<br/>yelloweye.bpf.o (CO-RE)"]
    BPF --> RB[("BPF ring buffer<br/>8 MiB, 25% kept free<br/>of file events")]
    AU["audit messages<br/>of PAM, sshd, useradd<br/>(read where they enter)"]
  end
  subgraph host["Host user space"]
    direction LR
    K["ye-kern (C, static)<br/>loads and attaches, freezes maps,<br/>then drops all capabilities"] -- "frames over a pipe" --> D["yelloweyed (Go, stdlib only)<br/>decode, attribute, redact, filter, count repeats,<br/>render; heartbeat, self-check; no capabilities"]
    C["/etc/yelloweye/yelloweyed.json"] -. "what to log, how it looks" .-> D
    D --> F["/var/log/yelloweye/<br/>events-YYYYMMDDHH.json"]
    D -. "optional" .-> S["syslog<br/>unixgram / tcp / udp"]
  end
  subgraph other["shipping/, or an agent you have"]
    direction LR
    V["yelloweye-ship@NAME.service<br/>an account of its own that<br/>can only read the files"] --> P["S3, Blob Storage, GCS, Kafka,<br/>Splunk, Elastic, LogScale, ..."]
  end
  subgraph azure["Collection (AMA on the host) and Sentinel"]
    direction LR
    AMA["Azure Monitor Agent"] --> DCR["DCR transform<br/>redacts again, drops FilePath"] --> T[("LinuxSensorEvents_CL")]
    T --> FN["LinuxDeviceProcessEvents<br/>LinuxDeviceFileEvents<br/>LinuxDeviceNetworkEvents<br/>LinuxDeviceLogonEvents<br/>LinuxDeviceEvents<br/>LinuxDeviceTimeline"]
  end
  kernel -- "ring buffer records" --> host
  host -- "AMA reads the event files" --> azure
  host -- "or: the shipper reads them" --> other
```

| Process | Language | Runs as | Job |
|---|---|---|---|
| `ye-kern` | C, static, with the BPF object embedded | Starts with `CAP_BPF`, `CAP_PERFMON` and `CAP_AUDIT_READ`, then holds no capability | Loads and attaches the programs, freezes the maps, opens the audit socket, copies ring-buffer records to its stdout as frames |
| `yelloweyed` | Go, standard library only, `CGO_ENABLED=0` | No capability; its child gets an empty environment | Decodes frames, attributes events to processes, redacts secrets, applies the configuration, writes JSON Lines and syslog, reports its own health |

Under systemd, the unit runs both processes as a dedicated `yelloweye` account. It sets `AmbientCapabilities` and `CapabilityBoundingSet` to the three capabilities, adds `NoNewPrivileges`, `ProtectSystem=strict`, no network (`RestrictAddressFamilies=AF_UNIX AF_NETLINK` and `IPAddressDeny=any`), `MemoryDenyWriteExecute` and `SystemCallFilter=@system-service bpf perf_event_open`. In v9 `systemd-analyze security` scored it 1.0 OK, against 9.4 UNSAFE for a naive unit ([`sensor/yelloweyed.service`](sensor/yelloweyed.service), [`SECURITY-AND-PERFORMANCE.md` §2.5](SECURITY-AND-PERFORMANCE.md#25-the-unit)).

### What each module records

Choose modules with `--modules` or `"modules"` in the configuration (default `process,file,network,kernel,logon`). Every event type can be switched by itself. Health events are always on. All 66 event types, with the profile that has them on and their details, are under [Event types](#event-types).

| Module | What it reports | Where it looks |
|---|---|---|
| `process` | Programs started and processes ended | `sched_process_exec`, `sched_process_fork`, `sched_process_exit` (tp_btf). Processes already running at start are read once with a BPF task iterator |
| `file` | Files and directories created (also hard links, symlinks, devices, pipes, `O_TMPFILE`), modified, truncated, deleted, renamed; changes of mode, owner, times, attributes, ACLs and file capabilities; reads of files that hold secrets, or of every file if asked; disks and `/dev/mem` opened directly; every one of these that was refused; and the same done through io_uring (Linux 6.0 and later) | `sys_exit` (tp_btf); for io_uring the beginning and the end of the kernel's own functions (fentry, fexit) |
| `network` | TCP connections out and in, failed ones, listening sockets; UDP flows and bound UDP ports; DNS queries with the name | `inet_sock_set_state` (tp_btf), `accept` and `bind` at `sys_exit`, the entries of `udp_sendmsg` and `udpv6_sendmsg` |
| `kernel` | memfd, ptrace, reads and writes of another process's memory, signals, changed credentials, BPF programs, kernel modules loaded and unloaded, kexec, mounts, namespaces, chroot, raw sockets, sockets of container engines, io_uring, the clock, the host name, any system call you name, and what was refused | `sys_exit`, `module_load` |
| `logon` | Logons, failed logons, changes of accounts and groups, services started and stopped; what SELinux, AppArmor and seccomp denied, and changes of their policy, of the firewall's rules and of the audit settings | The audit messages PAM, sshd, sudo, useradd, systemd and the like send to the kernel, read at the entry of `audit_receive`, whether auditing is on or not. What the kernel itself reports comes from its multicast group: denials always, the rest while auditing is on. auditd is neither needed nor disturbed |
| health | `SensorHeartbeat`, `SensorDropped` | The daemon |

Every event carries the acting process as `InitiatingProcess*` columns (its command line, account, unique ID and its parent's file name), so a file or network event can be read without a join. (`ProcessExited` has the ids and the times only: join it to `ProcessCreated` on `ProcessUniqueId`. Heartbeats and lost events of no one process have none.) It also has the container (`ContainerId`) and the systemd unit (`UnitName`) the process runs in. Columns and types are in [`sentinel/table.json`](sentinel/table.json), and the columns each `ActionType` must carry are in [`sentinel/contract.json`](sentinel/contract.json).

### Why the names can be trusted

These rules came from attacking earlier designs in the lab ([`SECURITY-AND-PERFORMANCE.md` §2](SECURITY-AND-PERFORMANCE.md#2-sensor-design-can-the-telemetry-be-trusted)):

- **Capture identity once, at exec.** argv, the executable, credentials, cwd and tty are read in `sched_process_exec` from the new process image. Later events refer to the process by `ProcessUniqueId` (boot ID, PID and start time) and never re-read `/proc`. When a process rewrites its own argv and `comm` after exec (T1036.011, as used by BPFDoor), Yelloweye still holds the real command line.
- **Name files from the kernel object.** In the Phantom race, a hook at `sys_enter_openat` that copied the path from user memory recorded the wrong file for **68,666 of 200,000 opens (34.3%)**. The `struct file` behind the returned descriptor was right every time, and that is what Yelloweye reads.
- **Report what it cannot vouch for.** A process under seccomp or a tracer can make a syscall return "success" without running it. Such events are marked `SyscallFiltered`. With `--verify-entry` they are replaced by an attributed `SensorDropped` (`syscall_skipped`). A descriptor swapped between the syscall and the sensor's look is reported as `object_mismatch`.
- **Do not trust a path from another namespace.** Any account can make a user namespace and mount what it likes where it likes there, its own program at `/usr/bin/apt` for one. Events from such a process carry `UserNamespace`, filter rules that drop by a path do not apply to it, and a watched file name is reported there even if the path does not fit (`WatchedNameOnly`).
- **Watch other BPF.** Every BPF program load that is not the sensor's own becomes `BpfProgramLoaded`, since that is how eBPF rootkits such as ebpfkit and TripleCross arrive.

### Integrity and loss accounting

| Mechanism | What it gives you |
|---|---|
| `ReportId` + `SensorBootId` | A gap-free sequence per sensor start. A hole means an event was written and never reached the table: lost on the way, or deleted from the file. [`reportid-gaps.kql`](sentinel/queries/reportid-gaps.kql) finds holes, and [`reportid-gaps-locate.kql`](sentinel/queries/reportid-gaps-locate.kql) shows where they are |
| `SensorDropped` | One event per loss, with a count and a reason. Capacity: `ring_full`, `rate_limit`, `output`, `decode`, `recursion`, `no_owner`, `io_uring`, `audit`, `logon_table_full`. Integrity: `unaccounted` (another process read the ring buffer), `selfcheck_failed`, `syscall_skipped`, `object_mismatch`, `proc_read_blocked`. Notice: `rate_limit_started`, which names the process |
| `SensorHeartbeat` (every 60 s) | Modules running, programs and event types missing, counters for everything written and dropped, ring high-water mark, PID namespace, self-check result ([all of them](#what-the-heartbeat-counts)). [`sensor-silence.kql`](sentinel/queries/sensor-silence.kql) flags a host whose heartbeats stop |
| Self-check | After every heartbeat, the daemon creates and deletes one file and expects its own two events back through the kernel, ring and pipe. A sensor that has gone blind says so within one interval (`SelfCheck` = `file:FAILED`) instead of looking healthy |
| Ring reserve | File events may not use the last 25% of the ring, so a file flood cannot push out process events. Before this reserve, 0 of 100 process events survived a flood; with it, 100 of 100 did |
| Per-process rate limits | 500/s with a burst of 2,000 by default, for each of these by itself: files, TCP, UDP, DNS, rare system calls, and the rest that can come in floods. Whatever is held back is counted and the process is named. Process starts and ends, module loads and BPF programs have no limit |
| Filters and repeats in the open | The heartbeat has the number of events each rule dropped (`FilteredByRule`), of repeats counted, of events an output was not to get (`WithheldByOutput`), and the event types that are off (`ActionsOff`) |
| Second copies on preemptible kernels | From Linux 7.0 on (UDP: on any preemptible kernel) the kernel can skip a program because the same one was preempted on that CPU. Each such program has a second copy behind it that does the work then |

### Kernel support

x86_64 and aarch64. The loader looks at what the running kernel offers, not at its version number, and decides at start:

| Kernel | What runs |
|---|---|
| With BTF (`/sys/kernel/btf/vmlinux`) and the BPF ring buffer: Linux 5.8 or later as a rule, and RHEL 8.4 or later, whose 4.18 has both | Every event type |
| The same, before 6.0 (but not the current kernel of RHEL 9), and arm64 before 6.4 | Every event type. Files opened, created, deleted and so on [through io_uring](#known-gaps) are not seen |
| The same, before 5.18 | Every event type. Processes already running at start get their command lines from `/proc` (`Snapshot` = `lite`) |
| Without them, down to 3.10 (with `--fallback`, which `install.sh` sets up by itself) | Process starts and ends, changed credentials and logons, and from Linux 3.16 on failed logons and accounts, from the kernel's proc connector and audit messages. Short-lived processes can be gone before their command line is read. No file, network or kernel events |

These kernels ran the sensor and the acceptance test in the [kernel lab](exec-corpus/results/v13/kernel-lab.md):

| | Every event type | Fallback |
|---|---|---|
| Ubuntu | 20.04 with 5.11; 22.04 with 5.15 and the Azure 6.8; 24.04 with 6.8 and 6.17; 26.04 with 7.0 | 20.04 with 5.4 and 5.8 |
| Debian | 11 (5.10), 12 (6.1), 13 (6.12) | 10 (4.19) |
| RHEL family (AlmaLinux and Rocky packages) | 8.4, 8.6 and 8.10 (4.18), 9.0 and 9 (5.14), 10 (6.12) | CentOS 7 (3.10) |
| Oracle Linux UEK | 9 with UEK 7 (5.15) | 8 with UEK 6 (5.4) |
| SUSE (openSUSE Leap packages) | 15.4 (5.14), 15.6 (6.4) | 15.3 (5.3) |
| Amazon Linux | 2 with 5.10, 2023 (6.1) | |
| Fedora, Arch | 43 (6.17), 44; Arch (7.3) | |
| arm64 | Debian 11 and 12, Rocky 9, Ubuntu 22.04, 24.04 and 26.04 | |

The installer, the service and the shipper ran on whole distributions as well: the [distribution lab](exec-corpus/results/v12/distributions.md) has the table.

By default a sensor that cannot run everything starts with what it can, and every heartbeat lists `ProgramsMissing`, `ModulesMissing` and `ActionsMissing`. `--strict` makes it refuse to start instead. To check a kernel you do not have at hand, copy its `/sys/kernel/btf/vmlinux` and run `sudo ./bin/ye-kern --check-btf FILE`.

---

## Installation

The line at the top is all that is needed on a host with systemd. In short:

| Needed | Not needed |
|---|---|
| x86_64 or arm64, root for the installation, systemd 219 or later, `curl` or `wget` | A compiler, kernel headers, packages from a repository, auditd, an open port, an account with anybody |
| Linux 5.8 or later, or RHEL 8.4 or later, for every event type. Down to 3.10: programs started, credentials and logons, and from 3.16 on failed logons and accounts | |

```bash
ye() { curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-YellowEyes/main/get.sh | sudo bash -s -- "$@"; }
ye --check                                  # look at this host, change nothing
ye --profile minimal                        # less of everything (on a host that has a configuration: with --replace-config)
ye --config ./yelloweyed.json               # your own configuration
ye --replace-auditd                         # in the place of auditd, configured from its rules
ye --uninstall                              # (and auditd is back)
```

[`INSTALL.md`](INSTALL.md) has the rest: each distribution, proxies and hosts without the internet, Ansible and cloud-init, a host without systemd, what is on the host afterwards, updating. What follows here is the same by hand, one step at a time, for a lab.

### By hand, 1: offline check (any OS with Python 3, no root)

```bash
git clone https://github.com/Truvis/AIP-YellowEyes.git
cd AIP-YellowEyes
python3 -m pip install --user jsonschema
npm --prefix sentinel/tools/kqlcheck ci        # optional: Microsoft's Kusto.Language analyzer, for the KQL check
python3 sentinel/tools/selftest_kit.py
```

Expected: `33 passed, 0 failed`. Without Node.js it prints `SKIP  kqlcheck.js` and reports `29 passed, 0 failed`. This validates the DCR and table bodies against Microsoft's published API specs, type-checks every KQL file against the table schema, runs the queries over test events, runs the redaction corpus, and checks that each checker still catches its planted bad inputs. On Windows, use `py -3` instead of `python3`.

### By hand, 2: can this host run the sensor?

Do this on a **Linux lab VM** first. The doctor and the tests run as root, so keep the kit in a root-owned directory; a copy your account owns lets anything running as you change what root executes.

```bash
sudo install -d -o root -g root -m 0755 /opt/yelloweye
sudo cp -r ./. /opt/yelloweye/                  # from the root of your clone
sudo chown -R root:root /opt/yelloweye
cd /opt/yelloweye/sensor
(cd bin && sha256sum -c SHA256SUMS)              # the binaries the tests ran against
sudo ./bin/yelloweyed --doctor
```

The doctor checks the kernel, BTF, lockdown, privileges, both binaries, the output directory and file-descriptor limits. It loads every kernel program once without attaching it, then runs one harmless, marked action for each of the process, file, network and kernel modules and confirms each event arrives. On a host where everything works it prints this (captured on Ubuntu 24.04, before the installation):

```text
yelloweyed ref-0.9.0 doctor
  ok    kernel                 Linux 6.8.0-155-generic
  ok    kernel BTF             /sys/kernel/btf/vmlinux
  ok    lockdown               none
  ok    privileges             uid 0 with CAP_BPF and CAP_PERFMON
  ok    pid namespace          the host's
  ok    loader                 /opt/yelloweye/sensor/bin/ye-kern, version 0.7.0
  ok    kernel programs        every program loads on this kernel (nothing was attached); startup snapshot: full
  info  auditing               switched off on this host: changes of audit rules, of the firewall and of the mode of a network card are not reported (AuditConfigChanged, FirewallRulesChanged, PromiscuousModeChanged). Everything else is reported
                               -> 'auditctl -e 1' switches it on until the next boot, the kernel parameter audit=1 for good. No audit rule is needed
  info  output directory       /var/log/yelloweye does not exist yet; the sensor creates it (mode 0750)
  ok    service manager        systemd; not installed as a service (sensor/install.sh does that)
  ok    live test: process     started a program: the event arrived
  ok    live test: file        created and deleted a file: the event arrived
  ok    live test: network     opened a TCP connection on loopback: the event arrived
  ok    live test: kernel      created a memfd: the event arrived
result: ready (0 failed, 0 warnings)
```

Exit code `0` means ready, `3` means it can run with the warnings shown (for example, a kernel on which one program does not load), and `1` means it cannot run. Every finding that is not `ok` comes with a line that says what to do. `--json` prints the same findings as JSON, and `--no-live` skips the end-to-end test.

### By hand, 3: install it as a service

```bash
sudo ./install.sh --dry-run      # checks this host and says what it would do; changes nothing
sudo ./install.sh --enable       # /usr/local/libexec/yelloweye, account yelloweye, yelloweyed.service; checks that it came up
systemctl status yelloweyed
journalctl -u yelloweyed
sudo sh -c 'tail -f /var/log/yelloweye/events-*.json'   # quoted: the directory is 0750, so your own shell cannot expand the glob
sudo /usr/local/libexec/yelloweye/yelloweyed --doctor        # with the service running, tests that sensor end to end
```

The installer runs the doctor first and installs nothing if the sensor cannot run on the host (`--force` overrides that). It then adds what this host needs, and says so:

- **systemd 245 and older** (RHEL 8, Ubuntu 20.04) cannot give a non-root account `CAP_BPF` and `CAP_PERFMON`. A drop-in starts the sensor as root with `CAP_SYS_ADMIN` and `CAP_AUDIT_READ`; both programs give them up after loading. `--as-root` chooses that mode anywhere.
- **Debian and Ubuntu on arm64 before Linux 6.4, and RHEL 8 whatever its systemd can do,** get the same drop-in: some of the programs can only be kprobes there, and these kernels give kprobes to root alone.
- **systemd before 239** (RHEL 7) does not understand parts of the unit. A second drop-in replaces them.
- **A kernel that cannot run BPF programs** gets a drop-in with `--fallback` and the capabilities that takes.

The configuration goes to `/etc/yelloweye/yelloweyed.json` and is never overwritten; when the default has changed since, the new one is put next to it as `yelloweyed.json.new`. (`--profile`, `--keep-hours` and `--config FILE` choose what a new host starts with; `--replace-config` puts it in place of one that is there, which is kept.) Remove the sensor with `sudo ./install.sh --uninstall` (configuration, logs and the account stay).

> [!WARNING]
> The binaries in `sensor/bin/` (x86_64) and `sensor/bin/aarch64/` exist so the test results can be reproduced. **Rebuild before you use the sensor anywhere that matters** (see [Building from source](#building-from-source)); the installer then reports a local build, which is expected.

---

## Configuration

What is logged, what is left out and what an event looks like is in one file, `/etc/yelloweye/yelloweyed.json` ([the default, with every entry explained](sensor/yelloweyed.json); [one with every entry in use](sensor/yelloweyed-example.json)). It is JSON with comments. Check a change before you apply it:

```bash
sudo /usr/local/libexec/yelloweye/yelloweyed --config /etc/yelloweye/yelloweyed.json --check-config
sudo systemctl restart yelloweyed
```

The file is read strictly: with an unknown name, a value of the wrong kind or an entry given twice the sensor does not start and names the line. Only root may be able to write it, or it is refused. A file that is missing or unreadable does not stop the sensor: it runs with the built-in settings and every heartbeat says so (`Config`), so removing the file is not a way to blind it.

### What is logged

| Entry | What it does |
|---|---|
| `"profile"` | How much is on: `verbose` (the default: everything but `FileRead`, no rules, nothing counted instead of written), `balanced` or `minimal`. The [event types](#event-types) table has the profile of each, and [below](#how-much-each-profile-writes) is what each writes |
| `"detail"` | `full` (the default with `verbose`) puts the [raw details](#raw-details) on every event: inode, device and owner of the file, open flags, all ids and the capabilities of the process, its thread, and the SHA-256 of programs. `basic` leaves them out |
| `"events"` | Single event types on or off on top of the profile: `{"DnsQuery": false, "FileRead": true}`. `ConnectionSuccess` and `ListeningConnectionCreated` are the TCP halves; UDP has names of its own, `ConnectionSuccess.Udp` and `ListeningConnectionCreated.Udp`. What is off costs nothing: its kernel code is removed when the programs are loaded |
| `"modules"` | Which modules to load at all: `["file", "logon"]`. `process` is always loaded, because the others take from it who did what; to leave its events out, switch `ProcessCreated` and `ProcessExited` off |
| `"syscalls"` | System calls to write down as they are, with their arguments and result, like auditd's rules with `-S`: `["default", "!syslog", "mprotect"]`. `default` is a list of rare ones that change the system and have no event type of their own (`acct`, `keyctl`, `perf_event_open`, `reboot`, `swapon` and so on). A call that has one is not written twice, and `--check-config` says which events stand for it |
| `"filters"` | Rules, in order; the first that fits decides. `drop` leaves an event out, `keep` lets it through past the rules after it. `tag` decides nothing: it puts its word into `Tags`, as the keys of auditd's rules do. `when` and `unless` match any column, `AdditionalFields` members included, with `*`, `?`, networks (`10.0.0.0/8`) and, for numbers, `>=1000`, `>`, `<=` and `<` |
| `"profile_filters"` | The few rules the profiles bring. All: what this kit's own shipper writes down for itself. `balanced` and `minimal`: `FileModified` in logs, caches, spools and temporary directories (except where files there start programs), logons of cron and of systemd's service sessions. `false` switches them off |
| `"repeats"` | Event types of which an identical one is counted instead of written, and for how long: `{"DnsQuery": "10m"}`. The first is written at once; at the end of the window comes one more with `RepeatCount`. `verbose` counts none, the others `DnsQuery` and `SensitiveFileRead` |
| `"watch"` | `read`: the files whose opening for reading is a `SensitiveFileRead`. `write`: the controls in `/proc` and `/sys` whose opening for writing is a `FileModified`. `sockets`: the unix sockets a connection to which is a `UnixSocketConnected`. The built-in lists cover password files, the memory and environment of other processes, SSH, cloud and Kubernetes credentials, browser and database secrets, `core_pattern`, `modprobe` and the like, and the sockets of Docker, containerd, CRI-O, Podman, libvirt and LXD |

```jsonc
{
  "events": { "ProcessExited": false, "FileTimesChanged": false },
  "filters": [
    { "name": "accounts", "action": "tag", "tag": "identity", "when": { "FolderPath": ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/sudoers*"] } },
    { "name": "build trees", "action": "drop", "events": ["FileCreated", "FileModified", "FileDeleted"],
      "when": { "FolderPath": "/var/lib/jenkins/workspace/*" }, "unless": { "FileName": "*.sh" } },
    { "name": "health checks", "action": "drop", "events": "InboundConnectionAccepted",
      "when": { "RemoteIP": "10.0.3.0/24", "LocalPort": 8080 } },
    { "name": "services that look for files", "action": "drop", "events": "FileAccessDenied",
      "when": { "AdditionalFields.RequestedAccess": "read" }, "unless": { "LoginUid": "*" } }
  ],
  "syscalls": ["default", "mlockall"],
  "watch": { "read": ["default", "/srv/app/config/secrets.yml"], "write": ["default"], "sockets": ["default"] }
}
```

`SensorHeartbeat` and `SensorDropped` cannot be switched off, filtered or reshaped away, and the heartbeat carries the number of events every rule dropped. A rule that drops by the name or path of a file leaves processes in a user namespace of their own alone, because they choose the paths they are seen with; a condition on `AdditionalFields.UserNamespace` includes them.

### How much each profile writes

The same work, done once and written with each setting ([`bench/volume.py`](exec-corpus/bench/volume.py)). Shippers and agents send the events compressed, and the repeated columns take most of the size away:

| Work | minimal | balanced | verbose, detail basic | verbose | auditd with the STIG rules |
|---|---|---|---|---|---|
| unpack 500 files and delete them | 1006 events, 758 KB (14 KB compressed) | 1510 events, 1143 KB (21 KB compressed) | 2514 events, 1961 KB (35 KB compressed) | 2514 events, 2576 KB (43 KB compressed) | 1502 events, 1100 KB |
| compile and link 10 C files | 74 events, 84 KB (4 KB compressed) | 126 events, 115 KB (5 KB compressed) | 138 events, 128 KB (6 KB compressed) | 138 events, 158 KB (7 KB compressed) | 16 events, 15 KB |
| 100 commands of a shell script | 101 events, 115 KB (4 KB compressed) | 203 events, 159 KB (6 KB compressed) | 203 events, 159 KB (6 KB compressed) | 203 events, 194 KB (7 KB compressed) | 0 events, 0 KB |
| 500 TCP connections, both ends | 1001 events, 870 KB (12 KB compressed) | 1002 events, 870 KB (12 KB compressed) | 1002 events, 870 KB (12 KB compressed) | 1002 events, 1062 KB (15 KB compressed) | 0 events, 0 KB |
| one event on average | 857 bytes | 824 bytes | 828 bytes | 1058 bytes | 752 bytes |

The last column is `audit.log` with the rules for the DISA STIG that auditd ships as an example, about the same work at the same time. They ask for files deleted and modes changed by people who have logged in, and say nothing about programs started or connections.

What a host writes in a day depends on what it does: measure with `volume.py` or with `volume_estimate.py` on a host of the kind, before all of them send. The files themselves stay below `--max-mb` (4 GB) whatever happens, and leave `--min-free-mb` of the disk free: the oldest hour goes first. When it is others who fill the disk, the last 24 hours stay, or anybody with a big file could make the sensor delete what it has on them; nothing is written then until there is room, and what is lost is counted.

### What an event looks like

`"output"` has an entry for `"all"` outputs or for `"files"`, `"syslog"` and `"stdout"` each, so one host can feed two systems in two shapes:

| Entry | What it does |
|---|---|
| `"format"` | `defender` (the default: flat, columns named as in Defender) or `ecs` (nested, Elastic Common Schema names; what ECS has no field for is under `yelloweye.*`) |
| `"events"` | Only these event types go to this output |
| `"columns"`, `"drop"` | Only these columns, or all but these; `"drop"` takes single members too (`"AdditionalFields.FileInode"`). The time, `ActionType`, `DeviceName`, `SensorBootId` and `ReportId` always stay: without them no loss can be seen |
| `"rename"`, `"add"` | `{"DeviceName": "host"}`, `{"environment": "production"}` |
| `"additional_fields"` | `string` (JSON as text, what Sentinel's agent needs) or `object` |

```jsonc
"output": {
  "files":  { "drop": ["ProcessComm", "ProcessTty"] },
  "syslog": { "format": "ecs", "events": ["ProcessCreated", "LogonSuccess", "LogonFailed"], "add": { "labels.env": "prod" } }
}
```

Sentinel's table, functions and queries need the default shape in the files.

### Recipes

Each of these is a whole configuration. [`docs_check.py`](exec-corpus/dev/docs_check.py) runs every block of this file through `--check-config`.

**What most hunting needs, and about half the size.** Without directories, times and owners of files, unmounts and ends of sessions, without files modified in logs and caches, with repeated DNS queries counted, and without the raw details:

```jsonc
{
  "profile": "balanced"
}
```

**A busy web server or proxy.** The connections are the traffic and not the finding. Outgoing ones stay, because a server that starts to talk to strangers is one:

```jsonc
{
  "events": { "InboundConnectionAccepted": false, "ConnectionFailed": false, "ProcessExited": false },
  "filters": [
    { "name": "our own backends", "action": "drop", "events": "ConnectionSuccess",
      "when": { "RemoteIP": ["10.0.0.0/8", "127.0.0.0/8"], "InitiatingProcessFolderPath": ["/usr/sbin/nginx", "/usr/sbin/haproxy"] } }
  ]
}
```

**A build machine.** Compilers start thousands of programs and write as many files. What they do in the workspace is dropped, except new files that are scripts, and everything outside of it is still reported:

```jsonc
{
  "events": { "ProcessExited": false },
  "filters": [
    { "name": "files of the builds", "action": "drop", "events": ["FileCreated", "FileModified", "FileDeleted", "FileRenamed", "FileModeChanged"],
      "when": { "FolderPath": ["/var/lib/jenkins/workspace/*", "/home/runner/_work/*"] }, "unless": { "FileName": ["*.sh", "*.service", "authorized_keys"] } },
    { "name": "compilers", "action": "drop", "events": "ProcessCreated",
      "when": { "FolderPath": ["/usr/bin/x86_64-linux-gnu-*", "/usr/libexec/gcc/*", "/usr/lib/gcc/*"] } }
  ]
}
```

**A container host.** The chatter of the runtime goes, what containers do stays, and each event has their ID:

```jsonc
{
  "filters": [
    { "name": "the runtime's own files", "action": "drop", "events": ["FileCreated", "FileModified", "FileDeleted", "FileRenamed"],
      "when": { "FolderPath": ["/var/lib/docker/*", "/var/lib/containerd/*", "/run/containerd/*", "/run/docker/*"], "InitiatingProcessFileName": ["dockerd", "containerd", "containerd-shim*", "runc"] } },
    { "name": "health probes", "action": "drop", "events": ["ProcessCreated", "ProcessExited"],
      "when": { "InitiatingProcessFileName": ["runc", "containerd-shim*"], "ProcessCommandLine": ["*/healthz*", "*pg_isready*"] } }
  ]
}
```

**A domain controller, jump host or anything worth a second look.** Everything, the files of your own that nobody should read, and a week of it on the host:

```jsonc
{
  "watch": { "read": ["default", "/var/lib/samba/private/*", "/srv/ca/*.key"], "write": ["default"], "sockets": ["default"] },
  "options": { "keep-hours": 168, "max-mb": 20480 }
}
```

**Who reads what, for one directory.** `FileRead` is every file every process opens, so it comes with rules that leave the rest out:

```jsonc
{
  "events": { "FileRead": true },
  "filters": [
    { "name": "the contracts", "action": "keep", "events": "FileRead", "when": { "FolderPath": "/srv/contracts/*" } },
    { "name": "all other reads", "action": "drop", "events": "FileRead" }
  ]
}
```

**As little as possible:** programs started, logons and accounts, and nothing about files or the network. The modules that are left out are not loaded into the kernel:

```jsonc
{
  "profile": "minimal",
  "modules": ["process", "logon"]
}
```

**For Elastic**, with labels:

```jsonc
{
  "output": { "files": { "format": "ecs", "add": { "labels.env": "production", "labels.site": "fra1" } } },
  "options": { "keep-hours": 72 }
}
```

**Everything to files, only the important to syslog**, to a receiver on this host:

```jsonc
{
  "output": { "syslog": { "events": ["LogonSuccess", "LogonFailed", "UserAccountCreated", "UserAccountAddedToLocalGroup", "SensitiveFileRead", "KernelModuleLoaded"] } },
  "options": { "syslog": "unixgram:/run/yelloweye-syslog.sock" }
}
```

**Finding out what to filter.** After a day, on the host:

```bash
sudo sh -c 'cat /var/log/yelloweye/events-*.json' | jq -r '[.ActionType, .InitiatingProcessFolderPath] | @tsv' | sort | uniq -c | sort -rn | head -20
```

### Options

The same settings can stand under `"options"` in the file, by name without the dashes; one on the command line wins. All flags are checked against [`sensor/daemon/main.go`](sensor/daemon/main.go).

| Option | Default | Meaning |
|---|---|---|
| `--config` | | The configuration file. The unit passes `/etc/yelloweye/yelloweyed.json` |
| `--check-config` | | Read the configuration, say what it amounts to, and exit (64 when there is a mistake in it) |
| `--from-audit` | | Read auditd's rules from the files and directories given, or from `auditctl -l` with `-`, and print the configuration that stands for them ([Replacing auditd](#replacing-auditd)) |
| `--modules` | `process,file,network,kernel,logon` | Which modules to load |
| `--out-dir` | `/var/log/yelloweye` | Hourly `events-YYYYMMDDHH.json`, mode 0640. `""` turns file output off |
| `--group` | | Group that may read the files (root runs only; under systemd use `Group=`) |
| `--keep-hours` | `0` (never) | Delete the sensor's own files after this many hours. AMA needs at least 48 |
| `--max-mb` | `4096` | The most the sensor's files may take on disk together. Beyond it the oldest go first (`0`: no limit) |
| `--min-free-mb` | `256` | What the sensor's files leave free on their file system, but not more than a twentieth of a small one (`0`: nothing). Files older than 24 hours go for it, younger ones never: then nothing is written until there is room |
| `--stdout` | off | Also write events to stdout |
| `--syslog` | off | Also send events to syslog: `unixgram:/path`, `udp:host:514` or `tcp:host:514`. Facility local0, tag `yelloweye` |
| `--syslog-format` | `bsd` | Header for `udp:` and `tcp:` targets: `bsd` (RFC 3164) or `rfc5424` |
| `--syslog-max` | `8000` | Largest syslog message in bytes; longer events are shortened and counted (`SyslogShortened`) |
| `--syslog-queue` | `4096` | Messages that may wait for a slow receiver (16 to 65,536). When the queue is full, new messages are dropped and counted |
| `--heartbeat` | `1m` | `SensorHeartbeat` interval, from `1s` to `24h`; a self-check runs after each one |
| `--rate`, `--burst` | `500`, `2000` | Events per second, and burst, per process and kind (files, TCP, UDP, DNS, rare system calls, the rest that can flood). `--rate 0` means unlimited |
| `--seen` | `60` | Seconds in which the same process opening the same file, or sending to the same UDP peer, is reported once (`0`: every time). The kernel program does this, so a busy process costs little. Leave it on where another program on the host, such as rsyslog, forwards the events over UDP: with `0` each message it sends is an event, and so the next message |
| `--fallback` | off | On a kernel that cannot run the BPF programs, report process events and logons instead of not starting |
| `--ring-mb` | `8` | Ring buffer size in MiB (power of two) |
| `--reserve-pct` | `25` | Share of the ring that file events may not use |
| `--wake-bytes` | `65536` | Wake the reader once this much data is waiting. `0` wakes it per record, which costs about 25 times the CPU on an exec workload |
| `--cache-max` | `131072` | Most processes to keep context for (`0`: no limit) |
| `--verify-entry` | off | Also hook syscall entry, so a result faked with seccomp or a tracer is reported instead of logged. Adds a second program to every syscall |
| `--redact` | on | Remove secrets from command lines. Turn off with `--redact=false` |
| `--hash` | on with `"detail": "full"` | SHA256 of executed files the daemon can read (`HashSkipped` counts the rest), for at most a quarter of every second. Each file once: the sum is kept until the file changes |
| `--no-snapshot` | off | Skip the startup snapshot of processes already running |
| `--strict` | off | Do not start unless every requested program and the startup snapshot can run |
| `--procfs` | | Where the host's `/proc` is mounted, for a sensor in a container without the host's PID namespace |
| `--log-level` | `info` | `error`, `warn`, `info` or `debug` to stderr (the journal). `--debug` adds libbpf's own output while loading |
| `--alive-file` | | For a watchdog other than systemd's: note the time in this file once a second while both halves of the sensor work. Give it one in memory (tmpfs) |
| `--is-alive` | | The other end of it, for a probe: exit 0 if the sensor with this `--alive-file` worked in the last 30 seconds, 1 if it did not |
| `--doctor` | | Check this host, say what is in the way and how to fix it, and exit. Use with `--json` or `--no-live` |
| `--version` | | Print the version |
| `--kern`, `--kern-args`, `--frames`, `--record`, `--selftest-redact` | | Loader path, and testing aids |

### Example: the default service

The unit as shipped ([`sensor/yelloweyed.service`](sensor/yelloweyed.service), abridged):

```ini
[Service]
Type=notify
NotifyAccess=main
ExecStart=/usr/local/libexec/yelloweye/yelloweyed --config /etc/yelloweye/yelloweyed.json --out-dir /var/log/yelloweye
Restart=always
RestartSec=5s
RestartPreventExitStatus=64 10 11 12 13
WatchdogSec=30s
User=yelloweye
Group=yelloweye-logreaders
UMask=0027
LogsDirectory=yelloweye
LogsDirectoryMode=0750
AmbientCapabilities=CAP_BPF CAP_PERFMON CAP_AUDIT_READ
CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_AUDIT_READ
SystemCallFilter=@system-service bpf perf_event_open
SystemCallErrorNumber=ENOSYS
SystemCallArchitectures=native
```

The sensor reports readiness and liveness to systemd itself (`READY=1` once the programs are attached and existing processes are known, `WATCHDOG=1` after that). The unit restarts it after any failure that may pass, and stops for the ones a retry cannot change (exit codes 64 and 10 to 13), so a host that cannot run the sensor ends as a failed unit with the reason in the journal.

### Example: high-assurance host

Everything the sensor can see, entry verification (catches faked syscall results), refuse to run degraded, and keep three days of files. In `/etc/yelloweye/yelloweyed.json`:

```jsonc
{
  "profile": "verbose",
  "options": { "verify-entry": true, "strict": true, "keep-hours": 72 }
}
```

`--verify-entry` roughly doubles the per-syscall cost (about 15 ns to about 30 ns in [`REVIEW-V4.md` §1.1](REVIEW-V4.md#11-what-the-sensor-costs)).

### Example: also send to syslog (rsyslog on its own socket)

For a SIEM that takes syslog over the network, let [the shipper](shipping/README.md#syslog-qradar-arcsight-graylog) send it: with TLS, and without a hole in the sensor's sandbox. This is for a syslog daemon on the same host. This is the tested route that loses nothing the sensor does not count. It avoids `/dev/log`, which on a systemd host goes through journald and its rate limits.

```bash
echo 'input(type="imuxsock" Socket="/run/yelloweye-syslog.sock")' | sudo tee /etc/rsyslog.d/20-yelloweye.conf
sudo rsyslogd -N1 && sudo systemctl restart rsyslog
```

Ubuntu 24.04 and later confine rsyslog with AppArmor, and that has to allow the socket. There, first:

```bash
echo '/run/yelloweye-syslog.sock rwl,' | sudo tee /etc/apparmor.d/rsyslog.d/yelloweye
sudo apparmor_parser -r /etc/apparmor.d/usr.sbin.rsyslogd
```

```jsonc
// /etc/yelloweye/yelloweyed.json
"options": { "syslog": "unixgram:/run/yelloweye-syslog.sock" }
```

To send over TCP to a listener on the same host instead (`"syslog": "tcp:127.0.0.1:5514"`), open the unit's network sandbox for loopback only, with `sudo systemctl edit yelloweyed`:

```ini
[Service]
IPAddressDeny=
IPAddressAllow=localhost
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
```

Files remain the transport to build detections on. Any local user can write a message tagged `yelloweye` to a syslog socket, and UDP lost more than half of a 20,000-event burst in the receiver tests. Each route's measured losses are in [`sensor/TROUBLESHOOTING.md` §6](sensor/TROUBLESHOOTING.md#6-syslog-output).

### Example: a quick look by hand

```bash
sudo ./bin/yelloweyed --out-dir /var/log/yelloweye --stdout                 # all modules, events on stdout too
sudo ./bin/yelloweyed --out-dir "" --stdout --modules process,network      # no files; process and network only
```

Run as root by hand, the sensor still drops everything it does not need after loading.

### Containers

The sensor is meant to run on the host. In a container it needs the three capabilities, `bpf()` allowed by the seccomp profile, and either the host's PID namespace (`--pid=host`, `hostPID: true`) or the host's `/proc` mounted and `--procfs DIR`. Without either it still runs, says so in the heartbeat (`PidNamespace` = `own`, `ProcLookups` = `off`), and leaves names out for processes that were already running. Logons and accounts are read where the messages enter the kernel, so the container's network makes no difference to them. (Only a kernel without BPF for this needs `--net=host`.) With Docker both ways were tested ([`docker.py`](exec-corpus/telemetry/docker.py)): the sensor on the host, which sees every container's processes and files with the ID Docker gives it, and the sensor in a container, on a host that has it nowhere else. The directories belong to root there, because root without its other capabilities cannot write to anybody else's:

```bash
sudo install -d -m 0750 /etc/yelloweye /var/log/yelloweye
sudo install -m 0644 /opt/yelloweye/sensor/yelloweyed.json /etc/yelloweye/
sudo docker run -d --name yelloweye --pid host --network host --cap-drop ALL --cap-add BPF --cap-add PERFMON --cap-add AUDIT_READ \
  -v /opt/yelloweye/sensor/bin:/ye:ro -v /etc/yelloweye:/etc/yelloweye:ro -v /var/log/yelloweye:/var/log/yelloweye \
  alpine:3 /ye/yelloweyed --config /etc/yelloweye/yelloweyed.json --out-dir /var/log/yelloweye
```

Linux before 5.11 counts the kernel programs against the limit for locked memory: add `--ulimit memlock=-1` there.

**Kubernetes:** [`kubernetes/`](kubernetes/README.md) has the sensor and the shipper as DaemonSets, the Dockerfile for both images, and what each of them may do on a node.

### Redaction

Command lines are scrubbed before they are written. The daemon does it with a scanner that reads the arguments one by one, as the kernel hands them over, so a value is replaced to its end even when it has spaces or quotes in it. The DCR transform repeats it in Azure as defense in depth, with regular expressions over the joined line. Both take their word lists and programs from [`sentinel/tools/redaction.py`](sentinel/tools/redaction.py), and the self-test checks that they match. Redacted values appear as `[REDACTED]`, as in the `curl` example below; a JWT appears as `[REDACTED-JWT]` and an AWS key ID as `[REDACTED-AWS-KEY-ID]`.

| What is replaced | Examples |
|---|---|
| The value of a flag named for a secret, in the same argument or the next | `--password X`, `--db-password X`, `--api-key=X`, `-token X`, `--passphrase X` |
| The value of a name that says secret | `DB_PASSWORD=X`, `MYSQL_PWD=X`, `DB_PASS=X`, `AWS_SECRET_ACCESS_KEY=X`, `?token=X` |
| Flags that mean a password in one program only | `curl -u user:X` (also `-su`, `-U`, `--proxy-user`), `mysql -pX` and `mariadb-dump -pX`, `sshpass -p X`, `openssl -k X` and `-passin pass:X`, `redis-cli -a X`, `docker login -p X` |
| A password or a token in an address | `postgres://app:X@db`, `redis://:X@cache`, `https://X@github.com` (when it looks like a token, not like a user) |
| Headers and JSON | `Authorization: Bearer X`, `X-Api-Key: X`, `"password": "X"` |
| By shape | JWTs, AWS access key IDs |

A program is recognized by the file that runs, by its first argument, and behind another program (`sudo`, `docker exec`, `ssh`), and scripts are read the same way (`sh -c "mysql -pX"`). **What it cannot know stays**: a secret given as a plain argument (`openssl passwd X`, `htpasswd -b file user X`) or with a short flag of a program that is not in the list; the value of a cookie; names such as `PRIVATE_KEY=` and `CREDENTIALS=`, which are mostly paths; part of a password in an address when it has an `@` or a `/` in it that should have been written as `%40` or `%2F`; a proxy with a password but without `http://` in front of it (`curl -x user:X@proxy`). Add the program to `PROGRAMS` in `redaction.py`, then run `redaction.py --write-template` and `build.sh`. What looks like a secret by its name is replaced even when it is none (`--tokenizer=bert`). To test a line, add it to the corpus in the same file and run `redaction.py --test`, and `yelloweyed --selftest-redact` after a build.

### Runtime controls

| Action | Command |
|---|---|
| Print state once (counters, outputs, what is loaded) | `sudo systemctl kill --kill-whom=main -s USR1 yelloweyed` |
| Toggle debug logging without a restart | `sudo systemctl kill --kill-whom=main -s USR2 yelloweyed` |
| Warnings only | `journalctl -u yelloweyed -p warning` |
| Stop in order (drains the ring, writes a final heartbeat with `Reason` = `stop`) | `sudo systemctl stop yelloweyed` (SIGTERM, SIGINT and SIGHUP all do this) |

The sensor's own log never contains anything a process did: no command lines, file names, addresses or user names, at any level. Both programs mark themselves non-dumpable, and the unit sets `LimitCORE=0`, because their memory holds command lines before redaction.

---

## Output

### Files

One JSON object per line, in `/var/log/yelloweye/events-YYYYMMDDHH.json` (UTC hour), with the directory at mode 0750 and files at 0640, readable by the `yelloweye-logreaders` group that AMA's account joins. Writes are buffered, one file handle per hour, with no per-event open, close or fsync.

### Example events

Below is one short story: `alice` logs on over SSH, the `bash` of that session starts `curl` with a password on its command line, `curl` asks for a name, connects out and writes a file, then exits, and the sensor sends its heartbeat. These lines were **rendered by the daemon's own encoder** in [`sensor/daemon`](sensor/daemon) from synthetic kernel records like those of its unit tests (`TestExecFileExitFlow`, `TestLogonOverSSH`). They are the exact bytes the sensor writes for those records. The host name, IDs, addresses (RFC 5737 documentation ranges) and times are illustrative, and `SensorBootId` is the test fixture's value; on a real host it is the kernel `boot_id` followed by the sensor's start time.

```json
{"TimeGenerated":"2026-12-25T09:22:12.250Z","DeviceName":"web-01","DeviceId":"0f3c9a1e5b7d4e2a8c6b1d0e9f8a7b6c","SensorBootId":"b007b007-test","SensorVersion":"ref-0.8.0","ActionType":"LogonSuccess","ReportId":1,"AccountName":"alice","AccountUid":1000,"LogonType":"RemoteInteractive","RemoteIP":"198.51.100.23","InitiatingProcessFileName":"sshd","InitiatingProcessFolderPath":"/usr/sbin/sshd","InitiatingProcessId":812,"InitiatingProcessCommandLine":"sshd: alice [priv]","InitiatingProcessCreationTime":"2026-12-25T09:22:08.000Z","InitiatingProcessUniqueId":"b007b007:812:1","InitiatingProcessAccountName":"root","InitiatingProcessParentId":1,"LoginUid":1000,"LoginSessionId":4,"AdditionalFields":"{\"Source\":\"audit\",\"Terminal\":\"ssh\",\"PamModules\":\"pam_unix\"}"}
{"TimeGenerated":"2026-12-25T09:22:13.000Z","DeviceName":"web-01","DeviceId":"0f3c9a1e5b7d4e2a8c6b1d0e9f8a7b6c","SensorBootId":"b007b007-test","SensorVersion":"ref-0.8.0","ActionType":"ProcessCreated","ReportId":2,"FileName":"bash","FolderPath":"/usr/bin/bash","FileSize":35000,"FileMode":"0755","ProcessId":100,"ProcessCommandLine":"bash","ProcessCreationTime":"2026-12-25T09:22:13.000Z","ProcessUniqueId":"b007b007:100:2aovcow","ProcessComm":"bash","ExecPath":"/usr/bin/bash","ProcessCurrentDirectory":"/home/user","ProcessTty":"pts0","IsMemfdExec":false,"IsLoaderExec":false,"AccountName":"alice","AccountUid":1000,"LoginUid":1000,"LoginSessionId":4,"InitiatingProcessId":812,"InitiatingProcessFileName":"sshd","InitiatingProcessFolderPath":"/usr/sbin/sshd","InitiatingProcessCommandLine":"sshd: alice [priv]","InitiatingProcessCreationTime":"2026-12-25T09:22:08.000Z","InitiatingProcessUniqueId":"b007b007:812:1","InitiatingProcessAccountName":"root","InitiatingProcessParentId":1,"AdditionalFields":"{\"Gid\":1000,\"FileInode\":\"4242\",\"FileDevice\":\"8:1\",\"FileOwnerUid\":0,\"FileOwnerGid\":0,\"FileSystemType\":\"ext4\"}"}
{"TimeGenerated":"2026-12-25T09:22:15.000Z","DeviceName":"web-01","DeviceId":"0f3c9a1e5b7d4e2a8c6b1d0e9f8a7b6c","SensorBootId":"b007b007-test","SensorVersion":"ref-0.8.0","ActionType":"ProcessCreated","ReportId":3,"FileName":"curl","FolderPath":"/usr/bin/curl","FileSize":35000,"FileMode":"0755","ProcessId":200,"ProcessCommandLine":"curl -u alice:[REDACTED] https://example.invalid/","ProcessCreationTime":"2026-12-25T09:22:15.000Z","ProcessUniqueId":"b007b007:200:37rmakg","ProcessComm":"curl","ExecPath":"/usr/bin/curl","ProcessCurrentDirectory":"/home/user","ProcessTty":"pts0","IsMemfdExec":false,"IsLoaderExec":false,"AccountName":"alice","AccountUid":1000,"LoginUid":1000,"LoginSessionId":4,"InitiatingProcessId":100,"InitiatingProcessFileName":"bash","InitiatingProcessFolderPath":"/usr/bin/bash","InitiatingProcessCommandLine":"bash","InitiatingProcessCreationTime":"2026-12-25T09:22:13.000Z","InitiatingProcessUniqueId":"b007b007:100:2aovcow","InitiatingProcessAccountName":"alice","InitiatingProcessParentId":812,"InitiatingProcessParentFileName":"sshd","AdditionalFields":"{\"Gid\":1000,\"FileInode\":\"4242\",\"FileDevice\":\"8:1\",\"FileOwnerUid\":0,\"FileOwnerGid\":0,\"FileSystemType\":\"ext4\"}"}
{"TimeGenerated":"2026-12-25T09:22:15.200Z","DeviceName":"web-01","DeviceId":"0f3c9a1e5b7d4e2a8c6b1d0e9f8a7b6c","SensorBootId":"b007b007-test","SensorVersion":"ref-0.8.0","ActionType":"DnsQuery","ReportId":4,"RemoteUrl":"example.invalid","RemoteIP":"127.0.0.53","RemotePort":53,"Protocol":"Udp","InitiatingProcessFileName":"curl","InitiatingProcessFolderPath":"/usr/bin/curl","InitiatingProcessId":200,"InitiatingProcessCommandLine":"curl -u alice:[REDACTED] https://example.invalid/","InitiatingProcessCreationTime":"2026-12-25T09:22:15.000Z","InitiatingProcessUniqueId":"b007b007:200:37rmakg","InitiatingProcessAccountName":"alice","InitiatingProcessParentId":100,"InitiatingProcessParentFileName":"bash","LoginUid":1000,"LoginSessionId":4,"AdditionalFields":"{\"QueryType\":\"A\",\"ActorUid\":1000,\"ActorGid\":1000}"}
{"TimeGenerated":"2026-12-25T09:22:15.500Z","DeviceName":"web-01","DeviceId":"0f3c9a1e5b7d4e2a8c6b1d0e9f8a7b6c","SensorBootId":"b007b007-test","SensorVersion":"ref-0.8.0","ActionType":"ConnectionSuccess","ReportId":5,"RemoteIP":"203.0.113.7","RemotePort":443,"LocalIP":"192.0.2.10","LocalPort":40000,"Protocol":"Tcp","InitiatingProcessFileName":"curl","InitiatingProcessFolderPath":"/usr/bin/curl","InitiatingProcessId":200,"InitiatingProcessCommandLine":"curl -u alice:[REDACTED] https://example.invalid/","InitiatingProcessCreationTime":"2026-12-25T09:22:15.000Z","InitiatingProcessUniqueId":"b007b007:200:37rmakg","InitiatingProcessAccountName":"alice","InitiatingProcessParentId":100,"InitiatingProcessParentFileName":"bash","LoginUid":1000,"LoginSessionId":4,"AdditionalFields":"{\"ActorUid\":1000,\"ActorGid\":1000}"}
{"TimeGenerated":"2026-12-25T09:22:16.000Z","DeviceName":"web-01","DeviceId":"0f3c9a1e5b7d4e2a8c6b1d0e9f8a7b6c","SensorBootId":"b007b007-test","SensorVersion":"ref-0.8.0","ActionType":"FileCreated","ReportId":6,"FileName":"out.bin","FolderPath":"/tmp/out.bin","FileMode":"0640","InitiatingProcessFileName":"curl","InitiatingProcessFolderPath":"/usr/bin/curl","InitiatingProcessId":200,"InitiatingProcessCommandLine":"curl -u alice:[REDACTED] https://example.invalid/","InitiatingProcessCreationTime":"2026-12-25T09:22:15.000Z","InitiatingProcessUniqueId":"b007b007:200:37rmakg","InitiatingProcessAccountName":"alice","InitiatingProcessParentId":100,"InitiatingProcessParentFileName":"bash","LoginUid":1000,"LoginSessionId":4,"AdditionalFields":"{\"FileOwnerUid\":0,\"FileOwnerGid\":0,\"FileInode\":\"9\",\"FileDevice\":\"8:1\",\"FileSystemType\":\"ext4\",\"OpenFlags\":\"O_WRONLY|O_CREAT\",\"ActorUid\":1000,\"ActorGid\":1000}"}
{"TimeGenerated":"2026-12-25T09:22:17.000Z","DeviceName":"web-01","DeviceId":"0f3c9a1e5b7d4e2a8c6b1d0e9f8a7b6c","SensorBootId":"b007b007-test","SensorVersion":"ref-0.8.0","ActionType":"ProcessExited","ReportId":7,"FileName":"curl","FolderPath":"/usr/bin/curl","ProcessId":200,"ProcessCreationTime":"2026-12-25T09:22:15.000Z","ProcessUniqueId":"b007b007:200:37rmakg","InitiatingProcessId":100,"AdditionalFields":"{\"ExitCode\":3}"}
{"TimeGenerated":"2026-12-25T09:22:18.000Z","DeviceName":"web-01","DeviceId":"0f3c9a1e5b7d4e2a8c6b1d0e9f8a7b6c","SensorBootId":"b007b007-test","SensorVersion":"ref-0.8.0","ActionType":"SensorHeartbeat","ReportId":8,"AdditionalFields":"{\"Reason\":\"interval\",\"UptimeSec\":60,\"Modules\":\"process,file,network,kernel,logon\",\"ModulesMissing\":\"\",\"ProgramsMissing\":\"\",\"ActionsMissing\":\"\",\"Profile\":\"verbose\",\"ActionsOff\":\"FileRead\",\"Detail\":\"full\",\"Config\":\"builtin\",\"Snapshot\":\"full\",\"Written\":7,\"WrittenByAction\":{\"ConnectionSuccess\":1,\"DnsQuery\":1,\"FileCreated\":1,\"LogonSuccess\":1,\"ProcessCreated\":2,\"ProcessExited\":1},\"KernelSubmitted\":0,\"KernelDropped\":0,\"RateLimited\":0,\"RecursionMisses\":0,\"Unaccounted\":0,\"DecodeErrors\":0,\"OutputErrors\":0,\"UnknownActors\":0,\"AuditMessages\":1,\"CacheSize\":3,\"CacheEvictions\":0,\"RingBytes\":8388608,\"RingHighWater\":4096,\"PidNamespace\":\"host\",\"ProcLookups\":\"off\",\"LogLinesDropped\":0,\"LogBroken\":0,\"SelfCheck\":\"file:ok\",\"SelfChecksPassed\":1,\"SelfChecksFailed\":0,\"Uid\":0}"}
```

The same `ProcessCreated` event, pretty-printed:

```json
{
  "TimeGenerated": "2026-12-25T09:22:15.000Z",
  "DeviceName": "web-01",
  "DeviceId": "0f3c9a1e5b7d4e2a8c6b1d0e9f8a7b6c",
  "SensorBootId": "b007b007-test",
  "SensorVersion": "ref-0.8.0",
  "ActionType": "ProcessCreated",
  "ReportId": 3,
  "FileName": "curl",
  "FolderPath": "/usr/bin/curl",
  "FileSize": 35000,
  "FileMode": "0755",
  "ProcessId": 200,
  "ProcessCommandLine": "curl -u alice:[REDACTED] https://example.invalid/",
  "ProcessCreationTime": "2026-12-25T09:22:15.000Z",
  "ProcessUniqueId": "b007b007:200:37rmakg",
  "ProcessComm": "curl",
  "ExecPath": "/usr/bin/curl",
  "ProcessCurrentDirectory": "/home/user",
  "ProcessTty": "pts0",
  "IsMemfdExec": false,
  "IsLoaderExec": false,
  "AccountName": "alice",
  "AccountUid": 1000,
  "LoginUid": 1000,
  "LoginSessionId": 4,
  "InitiatingProcessId": 100,
  "InitiatingProcessFileName": "bash",
  "InitiatingProcessFolderPath": "/usr/bin/bash",
  "InitiatingProcessCommandLine": "bash",
  "InitiatingProcessCreationTime": "2026-12-25T09:22:13.000Z",
  "InitiatingProcessUniqueId": "b007b007:100:2aovcow",
  "InitiatingProcessAccountName": "alice",
  "InitiatingProcessParentId": 812,
  "InitiatingProcessParentFileName": "sshd",
  "AdditionalFields": "{\"Gid\":1000,\"FileInode\":\"4242\",\"FileDevice\":\"8:1\",\"FileOwnerUid\":0,\"FileOwnerGid\":0,\"FileSystemType\":\"ext4\"}"
}
```

Things to notice:

- The password in `curl -u alice:...` is `[REDACTED]` in the process's own event *and* in every later event that quotes it as `InitiatingProcessCommandLine`.
- `LoginSessionId` 4 ties everything to the logon, and with it to the address it came from.
- `DnsQuery`, `ConnectionSuccess` and `FileCreated` carry the full actor (`curl`, its command line, its account) and its parent's name (`bash`) inline. No join is needed to know who did what.
- `LoginUid` and `LoginSessionId` are the kernel's audit login ID and session (auditd's `auid` and `ses`). They survive `sudo`, so a root command can be traced back to the person who logged in.
- `ProcessUniqueId` (`boot:pid:start`) is stable across PID reuse. A process that execs again gets a new ID, linked to the old one through `PreviousProcessUniqueId`.
- `AdditionalFields` has the raw details: here the inode, device, owner and file system of the program. On a real host the capabilities (when there are any), the thread and the program's `SHA256` are there as well; these records name no real file and no privileged process. `"detail": "basic"` leaves all of this out.
- `ReportId` counts 1, 2, 3, ... across all event types since the sensor started. A gap is a lost or deleted event.

A heartbeat, pretty-printed. On a real host it also carries a `Kern` block describing the loader, and `KernelSubmitted` counts what the kernel programs sent:

```json
{
  "TimeGenerated": "2026-12-25T09:22:18.000Z",
  "DeviceName": "web-01",
  "DeviceId": "0f3c9a1e5b7d4e2a8c6b1d0e9f8a7b6c",
  "SensorBootId": "b007b007-test",
  "SensorVersion": "ref-0.8.0",
  "ActionType": "SensorHeartbeat",
  "ReportId": 8,
  "AdditionalFields": {
    "Reason": "interval",
    "UptimeSec": 60,
    "Modules": "process,file,network,kernel,logon",
    "ModulesMissing": "",
    "ProgramsMissing": "",
    "ActionsMissing": "",
    "Profile": "verbose",
    "ActionsOff": "FileRead",
    "Detail": "full",
    "Config": "builtin",
    "Snapshot": "full",
    "Written": 7,
    "WrittenByAction": {
      "ConnectionSuccess": 1,
      "DnsQuery": 1,
      "FileCreated": 1,
      "LogonSuccess": 1,
      "ProcessCreated": 2,
      "ProcessExited": 1
    },
    "KernelSubmitted": 0,
    "KernelDropped": 0,
    "RateLimited": 0,
    "RecursionMisses": 0,
    "Unaccounted": 0,
    "DecodeErrors": 0,
    "OutputErrors": 0,
    "UnknownActors": 0,
    "AuditMessages": 1,
    "CacheSize": 3,
    "CacheEvictions": 0,
    "RingBytes": 8388608,
    "RingHighWater": 4096,
    "PidNamespace": "host",
    "ProcLookups": "off",
    "LogLinesDropped": 0,
    "LogBroken": 0,
    "SelfCheck": "file:ok",
    "SelfChecksPassed": 1,
    "SelfChecksFailed": 0,
    "Uid": 0
  }
}
```

#### What the heartbeat counts

Members that are not in the example above, or do not explain themselves. All count from the start of the sensor. Those marked * are there only when they are not zero:

| Member | Counts |
|---|---|
| `KernelSubmitted`, `KernelDropped` | What the kernel programs handed over, and what found the ring full |
| `KernelRepeats` | The same process with the same file or peer again within `--seen` seconds, held back in the kernel |
| `RateLimited` | Held back by the limit for each process |
| `Unaccounted`, `RecursionMisses`, `DecodeErrors` | Handed over and never received; programs the kernel skipped; records that made no sense |
| `NoOwner`, `IoUringLost`, `IoUringMissesAtMost`, `SyscallsSkipped`, `ObjectMismatches` | TCP connections whose process was not recorded when they began; file operations of an io_uring that could not be reported; how often the kernel skipped the programs about them, the most that can be missing besides; calls that returned success without having run; descriptors that held something else than the call had opened |
| `Filtered`* and `FilteredByRule`* | Events a rule of the configuration or the profile dropped, in all and by rule |
| `RepeatsCounted` | Events that became one more on the count of an earlier one |
| `OpensNotWatched`* | Files opened whose name is on the watch list and whose path is not (another `shadow` than `/etc/shadow`) |
| `UnknownActors` | Events of a process the sensor knew nothing of but its number |
| `UdpReplies` | Datagrams of a server to its clients beyond the sample that is reported |
| `ActionsNeedAuditing`* | Not a count: the event types that arrive from this kernel only while auditing is on |

In `SensorDropped`, `Reason` says why, `Count` how many, and `About` or `ByKind` what they were about: the kind of kernel record (`FileOpen`, `UdpFlow`, `SystemChange`) or of call (`unlink`, `accept`), not an `ActionType`, because what was lost was never looked at closely enough to get one.

### Syslog form

The same JSON object, behind a traditional (RFC 3164) header, facility local0, level info (`<134>`). This line was received by rsyslog in the receiver test ([`exec-corpus/results/v9/receivers.md`](exec-corpus/results/v9/receivers.md)):

```text
<134>Dec  5 18:22:18 vm yelloweye[17864]: {"TimeGenerated":"2026-12-05 ...
```

Semicolons are escaped as `\u003b`, because Log Analytics strips them from syslog messages; the `LinuxSensorEventsSyslog` parser restores them.

### Event types

The profile column says from which profile on a type is on: **m**inimal, **b**alanced, **v**erbose (the default). Defender's own names are used where Defender has the event on some platform; Microsoft does not document which `ActionType` values its Linux agent writes, so the others are this kit's words in the same style. In `AdditionalFields` only what applies is there; a marker is either `true` or absent.

| `ActionType` | Profile | What it is | `AdditionalFields` |
|---|---|---|---|
| **process** | | | |
| `ProcessCreated` | m | Every exec, including fileless (`IsMemfdExec`) and `ld.so` direct launches (`IsLoaderExec`). `FolderPath` is the file the kernel resolved; `ExecPath` is the string passed to exec | `ScriptPath`, `EffectiveUid`, `PreviousFileName`, `PreviousProcessUniqueId` (exec without a fork), `ArgCount` (an argument is empty or holds whitespace), `ArgvTruncated`, `ArgvBytes`, `ArgvEmpty`, `ArgvUnavailable`, `ImageUnavailable` |
| `ProcessExited` | b | The end of a process, those that only forked included | `ExitCode` or `Signal`, `CoreDumped` |
| **file** | | | |
| `FileCreated` | m | New files, hard links, symbolic links, devices, named pipes, `O_TMPFILE` | `HardLinkOf`, `SymlinkTarget` (as written), `Unnamed`, `FileType`, `Device` (what a device file stands for, `8:0`), `RequestedMode` |
| `FileModified` | b | A file was opened for writing (not: how much was written), or was emptied or cut, by the way it was opened, by its name or by its descriptor. Also the switches in `/proc` and `/sys` on the watch list | `Truncated`, `NewSize`, `KernelControl`, `LinkCount` (it has other names too), `FileOwnerUid` |
| `FileDeleted`, `FileRenamed` | b | `PreviousFolderPath` for the old name | `Exchanged` (the two changed places) |
| `DirectoryCreated`, `DirectoryDeleted` | v | | `RequestedMode` |
| `FileModeChanged` | m | `FileMode` in octal, such as `4755` | |
| `FileOwnerChanged` | v | | `NewOwnerUid`, `NewOwnerName`, `NewOwnerGid` |
| `FileCapabilitiesChanged` | m | `setcap` and what does the same | `Permitted`, `Inheritable`, `Effective` |
| `FileAttributesChanged` | b | Extended attributes (labels of SELinux among them), ACLs, and the flags of `chattr` | `Operation` (`set`, `remove`, `set_flags`), `Attribute`, `Value`, `ValueSize`, `ValueTruncated`, `Acl`, `InodeFlags`, `Immutable`, `AppendOnly` |
| `FileTimesChanged` | v | The times of a file were set by hand: by `tar`, `cp -p` and package managers, and by who wants a file to look old | `ModificationTime`, `AccessTime` (`now` for one that is set to the time of the call); `ModificationTimeSeconds`, `AccessTimeSeconds` for years no date can be written for |
| `FileAccessDenied` | b | What the kernel refused (`EACCES`, `EPERM`) of all of the above, and of programs to start | `Operation` (the system call), `Error`, `RequestedAccess` (`read`, `write`, `read,write`, `execute`), `OpenFlags`, and what was to be set: `RequestedMode`, `NewOwnerUid`, `NewSize` |
| `SensitiveFileRead` | m | A file on the watch list was opened for reading. Counted per process image and session, see `repeats` | `FileOwnerUid`, `LinkCount`, `WatchedNameOnly` |
| `RawDeviceOpened` | b | A disk (also as `/dev/sg*`, `/dev/mtd*`, `/dev/nvme0` or below `/dev/bsg`), the memory of the machine (`/dev/mem`, `kmem`, `port`) or a keyboard or mouse (`/dev/input`, `/dev/hidraw*`) was opened, by whatever name. What is read or written that way passes every file system and its rights | `Device` (its number, `8:0`), `FileType`, `OpenFlags` |
| `FileRead` | none | Every file any process opens for reading. Only when it is switched on by name | `OpenFlags` |
| **network** | | | |
| `ConnectionSuccess` | m, UDP: b | Outgoing TCP. UDP: the first datagram of a process to a peer in `--seen` seconds | `FromBoundPort` (looks like the answer of a server: a sample) |
| `ConnectionFailed` | b | TCP | `Error` or `Errno` |
| `ListeningConnectionCreated` | m, UDP: b | TCP listen; a UDP socket bound to a port of the program's choice | |
| `InboundConnectionAccepted` | m | TCP accept | |
| `DnsQuery` | b | A query to port 53 over UDP. The name is in `RemoteUrl`, the server in `RemoteIP` | `QueryType`, `NameTruncated`, `MalformedName`, `NameUnreadable` |
| **kernel** | | | |
| `UnixSocketConnected` | m | A connection to a unix socket on the list `watch.sockets`: whoever may talk to a container engine is root on the host | |
| `MemfdCreated` | m | A file in memory | `Flags` |
| `ProcessTraced` | m | ptrace attach, seize, traceme | `Request`, `TracerPid`, `TracerFileName`, `TargetPid`, `TargetTid`, `TargetFileName`, `TargetProcessUniqueId`, `TargetPidArgument`, `TargetUnresolved` |
| `ProcessMemoryWritten`, `ProcessMemoryRead` | m | `process_vm_writev` into another process, `process_vm_readv` from it | `TargetPidArgument`, `TargetPid`, `TargetFileName`, `TargetFolderPath`, `TargetProcessUniqueId` |
| `ProcessSignaled` | b | A signal to another process, by `kill`, `tgkill`, `tkill` or a pidfd. Not signal 0, which only asks, and not a process's own | `Signal`, `SignalName`, `TargetScope` (a group of processes, or all), and the target as above |
| `TerminalInputInjected` | m | `TIOCSTI`: typing into a terminal as if somebody sat at it | |
| `FileOpenedByHandle` | b | `open_by_handle_at`: a file by its number, past the directories above it. A way out of a container | `OpenFlags` |
| `CredentialsChanged` | b | A running process changed its user or group ids. The same change again is not reported (`sshd` and `sudo` go back and forth between two accounts), unless the process had no right to it: a daemon that gave up root for good and is root again | `Old`, `New` (all eight ids) |
| `BpfProgramLoaded` | m | | `ProgId`, `ProgType` (or `ProgTypeId`), `ProgName` |
| `KernelModuleLoaded`, `KernelModuleUnloaded` | m | | `ModuleName` |
| `KexecLoaded` | m | Another kernel was loaded | |
| `SystemCall` | b | The calls named under `syscalls` in the configuration, as they are | `SystemCall` (the name), `SystemCallNumber`, `Arg0` to `Arg5` (`Arg1`, `Arg2`, `Arg3`, `Arg4`; hexadecimal, those that are 0 left out), `Result` or `Error` |
| `OperationDenied` | b | What the kernel refused (`EACCES`, `EPERM`) of the calls behind this part of the table: a signal, a mount, a low port, other ids, a module, a namespace | `Operation` (the system call), `Error`, and what was asked for: `RequestedUid`, `RequestedGid`, `RequestedEffectiveUid`, `RequestedEffectiveGid`, `RequestedSavedUid`, `RequestedSavedGid`, `Request` or `RequestNumber` (ptrace), `BpfCommand` or `BpfCommandNumber`, and the members of the event it would have been |
| `FileSystemMounted` | b | Changes of propagation alone are left out. With the newer interface (`MountApi` = `move_mount`, which `mount` of util-linux 2.39 and later can use) the source of a bind mount is its device, there are no flags, and a remount is not seen | `MountSource`, `FileSystemType`, `MountFlags`, `MountApi` |
| `FileSystemUnmounted` | v | | `Lazy` |
| `NamespaceChanged` | b | `unshare`, `setns` (`nsenter`, container runtimes), and `clone` into new ones | `Operation`, `Namespaces`, `TargetPid` (the new process) |
| `RootDirectoryChanged` | b | `chroot`, `pivot_root` | `Operation`, `NewRoot` |
| `RawSocketCreated` | m | Raw and packet sockets: scanners, sniffers, `ping` | `Family` (or `FamilyId`), `Type`, `SocketProtocol` |
| `IoUringCreated` | b | A process that can do work without a system call for each piece of it. From Linux 6.0 on its [work on files is reported](#known-gaps) as well, with the marker `ViaIoUring` | `Entries` |
| `SystemTimeChanged`, `HostnameChanged` | m | Steps of the clock, not its fine adjustment by NTP | `Clock`, `StepMilliseconds`, `NewHostname`, `NewDomainName` |
| **logon** | | | |
| `LogonSuccess` | m | A session was opened. `LogonType`: `RemoteInteractive`, `Interactive`, `Batch`, `Service`, `Network`, `Elevation` (sudo, su) or `Other`. The profiles `balanced` and `minimal` leave out `Batch` and `Service`. Where `RemoteDeviceName` is set, `RemoteIP` is what that name resolves to ([known gaps](#known-gaps)) | `Source` (`audit`, `audit_login` or `session_id`), `Terminal`, `RemoteDeviceName`, `PamModules`, `ClaimedExe` |
| `LogonFailed` | m | One for each refusal by PAM, one for each connection on which only sshd refused | `FailureReason`, `Attempts`, `Command` (what sudo did not allow), and as above |
| `LoginUidSet` | m | A process without root gave itself a login id. That is not a logon, and no login program does it | `Source` |
| `LogonSessionEnded` | v | | |
| `PasswordChangeAttempt` | m | | `Operation`, `Failed`, `ClaimedExe` |
| `UserAccountCreated`, `UserAccountDeleted`, `UserAccountModified` | m | What useradd, usermod, chage and the like report. `AccountName` is the account that was changed | `Operation`, `Failed`, `ClaimedExe` |
| `UserAccountAddedToLocalGroup`, `UserAccountRemovedFromLocalGroup`, `SecurityGroupCreated`, `SecurityGroupDeleted` | m | | `GroupName`, `GroupId`, `Operation`, `Failed`, `ClaimedExe` |
| `ServiceStarted`, `ServiceStopped` | b | What systemd reports about its units | `ServiceName`, `Failed` |
| `SecurityPolicyDenied` | m | SELinux, AppArmor or seccomp stopped something, or would have (`Permissive`) | `Source` (`selinux`, `apparmor`, `seccomp`), `Operation`, `Permissions`, `Permissive`, `ObjectName`. SELinux: `TargetClass`, `SourceContext`, `TargetContext`. AppArmor: `Profile`, `ProfileNamespace`, `TargetProfile`, `PeerProfile`, `Info`. Where they apply: `Capability`, `CapabilityNumber`, `SourcePort`, `DestinationPort`, `Family`, `SocketType`, `SignalName`, `SystemCall`, `Signal` |
| `SecurityPolicyChanged` | m | SELinux: `setenforce`, a boolean, a new policy. AppArmor: a profile loaded, replaced, removed | `Source`, `Operation`, `Setting`, `Value`, `OldValue`, `Profile`, `Failed` |
| `AuditConfigChanged` | m | The settings or the rules of the kernel's auditing were changed. This and the next two arrive only while auditing is on (`auditctl -s`: `enabled 1`) | `Setting`, `Value`, `OldValue`, or `Operation`, `RuleKey`, `RulePath`; `Failed` |
| `FirewallRulesChanged` | m | A table of iptables or nftables was changed | `Operation`, `Table`, `Family`, `Entries` |
| `PromiscuousModeChanged` | m | A network interface began or ended to take in what is meant for others | `Interface`, `Operation` |
| **health** | | | |
| `SensorHeartbeat`, `SensorDropped` | always | See [Integrity and loss accounting](#integrity-and-loss-accounting) | |

#### Raw details

With `"detail": "full"`, which goes with the profile `verbose`, `AdditionalFields` of every event also has, where they apply:

| Members | What they are |
|---|---|
| `ActorUid`, `ActorGid`; and where they differ from these: `ActorEffectiveUid`, `ActorEffectiveGid`, `ActorSavedUid`, `ActorSavedGid`, `ActorFilesystemUid`, `ActorFilesystemGid` | The ids of the acting process at that moment. A program started has its own as `Uid`, `Gid`, `EffectiveUid`, `EffectiveGid`, `SavedUid`, `SavedGid`, `FilesystemUid`, `FilesystemGid` |
| `ActorCapabilities`, `Capabilities` | The effective capabilities, as the kernel has them (a hexadecimal mask, as in `/proc/PID/status`) |
| `ThreadId` | The thread that did it, when it is not the first one |
| `FileInode`, `FileDevice`, `FileType`, `FileOwnerUid`, `FileOwnerGid`, `LinkCount`, `FileSystemType` | The file, from the kernel's own record of it. `FileMode` and `FileSize` are columns |
| `OpenFlags` | How it was opened: `O_WRONLY\|O_CREAT\|O_EXCL` |
| `TargetFolderPath` | The program of a process that something was done to |

Each of them can be left out by itself: `"output": { "all": { "drop": ["AdditionalFields.ActorCapabilities"] } }`.

`Tags` has the words of the `tag` rules that fit.

Markers any event can have: `ViaIoUring` (done through an io_uring and not by a system call, so whatever watches system calls has not seen it), `UserNamespace` (the process is in a user namespace of its own), `PathSource` = `syscall_arg` (the path is what the process passed, not what the kernel resolved), `PathUnresolved`, `PathTruncated`, `PathUnreadable`, `NonUtf8` (the same three about the old name of a rename: `OtherPathUnresolved`, `OtherNonUtf8`), `OtherMountNamespace` (the path is that of another mount namespace), `ActorNameUnverified` (the process is older than the sensor, and its name is what it calls itself), `Compat32` (a 32-bit system call), `SyscallFiltered` (under seccomp or a tracer, which can fake a result), `ObjectMismatch`, and `RepeatCount` with `RepeatOfReportId` and `RepeatFirstSeen` on an event that stands for repeats.

### Exit codes

| Code | Meaning | Restarted by the unit |
|---|---|---|
| 0 | Stopped in order | Yes, unless `systemctl stop` did it |
| 1 | A failure that may pass: out of descriptors or memory, unwritable output directory, loader died | Yes, every 5 s |
| 2, or ended by a signal | A crash (panic, or the watchdog's SIGABRT) | Yes |
| 10 | Not enough privilege to load BPF programs | No |
| 11 | The kernel has no BTF, and `--fallback` was not given | No |
| 12 | The kernel lacks something the sensor cannot do without, or `--strict` and something is missing | No |
| 13 | The kernel's verifier rejected the process programs | No |
| 64 | A mistake in the arguments or the configuration file | No |

Codes 10 to 13 also appear in the last heartbeat (`Reason` = `kern_exit`, `KernExitCode`, `KernError`). The full list of symptoms, causes and fixes is in [`sensor/TROUBLESHOOTING.md`](sensor/TROUBLESHOOTING.md).

---

## Sending the events on

The sensor itself has no network, so whatever carries the events away reads the files. There are three ways, and they can run side by side:

| Way | For | Where |
|---|---|---|
| Azure Monitor Agent | Microsoft Sentinel, hosts in Azure or connected with Arc | [Sentinel integration](#sentinel-integration), below |
| The kit's shipper: `shipping/setup.sh`, or `--ship` with the one-line installer | Everything else, and Sentinel without that agent | [`shipping/README.md`](shipping/README.md) |
| An agent you already have | Fluent Bit, Filebeat, OpenTelemetry Collector, rsyslog, Splunk's forwarder | [`shipping/agents/`](shipping/README.md#an-agent-you-already-have) |

The shipper is [Vector](https://vector.dev), set up as a service of its own for each destination, with an account that can read the event files and nothing else. `setup.sh` fetches it, compares the checksum, asks for what is missing, and says whether the destination takes the events:

```bash
cd /opt/yelloweye/shipping
sudo ./setup.sh --list
sudo ./setup.sh s3 --set S3_BUCKET=my-logs --set S3_REGION=eu-central-1
sudo ./setup.sh splunk --env-file /root/splunk.env          # SPLUNK_HEC_URL=..., SPLUNK_HEC_TOKEN=...
sudo ./setup.sh --status
```

| Goes to | Destinations |
|---|---|
| Storage and staging | [Amazon S3](shipping/README.md#amazon-s3-and-stores-like-it) and stores like it (MinIO, R2, Ceph), [Azure Blob Storage](shipping/README.md#azure-blob-storage), [Google Cloud Storage](shipping/README.md#google-cloud-storage), [Kafka and Azure Event Hubs](shipping/README.md#kafka-and-azure-event-hubs), [a directory or a share](shipping/README.md#a-directory-or-a-share) |
| A SIEM | [Splunk](shipping/README.md#splunk), [Elastic](shipping/README.md#elastic), [OpenSearch](shipping/README.md#opensearch), [CrowdStrike Falcon LogScale and Next-Gen SIEM](shipping/README.md#crowdstrike-falcon-logscale-and-next-gen-siem), [Google Security Operations](shipping/README.md#google-security-operations-chronicle), [Loki](shipping/README.md#grafana-loki), [Datadog](shipping/README.md#datadog), [Sentinel through its API](shipping/README.md#microsoft-sentinel-without-ama), [QRadar, ArcSight and Graylog by syslog](shipping/README.md#syslog-qradar-arcsight-graylog), [Cribl, Sumo Logic, Panther, Logstash by HTTP](shipping/README.md#any-http-collector) |
| Out of a bucket again | [Athena, DuckDB, and the SIEMs that read buckets](shipping/README.md#from-a-bucket-into-a-siem) |

**The other end.** What to set up in the SIEM or on the log server before the first host sends is in [`shipping/RECEIVERS.md`](shipping/RECEIVERS.md): steps for Splunk, LogScale, Google SecOps, QRadar, ArcSight, Graylog, OpenSearch, Logstash, Cribl, Panther and Sumo Logic, and [ready configurations](shipping/receivers/) for a central rsyslog or syslog-ng, Logstash, Graylog, Panther and Google SecOps.

In a bucket the events are gzipped JSON lines, in directories by the hour in which they happened, which is what Athena, Spark, Splunk's and Elastic's S3 inputs and Sentinel's storage connector expect:

```text
s3://my-logs/yelloweye/dt=2026-12-24/hour=11/web-01-20261224T110512Z-0b7f3c52-6f0e-4e0e-9a55-0d6b3f6d1c11.json.gz
```

Everything in the event files arrives at least once: the shipper goes on from the last place the destination has confirmed, through outages, restarts and refused credentials. (What a relay takes in as syslog [cannot be sent again](shipping/README.md#one-host-that-sends-for-others).) No destination was tested with a vendor's cloud. [What was tested, and against what](shipping/README.md#what-was-tested-and-against-what) says which ones ran against the real server and which against a stand-in.

---

## Sentinel integration

The full runbook, with every command for bash, fish and PowerShell, is [`DEPLOY-AND-TEST.md`](DEPLOY-AND-TEST.md). In short:

```bash
cd sentinel
# 1. Render the table, DCR and function bodies, and validate them against Microsoft's API specs
python3 tools/deploy.py --subscription <sub-id> --resource-group <rg> --workspace <workspace> --location <region> --out build
python3 tools/check_bodies.py build                  # expect: 0 problem(s)

# 2. Deploy: table, then DCR, then the seven functions (all PUTs, so safe to re-run)
python3 tools/deploy.py --subscription <sub-id> --resource-group <rg> --workspace <workspace> --location <region> --out build --deploy

# 3. Install AMA on each host and associate it with the DCR
az vm extension set --name AzureMonitorLinuxAgent --publisher Microsoft.Azure.Monitor --ids <vm-resource-id> --enable-auto-upgrade true
az monitor data-collection rule association create --name linux-sensor --rule-id <dcr-id> --resource <vm-resource-id>
```

On each host, AMA's account must be able to read the files and nobody else should (runbook §3.4). Before any real sensor runs, [`gen_events.py`](sentinel/tools/gen_events.py) writes contract-valid synthetic events (documentation IP ranges, a fake secret, deliberate `ReportId` gaps) so the whole ingestion path can be proven first.

What gets deployed:

| Object | Purpose |
|---|---|
| `LinuxSensorEvents_CL` | The table: 50 typed columns ([`table.json`](sentinel/table.json)) |
| DCR (`dcr-linux-sensor`) | AMA reads `/var/log/yelloweye/events-*.json`. The transform redacts secrets again and drops AMA's `FilePath`, which on synthetic data was about 10% of billable bytes |
| `LinuxDeviceProcessEvents`, `LinuxDeviceFileEvents`, `LinuxDeviceNetworkEvents`, `LinuxDeviceLogonEvents`, `LinuxDeviceEvents` | Defender-shaped views, with `Timestamp` and Defender column names. The last one has everything the other four do not |
| `LinuxDeviceTimeline(device, lookback)` | One host as a single ordered timeline |
| `LinuxSensorEventsSyslog(lookback)` | The same 50 columns from the `Syslog` table, for the syslog transport, and the time the collector had the message (`CollectorTime`) |

Health queries in [`sentinel/queries/`](sentinel/queries/): `sensor-silence`, `sensor-integrity` and `reportid-gaps` are meant to become scheduled analytics rules before the first production ring (an ADS write-up is in [`ADS-sensor-health.md`](sentinel/queries/ADS-sensor-health.md)). `sensor-missing` lists the machines that have the Azure Monitor Agent and no sensor. `sensor-health`, `sensor-loss`, `sensor-rate-limited`, `sensor-config` (which hosts log less than the rest, and why) and `smoke-test` are for operations.

### Example queries

All of these were type-checked with Microsoft's Kusto.Language analyzer against the table schema and the kit's functions, using the kit's own checker (`sentinel/tools/kqlcheck`), and run over test events with the kit's own runner, which follows Microsoft's documentation of the language. A Log Analytics workspace has not run them.

What ran on one host in the last hour:

```kusto
LinuxDeviceProcessEvents
| where Timestamp > ago(1h) and DeviceName == "web-01" and ActionType == "ProcessCreated"
| project Timestamp, AccountName, LoginUid, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp asc
```

Root commands, attributed to the person who logged in (the audit login ID survives `sudo`):

```kusto
LinuxDeviceProcessEvents
| where Timestamp > ago(1d) and ActionType == "ProcessCreated"
| where AccountUid == 0 and isnotnull(LoginUid) and LoginUid != 0
| summarize Commands = count(), Sample = take_any(ProcessCommandLine) by DeviceName, LoginUid, LoginSessionId
| order by Commands desc
```

Which executables talk to the most destinations:

```kusto
LinuxDeviceNetworkEvents
| where Timestamp > ago(1d) and ActionType == "ConnectionSuccess"
| summarize Connections = count(), Destinations = dcount(RemoteIP) by DeviceName, InitiatingProcessFolderPath
| order by Destinations desc
```

Logons that failed often and then worked, from one address (only failures before the last success count):

```kusto
let successes = LinuxDeviceLogonEvents
    | where Timestamp > ago(1d) and ActionType == "LogonSuccess" and isnotempty(RemoteIP)
    | summarize LastSuccess = max(Timestamp) by DeviceName, RemoteIP;
LinuxDeviceLogonEvents
| where Timestamp > ago(1d) and ActionType == "LogonFailed"
| join kind=inner successes on DeviceName, RemoteIP
| where Timestamp < LastSuccess
| summarize Failed = count(), Accounts = make_set(AccountName, 20) by DeviceName, RemoteIP, LastSuccess
| where Failed >= 10
```

For one host as a single timeline: `LinuxDeviceTimeline("web-01", 1h)`.

**Hunting.** [`sentinel/queries/hunting`](sentinel/queries/hunting) has thirteen queries, one behaviour each. The head of each file names the ATT&CK technique and the report it comes from, what it needs, what it misses and what else it finds:

| Query | Behaviour |
|---|---|
| [`persistence-files`](sentinel/queries/hunting/persistence-files.kql) | New or changed cron jobs, units, shell profiles, SSH keys, PAM, sudo, udev and the like |
| [`server-starts-shell`](sentinel/queries/hunting/server-starts-shell.kql) | A web, application or database server starts a shell or an interpreter |
| [`exec-from-memory-or-tmp`](sentinel/queries/hunting/exec-from-memory-or-tmp.kql) | Programs and scripts from a memfd or a world-writable directory |
| [`setuid-or-capabilities`](sentinel/queries/hunting/setuid-or-capabilities.kql) | A file was made setuid or given capabilities, and by whom |
| [`container-escape`](sentinel/queries/hunting/container-escape.kql) | Kernel controls, namespaces, disks, modules or the container engine touched from a container |
| [`secrets-first-read`](sentinel/queries/hunting/secrets-first-read.kql) | A program reads a file with secrets for the first time on that host |
| [`process-injection`](sentinel/queries/hunting/process-injection.kql) | ptrace, `process_vm_writev` or `/proc/PID/mem` into another process |
| [`process-memory-read`](sentinel/queries/hunting/process-memory-read.kql) | The memory of another process was read |
| [`disk-opened-directly`](sentinel/queries/hunting/disk-opened-directly.kql) | A program that is no disk tool opened a disk for writing |
| [`files-made-to-look-old`](sentinel/queries/hunting/files-made-to-look-old.kql) | The time of a program, a unit or a setting was set back |
| [`logons-failed-then-success`](sentinel/queries/hunting/logons-failed-then-success.kql) | Many failed logons, then a success from the same address |
| [`logs-emptied`](sentinel/queries/hunting/logs-emptied.kql) | Logs deleted, emptied or replaced |
| [`logging-stopped`](sentinel/queries/hunting/logging-stopped.kql) | Audit, logging and security services stopped, killed or frozen; audit rules and SELinux switched off |

Any query of the kit runs over the sensor's files without a workspace, for an account that may read them:

```bash
node sentinel/tools/kqlcheck/kqlrun.js --events '/var/log/yelloweye/events-*.json' sentinel/queries/hunting/persistence-files.kql
```

**Volume.** In the benign and build runs an event averaged 535 billable bytes. At 200,000 events per host per day, that is about 0.107 GB per host per day ([`REVIEW-V4.md` §1.1](REVIEW-V4.md#11-what-the-sensor-costs)). Estimate your own with [`volume_estimate.py`](sentinel/tools/volume_estimate.py) on canary output.

---

## Replacing auditd

Yelloweye reports what the usual audit rules are there to record, with no rule written, and one command takes a host from one to the other:

```bash
curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-YellowEyes/main/get.sh | sudo bash -s -- --replace-auditd
```

Where the sensor is installed already, the second half of it alone, first as a rehearsal that changes nothing:

```bash
sudo /opt/yelloweye/sensor/replace-auditd.sh --show
sudo /opt/yelloweye/sensor/replace-auditd.sh
```

It reads the rules the kernel has loaded, makes the sensor's configuration from them, restarts the sensor and waits until it runs. Only then auditd is stopped and disabled and its rules are unloaded. Nothing below `/etc/audit` is changed, so `replace-auditd.sh --undo` brings auditd back as it was, and so does removing the sensor. It stops before it has changed anything when a rule has nothing here that stands for it or was not understood, when another program gets its events from auditd (an active plugin; setroubleshoot's, which RHEL and its relatives often have, is only mentioned: the denials it explains are events of the sensor, `SecurityPolicyDenied`), or when the kernel is too old for the BPF programs; `--force` goes on all the same. What no option gets past is a sensor that does not run: a host is never left without either.

Some baselines make the kernel stop the host when an audit record is lost (`-f 2`). With no daemon to take the records that would only be a matter of time, so the script says that it found this and sets `-f 1` (a line in the kernel's log). `--undo` puts it back.

The images of RHEL 10 and its relatives have auditd without `auditctl`, which is in a package of its own there, `audit-rules` [11]. Then there are no rules to read: auditd is stopped and disabled, and because nothing is left that could switch auditing on at the next start, the script says how to have that too.

> [!IMPORTANT]
> **A baseline that names auditd goes on naming it.** The DISA STIGs ask for the audit service itself, and evidence for CIS or PCI DSS is usually checked by looking for its rules. Ask whoever signs that off before you switch it off. To keep both, see [Running both](#running-both).

### What becomes of the rules

`yelloweyed --from-audit` reads rule files, a directory of them, or what `auditctl -l` prints, and writes a configuration. It is a program that reads and prints: it needs no root and changes nothing.

```bash
/usr/local/libexec/yelloweye/yelloweyed --from-audit /etc/audit/rules.d > yelloweyed.json
```

Three things come out of a rule. Its **key** becomes a tag on the events that fit it, with its conditions on the path, the login id, the program and so on. What is **not on by itself** is switched on: a file to watch for reading (`watch.read`), a system call without an event type of its own (`syscalls`). And a rule that says **never** becomes one that drops, but only as far as nothing goes that auditd would have recorded: not what was refused, not an event type that other calls lead to as well, and not what a rule before it asks for, because in auditd the first one that fits counts. In front of the configuration stands every rule, with the events that stand for it and what is missing:

```jsonc
// ---- covered: 3
// 30-site.rules:1  -w /etc/shadow -p rwa -k identity
//     SensitiveFileRead, FileCreated, FileModified, FileDeleted, FileRenamed, ...
// 30-site.rules:3  -a always,exit -F arch=b64 -S mlock2 -k memory
//     SystemCall
//
// ---- partly: 1
// 30-site.rules:4  -a always,exit -F arch=b64 -S ptrace -F a0=0x4 -k injection
//     ProcessTraced, OperationDenied
//     missing: the requests of a debugger after it has attached (PEEK, POKE, GETREGS and the like)
```

The rule files that come with auditd 3.1.2 (the STIG, OSPP, PCI DSS and NISPOM sets and the building blocks for others) have 235 rules and settings. 173 are covered. 45 are covered partly, and the list says what is missing: mostly files in `/proc` and `/sys` that no watch list names, a debugger's single requests, and the adjustments of the clock that a time service makes all the time. Of the STIG's 36 rules, 32 are covered and 4 partly (the clock, and mounts that only change how others are passed on). 11 are settings of auditd itself, with nothing to do. 3 are not covered (every system call of a process that ends in `EINVAL`, and failures of `close`), and 3 are exceptions that are not carried over, so there is more to see than before. For the sets of the baselines, the same activity was recorded by auditd with those rules and by Yelloweye with the configuration made from them, process by process ([`auditd/compare.py`](exec-corpus/auditd/compare.py)): of the 109 times that auditd wrote a key for one of 70 acts, the sensor has it 106 times. The other three are one act, a program that asks for the state of the clock and does not move it ([results](exec-corpus/results/v12/auditd-compare.md)).

### Where to look for things

| With auditd | With Yelloweye |
|---|---|
| `ausearch -k identity` | `AdditionalFields.Tags` has every key that fits, not only the first: `grep 'Tags[^:]*:[^:]*identity' /var/log/yelloweye/events-*.json`, or `AdditionalFields has "identity"` in KQL |
| `-w PATH -p wa` | Nothing to do: every file is reported. A `tag` rule gives it a name |
| `-w PATH -p r` | `"watch": { "read": ["default", "/path"] }`, or `FileRead` for every file |
| `-S CALL` | The [event type](#event-types) for it, or `"syscalls": ["default", "CALL"]` |
| `-F exit=-EACCES`, `-F success=0` | `FileAccessDenied`, `OperationDenied` |
| `-F auid>=1000 -F auid!=unset` | `"when": { "LoginUid": ">=1000" }`. `"unless": { "LoginUid": "*" }` is what no login is behind |
| `-a never,...` | A `drop` rule |
| `auid`, `ses`, `uid`, `euid` | `LoginUid`, `LoginSessionId`, `ActorUid`, `ActorEffectiveUid` |
| `SYSCALL`, `EXECVE`, `CWD`, `PATH`, `PROCTITLE` with one number | One line |
| `USER_LOGIN`, `USER_AUTH`, `USER_START`, `USER_END`, `USER_CMD` | `LogonSuccess`, `LogonFailed`, `LogonSessionEnded` |
| `ADD_USER`, `DEL_USER`, `USER_CHAUTHTOK`, `ADD_GROUP`, `GRP_MGMT` | `UserAccountCreated` and the types next to it |
| `SERVICE_START`, `SERVICE_STOP` | `ServiceStarted`, `ServiceStopped` |
| `AVC`, `SECCOMP`; `MAC_STATUS`, `MAC_POLICY_LOAD`, `MAC_CONFIG_CHANGE` | `SecurityPolicyDenied`; `SecurityPolicyChanged` |
| `CONFIG_CHANGE`, `NETFILTER_CFG`, `ANOM_PROMISCUOUS` | `AuditConfigChanged`, `FirewallRulesChanged`, `PromiscuousModeChanged` |

### What auditd can and Yelloweye cannot

- **Every system call of a process or a program** (a rule without `-S`). Here a call is reported for what it does, or by name if it is on the list.
- **Failures other than a refusal.** `EACCES` and `EPERM` are reported. A file that was not there (`ENOENT`) is not, except for calls on the list, which have every result.
- **Reading in directories further down.** `watch.read` takes a file or what lies directly in a directory. `FileRead` has every file, and is a lot; reads of `/proc` and `/sys` are in it only for the names on the watch list.
- **The requests of a debugger** after it has attached (`PTRACE_POKEDATA` and the like), `close`, a fork that starts no program, connections to unix sockets that are not on the list, and devices other than disks, memory and input.
- **Keystrokes** (`pam_tty_audit`). That is left out on purpose: they contain passwords, and nothing could redact them.
- **Single conditions of a rule** that have no counterpart, such as an SELinux label or an argument of a call that has an event type. The tag then goes to more events than the rule was about, and the list says so.
- **Stopping the host rather than losing an event** (`-f 2`). Yelloweye never holds anything up. What it loses it counts and reports.
- **Kernels without BTF**, where it has programs started and logons only, and processors other than x86_64 and arm64.

### By hand

What the script does, for a host without systemd or to do it with your own tools:

1. Install the sensor and let it run. Put the output of `--from-audit` at `/etc/yelloweye/yelloweyed.json`, look at it with `--check-config`, and restart the sensor.
2. Let both run as long as you need to compare them. They do not get in each other's way.
3. Unload the rules, and only then stop auditd: rules that stay loaded without a daemon make the kernel write their records to its own log. (Rules locked with `-e 2` can only go at the next start of the host.)

   ```bash
   sudo auditctl -f 1        # if the rules said -f 2, a lost record would stop the host, and nobody takes them now
   sudo auditctl -D
   sudo systemctl disable auditd
   sudo service auditd stop
   ```

4. Leave auditing on, without rules. The kernel reports changes of the firewall, of audit rules and of a card's mode only while it is on. The one rule below keeps it from doing work for every system call of every process, which it otherwise does from the moment auditing was on once. All of this has to be set again at every start of the host.

   ```bash
   sudo auditctl -a never,task
   sudo auditctl -e 1
   ```

   With `auditctl -e 0` instead, those three event types stay away (`AuditConfigChanged`, `FirewallRulesChanged`, `PromiscuousModeChanged`); logons, accounts, services and what SELinux and AppArmor deny arrive all the same.

Back again: `sudo systemctl enable --now auditd`, which loads the rules from `/etc/audit` again.

---

## Yelloweye compared with auditd

auditd is the Linux Audit subsystem's user-space daemon. It is mature, ships everywhere and is named by compliance baselines. As a source of events Yelloweye can take its place ([Replacing auditd](#replacing-auditd)). This section says what the difference is: what the kit measured, what primary sources say, and where auditd still wins.

### Side by side

| | auditd | Yelloweye |
|---|---|---|
| **Exec visibility** (kit corpus, 30 exec methods) | 30 of 30 (kit v3 run) | 30 of 30 (v10, 2026-12-24) |
| **Shape of one event** | Several records (`SYSCALL`, `EXECVE`, `CWD`, one `PATH` per path, `PROCTITLE`) that share one `msg=audit(time:serial)` ID and are closed by an `EOE` record. The consumer has to reassemble them [1][2] | One JSON object on one line |
| **Command-line encoding** | Any argument containing a space, a double quote, a control character or a byte outside `0x21` to `0x7e` is written in hex. `PROCTITLE` is the NUL-separated command line, so any multi-argument command is hex, and it is cut at 128 bytes. A long argv is split across several `EXECVE` records [3] | A plain JSON string, up to 4,095 bytes of argv, with truncation flagged (`ArgvTruncated`, `ArgvBytes`) |
| **Context on each event** | `pid`, `ppid`, `auid`, `ses`, `exe`, `comm`. The parent's command line means finding the parent's own exec event | The actor and its parent inline (`InitiatingProcess*`, including the parent's command line and the grandparent's name), plus the same kernel login fields (`LoginUid`, `LoginSessionId`) |
| **Schema for Sentinel** | Needs a parser or a plugin to become usable. Tools such as Laurel (an auditd plugin that writes JSON) and go-audit (a replacement daemon) exist for that reason [4] | Defender column names, a typed table, functions, a DCR, an event contract and validators |
| **What is recorded as installed** | What the rules ask for, and the rules files that distributions install ask for nothing. Plus logons, account changes and services, which programs report by themselves | Everything in the [event types](#event-types) table but `FileRead` |
| **Secrets on command lines** | Logged in full, hex-encoded only where the rule above applies; there is no redaction step | Redacted in the daemon, and again in the DCR transform |
| **Cost** | See [below](#what-each-of-them-costs) | |
| **When it cannot keep up** | When the backlog (default 64) fills, the auditing process **waits**, up to `backlog_wait_time` (default 60 s), and then the failure flag decides: silent, printk or panic. Losses show in the `lost` counter of `auditctl -s` [5] | Never slows the workload. A full ring drops the record and counts it, and every loss arrives in Sentinel as a `SensorDropped` event with a count and a reason, while `ReportId` gaps catch anything lost after the sensor |
| **Sharing the host** | The kernel accepts one registered audit daemon and refuses to replace a live one. go-audit and osquery's audit mode compete with auditd for that socket. Since Linux 3.16 there is a best-effort, read-only multicast group, which needs `CAP_AUDIT_READ` and works only in the initial network namespace [6] | Reads with BPF where the messages enter, and joins that multicast group besides, so it displaces neither auditd nor an audit plugin |
| **Containers** | Audit control is refused outside the initial user namespace. The "audit container identifier" patch series (last posted as v10 in December 2020) was never merged, so records carry no container ID [7] | `ContainerId` and `UnitName` from the cgroup path. The heartbeat reports `PidNamespace`, and `--procfs` supports running without the host's PID namespace |
| **io_uring** | Syscall rules (`-S openat` and the like) do not see io_uring operations. Linux 5.16 added `AUDIT_URINGOP` records and a `uring` filter, but many operations opt out (READ, WRITE, SEND, RECV among them), so coverage is partial [8] | File operations through io_uring are reported like the system calls, marked `ViaIoUring`, from Linux 6.0 on (and on the current kernel of RHEL 9, whose 5.14 has a newer io_uring); extended attributes set that way and reads and writes are not. That a process set up a ring is reported on every kernel (`IoUringCreated`). TCP connections and UDP datagrams sent through io_uring are seen, because they are taken below the system call |
| **Health in the SIEM** | `auditctl -s` on the host reports the backlog and the `lost` counter [5]. Liveness and end-to-end checks in the SIEM have to be built around it | A heartbeat every 60 s with every counter, a self-check that proves the pipeline end to end, and silence, integrity and gap queries in Sentinel |
| **Kernel support** | Any kernel with audit | Everything on Linux 5.8+ and RHEL 8.4+ with BTF, x86_64 and arm64; processes and logons down to 3.10 |
| **Choosing what is logged** | Rules on system calls, paths and fields, given to the kernel with `auditctl` or a rules file [5]. Nothing is recorded until somebody has written them | Everything first; then a profile, event types and filters on any column, in one file. Event types that are off are not loaded |
| **Finding what a rule was about** | The key of one rule: the kernel stops at the first of a list that fits [10] | Every tag that fits (`Tags`) |
| **Compliance** | Required by baselines such as the DISA RHEL 9 STIG (V-258152, "RHEL 9 audit service must be enabled.") [9] | Not a compliance control |

### What each of them costs

The same loop of one operation, on the same host, with nothing, with auditd, and with Yelloweye as it is installed (`verbose`, every raw detail): [`bench/sensorbench.py --audit-rules`](exec-corpus/bench/sensorbench.py).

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

More, with the processor time of the recording programs and the version before this one: [`cost.md`](exec-corpus/results/v12/cost.md).

### What one event looks like

For auditd, Laurel's documentation shows a real event for a one-line Perl command ([laurel-about(7)](https://github.com/threathunters-io/laurel/blob/master/man/laurel-about.7.md)). It is **seven lines**: `SYSCALL`, `EXECVE`, `CWD`, three `PATH` records and `PROCTITLE`, all tied together only by the ID `1626611363.720:348501`. The script argument is a hex string in `EXECVE`, and so is the whole command line in `PROCTITLE`. Its first line begins:

```text
type=SYSCALL msg=audit(1626611363.720:348501): arch=c000003e syscall=59 success=yes exit=0 a0=55c094deb5c0
```

For Yelloweye, the same kind of event is the single `ProcessCreated` line shown in [Example events](#example-events): readable command line (with the secret removed), resolved path, parent and login identity, ready for `LinuxDeviceProcessEvents`.

### Where auditd is still the right tool

- **Compliance.** If a baseline (DISA STIG, CIS, PCI DSS evidence) requires auditd, keep it. Yelloweye does not replace that control.
- **Old or unusual kernels.** Without BTF, Yelloweye reports processes and logons only, and on other architectures than x86_64 and arm64 nothing. auditd is the collector there.
- **"Never lose an event" over "never slow the host".** auditd can make processes wait, or panic the kernel (`-f 2`), rather than drop a record. Yelloweye never blocks the workload; it drops under extreme pressure and tells you exactly how much.
- **What Yelloweye does not record.** [The list](#what-auditd-can-and-yelloweye-cannot): every call of a program whatever it does, failures other than a refusal, keystrokes, and a few more.
- **Locked configuration.** `auditctl -e 2` makes the audit rules immutable until reboot. Yelloweye's tamper controls are detective instead: `ReportId` gaps, heartbeat silence, the checksum of the configuration in every heartbeat (`Config`), `BpfProgramLoaded`, and `unaccounted` reads of its ring buffer.

### Running both

Where auditd must stay, keep its rules to what compliance needs, and do not collect exec twice without a reason. They do not disturb each other: `--from-audit` can still turn the rules into tags, so that both logs answer to the same keys, and `AuditConfigChanged` reports who touches the rules. Give auditd `-b 8192`, and decide deliberately between waiting (`backlog_wait_time`) and dropping (`-f`) ([`SECURITY-AND-PERFORMANCE.md` §3.3](SECURITY-AND-PERFORMANCE.md#33-recommendations-for-yelloweye)). Check for `-a never,task`: `auditctl(8)` says it makes every new process skip all audit rule processing and that many systems install it by default [5]. Even with no audit rules loaded, the kernel writes an `AUDIT_BPF` record for every BPF program load and unload whenever audit is not off, which gives a second, independent witness to tampering with Yelloweye's own programs ([`SECURITY-AND-PERFORMANCE.md` §2.4](SECURITY-AND-PERFORMANCE.md#24-watching-other-bpf)).

### References

Kernel source links point to the `torvalds/linux` tree at commit `9d6d8bd` (v7.4-rc5).

1. Linux Audit project, "Writing Good Events": https://github.com/linux-audit/audit-documentation/wiki/SPEC-Writing-Good-Events ("An audit event is all records that have the same host (node), timestamp, and serial number.")
2. `EOE` record closing a multi-record event: [kernel/auditsc.c L1789-L1792](https://github.com/torvalds/linux/blob/9d6d8bdd5ad5f97fc1894cdf89a6aeb3184d49d3/kernel/auditsc.c#L1789-L1792)
3. When strings are hex-encoded: [kernel/audit.c L2160-L2191](https://github.com/torvalds/linux/blob/9d6d8bdd5ad5f97fc1894cdf89a6aeb3184d49d3/kernel/audit.c#L2160-L2191). The 128-byte `PROCTITLE` limit: [kernel/auditsc.c L81](https://github.com/torvalds/linux/blob/9d6d8bdd5ad5f97fc1894cdf89a6aeb3184d49d3/kernel/auditsc.c#L81). `EXECVE` argument records: [kernel/auditsc.c L1574-L1611](https://github.com/torvalds/linux/blob/9d6d8bdd5ad5f97fc1894cdf89a6aeb3184d49d3/kernel/auditsc.c#L1574-L1611)
4. Laurel: https://github.com/threathunters-io/laurel and [laurel-about(7)](https://github.com/threathunters-io/laurel/blob/master/man/laurel-about.7.md) ("All non-trivial events are split across multiple lines"). go-audit: https://github.com/slackhq/go-audit
5. `auditctl(8)`: https://man7.org/linux/man-pages/man8/auditctl.8.html. Rule ordering and performance: `audit.rules(7)`, https://man7.org/linux/man-pages/man7/audit.rules.7.html
6. One audit daemon: [kernel/audit.c L1331-L1336](https://github.com/torvalds/linux/blob/9d6d8bdd5ad5f97fc1894cdf89a6aeb3184d49d3/kernel/audit.c#L1331-L1336). Multicast group: https://kernelnewbies.org/Linux_3.16 and `capabilities(7)`, https://man7.org/linux/man-pages/man7/capabilities.7.html. osquery on the conflict with auditd: https://osquery.readthedocs.io/en/stable/deployment/process-auditing/
7. Initial user namespace only: [kernel/audit.c L1076-L1088](https://github.com/torvalds/linux/blob/9d6d8bdd5ad5f97fc1894cdf89a6aeb3184d49d3/kernel/audit.c#L1076-L1088). Audit container ID series: https://lwn.net/Articles/841056/
8. io_uring auditing: https://kernelnewbies.org/Linux_5.16, https://lwn.net/Articles/858023/, and the per-operation `audit_skip` flags in [io_uring/opdef.c](https://github.com/torvalds/linux/blob/9d6d8bdd5ad5f97fc1894cdf89a6aeb3184d49d3/io_uring/opdef.c)
9. DISA RHEL 9 STIG, V-258152: https://www.stigviewer.com/stigs/red_hat_enterprise_linux_9/2026-05-20/finding/V-258152
10. The first rule of a list that matches ends the search: [kernel/auditsc.c L837-L845](https://github.com/torvalds/linux/blob/9d6d8bdd5ad5f97fc1894cdf89a6aeb3184d49d3/kernel/auditsc.c#L837-L845)
11. `auditctl` and `augenrules` in `audit-rules`: the [package definition](https://git.almalinux.org/rpms/audit/src/branch/c10/audit.spec) of AlmaLinux 10

BPF facts used elsewhere in this README: the BPF ring buffer, https://www.kernel.org/doc/html/latest/bpf/ringbuf.html (added in 5.8, https://kernelnewbies.org/Linux_5.8); `CAP_BPF` and `CAP_PERFMON` since 5.8, `capabilities(7)` above; kernel BTF at `/sys/kernel/btf/vmlinux`, https://docs.kernel.org/bpf/libbpf/libbpf_overview.html; `auid` surviving `su` and `sudo`, https://access.redhat.com/articles/4409591 and `pam_loginuid(8)`, https://man7.org/linux/man-pages/man8/pam_loginuid.8.html.

---

## Next to Defender for Endpoint

Yelloweye records what Defender for Endpoint's tables are about, under the same column names. It is a recorder and nothing else:

| | Defender for Endpoint on Linux | Yelloweye |
|---|---|---|
| **What it is** | Antivirus, detections, response and an inventory of weaknesses, with a recorder below | The recorder. What to make of the events is up to your SIEM; [13 hunting queries](sentinel/queries/hunting/) are a start |
| **Where events come from** | An eBPF sensor. Where that cannot run, netlink: programs starting and ending, but no file and no socket events ([Microsoft](https://learn.microsoft.com/en-us/defender-endpoint/linux-support-ebpf)) | BPF programs and the kernel's audit messages. Where BPF cannot run, programs starting and logons, and the heartbeat lists what is missing |
| **What is recorded** | Microsoft points to the schema reference in the portal for the values of `ActionType`, and does not say which of them its Linux agent sends ([DeviceEvents](https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table)) | [66 event types](#event-types), each with what is in it, what it cannot see and from which kernel on it is there |
| **Where the events go** | Microsoft's cloud | A file on the host; from there [where you want](#sending-the-events-on) |

With Yelloweye every event type can be switched, every column filtered and the form of the output chosen, in [one file](#configuration), and what is lost is counted with its reason in the same table as the events. How far Defender lets you do the same was not looked into. [`defender-union.kql`](sentinel/queries/defender-union.kql) asks hosts with Defender and hosts with Yelloweye in one query. Nothing speaks against both on one host, but that was not tried.

---

## Testing and evidence

Every measurement in this README comes from a test in this repository, and the raw output is committed under [`exec-corpus/results/`](exec-corpus/results/) (v2 to v13). v13 changed the programs about files, the loader and the daemon, and [its page](exec-corpus/results/v13/README.md) says which of these were run again for it; the others are from v12:

| Test | Command | Result |
|---|---|---|
| Kit self-test (offline) | `python3 sentinel/tools/selftest_kit.py` | 33 passed, 0 failed |
| Exec corpus (30 exec methods) | `exec-corpus/harness.sh` with `SENSOR_GLOB` | 30 of 30, against strace and an eBPF observer at the same time |
| Distribution kernels (3.10 to 7.3, x86_64 and arm64) | `exec-corpus/kernel-lab/run.py` | 35 of 35 without a failure: 29 run every program, 6 the fallback ([table](exec-corpus/results/v13/kernel-lab.md)) |
| Whole distributions: the one line, the service, logons, accounts, a restart, updating, uninstalling | `exec-corpus/distro-lab/run.py` | 23 of 23 images (21 releases, two of them also on arm64), 946 checks, 0 wrong ([table](exec-corpus/results/v12/distributions.md)) |
| Every combination of settings | `exec-corpus/config-matrix/matrix.py` | 11,628 configurations checked, 125 mistakes tried, 67 live runs that cover every pair of 29 settings, here and on Ubuntu 24.04: 0 wrong |
| Every destination of the shipper: an outage, a kill, refused credentials | `exec-corpus/shipping/lab.py` | 60 of 60: 15 destinations in 20 set-ups, in both formats, with two versions of Vector; every event arrived ([table](exec-corpus/results/v12/shipping.md)) |
| What the shipper does with everything a refusal can look like | `exec-corpus/shipping/lab.py --poison`, `guard.py` | 14 of 14: held up for the time that is set, then passed over with what shared a request with it, and the rest arrives. `guard.py`: 24 of 24, and 36 of 36 planted bugs caught |
| The configurations for the receiving end, each run by the program it is for | `exec-corpus/shipping/receivers.py` | 5 of 5, every event as it was sent: rsyslog, syslog-ng, Logstash into Elasticsearch, Graylog, and Panther's schema in Panther's own tool. The sixth, the parser for Google SecOps, only by a reading of Google's documentation ([table](exec-corpus/results/v12/siem-receivers.md)) |
| The installer and the shipper under a real systemd | `sudo exec-corpus/sensor-security/oneline.sh` | 59 of 59 |
| Containers | `sudo exec-corpus/telemetry/docker.py` | 12 of 12: seen from the host, and the sensor in a container on Debian and Alpine |
| Kubernetes, as its guide sets it up | `sudo exec-corpus/telemetry/kubernetes.py` | 26 of 26 on a node of k3s ([output](exec-corpus/results/v13/kubernetes.md)) |
| What the documentation shows | `exec-corpus/dev/docs_check.py` | 889 checks (503 links, 200 options, 99 shell blocks, 50 shipper settings, 15 configurations, 22 documents for leftovers): 0 wrong |
| Telemetry acceptance | `sudo exec-corpus/telemetry/run.sh` | 4,368 expectations, 0 failures, as installed; as a non-root account and with `--verify-entry` as well |
| Loss accounting | `sudo exec-corpus/telemetry/stress.sh` | 27 of 27: written + reported lost = done, to the event |
| Syslog outages | `sudo exec-corpus/telemetry/outage.sh` | 53 of 53: files complete whatever the receiver does |
| Syslog through real rsyslog | `sudo exec-corpus/telemetry/receivers.sh` | 97 of 97 with rsyslog 8.2312 and syslog-ng 4.3 |
| The KQL itself, run over events (hunting queries, functions, the queries in these documents) | `node sentinel/tools/kqlcheck/hunting_test.js`, `query_test.js`, `kqlrun_test.js` | 171, 36 and 165 passed, 0 failed |
| The health queries against their Python models, over real sensor output | `python3 -I exec-corpus/telemetry/query_cross_check.py /var/lib/exec-corpus/health --rounds 40` | 4,276 comparisons, with random changes to the events: the same rows every time |
| Health queries (as models over real sensor output) | `sudo exec-corpus/telemetry/health.sh` | 63 checks: 60 pass, 0 fail, 2 blind by design, 1 informational |
| Diagnostics and fallbacks | `sudo exec-corpus/sensor-security/sensor-diagnostics.sh` | 68 of 68 |
| Unit and installer under a real systemd 255 | `sudo exec-corpus/sensor-security/sensor-systemd.sh` | 46 of 46 |
| Hardening | `sudo exec-corpus/sensor-security/sensor-hardening.sh` | 18 of 18 |
| Lifecycle (40 random starts and stops, a soak, stops under `--verify-entry`) | `sudo exec-corpus/sensor-security/sensor-lifecycle.sh` | 6 of 6 |
| Daemon unit tests | `cd sensor/daemon && go test .` | Pass, also with `-race` |
| Planted bugs (mutation testing) | `python3 -I sensor/tools/mutation_check.py`, `exec-corpus/dev/diagnostics_mutations.py` | 291 of 291 caught (daemon), 63 of 63 (loader and diagnostics, v12) |
| Fuzzing | `go test -fuzz` over 13 targets | No failure in 6.5 million executions |
| Loader decisions for other kernels | `./bin/ye-kern --self-test` | 10,799 of 10,799 |

Most of these ran on one machine whose kernel refuses the two UDP programs; UDP and DNS events were tested on the lab's kernels. Every pull request runs a good part of them on GitHub ([`tests.yml`](.github/workflows/tests.yml)): all that need no root, and on real virtual machines the installer, telemetry, loss accounting, syslog outages and hardening, the shipper with all its destinations, and Kubernetes. The labs that boot other kernels and whole distributions are run by hand.

The tests that load BPF programs run as root and flood the host with events. **Run them on lab VMs only.** Several refuse to start next to a running sensor (`sudo systemctl stop yelloweyed` first).

---

## Known gaps

The file, kernel and accept paths hook the system call, not the kernel object, because that is the level every kernel offers. These limits are measured in the acceptance test ([`sensor/README.md`](sensor/README.md#known-gaps-on-this-hook-level)):

**What a process can do without the sensor seeing it**

- **File work through io_uring before Linux 6.0.** It never passes the system call hooks. From 6.0 on the sensor sits on the kernel's own functions for it: files opened, created, changed, cut, deleted, renamed and linked that way, and directories, are reported with the marker `ViaIoUring`, in whatever way the kernel carries them out and also when it was told to keep quiet about the result. The current kernel of RHEL 9 has that too (the one of 9.0 has no io_uring at all). Not covered: 5.8 to 5.19 (Ubuntu 22.04 with 5.15, Debian 11, Amazon Linux 2), arm64 before 6.4, and extended attributes set through a ring. There `IoUringCreated` says which processes have a ring, and the heartbeat has `ye_uring` under `Kern.skipped`. Few server programs use one, so a rule on it is practical.
- **The address of an ssh logon where sshd looks names up.** With `UseDNS yes` in `sshd_config` (Amazon Linux 2 ships it so), sshd hands on the name of the client, and the audit record then has the address this name resolves to. Whoever runs the DNS of that name can add addresses to it. `RemoteDeviceName` is set on such events; `InboundConnectionAccepted` from sshd has the address of the connection itself. `UseDNS no` puts it into the logon as well.
- **DNS other than UDP port 53.** DNS over TCP, TLS and HTTPS shows up as a connection, without the name.
- **Calls through io_uring that are not file work either.** `accept`, `listen` and `bind` have operations there as well, and `InboundConnectionAccepted` and `ListeningConnectionCreated` do not see them; nor does `UnixSocketConnected` see a connection to a unix socket, or `RawSocketCreated` a socket, made that way. TCP and UDP going out are seen.
- **An empty file made by a call that fails.** From Linux 5.7 to 6.3, `open` with `O_CREAT` and `O_DIRECTORY` together makes a file and then says that it is no directory. That file shows as `FileModified` when somebody writes into it.

**What an event can get wrong**

- **Delete, rename and mode events carry the path as the caller passed it** (`PathSource` says so). A symbolic link in the path or `link/../name` gives another path than the file's, and a second thread can rewrite the string between the kernel's read and the sensor's.
- **Descriptor races.** A second thread can replace a just-returned descriptor before the sensor looks at it. Creates confirmed by `O_CREAT|O_EXCL` are then reported as `object_mismatch`; other opens are missed without a trace. A program made for nothing else, with a processor for each of its two threads, hid between 14 and 34% of the files it created (the middle of ten runs: 24%). The same goes for the descriptor a 32-bit program hands to `socketcall`, which stands in its memory.
- **`FileModified` means opened for writing**, not that anything was written. That is what a detection needs, and it costs one event for each open instead of one for each write.
- **What a logon message says is its sender's word.** The audit messages come from sshd, sudo, login and the account tools. A process with `CAP_AUDIT_WRITE` can send its own; `ClaimedExe` shows when the program that sent one is not the program it names.
- **Account names in a container** are looked up in the host's `/etc/passwd`. In messages about changed accounts and groups a number from a container stays a number.
- Only the first 4,095 bytes of a command line are captured (`ArgvTruncated`, `ArgvBytes`).

**What is not reported at all**

- What was written to a file or sent over a connection, and how much. The commands typed into a shell that start no program (`cd`, `export`, `echo` into a file: the file is reported).
- Environment variables: `LD_PRELOAD=x command` shows `command` only. The files such a variable names show when they are created, and `/etc/ld.so.preload` is on the watch list.
- Shared libraries as they are loaded. `FileRead` has the opening of them, if it is switched on.
- Datagrams received, and packets that belong to no socket of this host (routed ones, those of a container's own network stack in user space).

**What is only partly there**

- **The profile `minimal` leaves out `FileModified` and `FileRenamed`.** A line added to `/etc/passwd`, `authorized_keys` or a unit file shows with `balanced` and `verbose` only. `"events": {"FileModified": true, "FileRenamed": true}` puts them back.
- **Refusals are those the kernel gave as `EACCES` and `EPERM`.** A file that is not there, a full disk or a connection that is refused is none (`ConnectionFailed` has the last).
- **`FileRead` leaves `/proc`, `/sys` and the like out**, and is off unless it is asked for by name. `SensitiveFileRead` has what is on the watch list, there as well.
- **Changes of audit rules, of the firewall and of a card's mode need auditing switched on** in the kernel (`auditctl -e 1`, no rules needed). `yelloweyed --doctor` says when it is off, which is how Debian and Ubuntu start.

**What is sampled or limited, and counted**

- **UDP is reported when the datagram is sent**, once for each peer in `--seen` seconds. Whether it arrived is not known. Of the peers a server answers, eight for each port are reported and the rest is counted (`UdpReplies`).
- **The rate limit is per process.** Forty processes get forty allowances, and a process can use up its own before it acts. Events held back are counted and the process is named.

**What depends on the host**

- **Logons on kernels that cannot run BPF programs need auditing enabled** (`auditctl -s`: `enabled 1`) and Linux 3.16 or later. Without them `LogonSuccess` is taken from new session numbers and has no address, and `LogonFailed` and account changes do not arrive. Every other kernel reports them whether auditing is on or not.
- **AppArmor and SELinux are not asked** whether a program may send messages about logons. One of root's that they forbid it to is reported all the same, where the kernel would refuse the message. Without root's right to it (`CAP_AUDIT_WRITE` on the host) nothing is taken from anybody.
- **An account tool that reports to nobody** is not seen as one. `chpasswd` on RHEL 7 to 9, their relatives and Amazon Linux 2 is built without PAM and sends no message; that `/etc/shadow` was changed shows as a file event.
- **Kernels that cannot run BPF programs** (RHEL 7, Debian 10, Ubuntu 20.04 before 5.11, SLES 15 SP3 and older) give process, credential and logon events only, read from `/proc` a moment after the fact: a program that ends at once can have no command line, and one that is replaced by another at once (`timeout`, `env`) shows the second one twice.
- **Fully preemptible kernels from 7.0 on** (Arch's default, for one) can skip a program while it is preempted. The programs that run often have a second copy that covers for it. The two rare ones have none (`ye_kmod` for module loads, `ye_audit` for the messages about logons): there it takes two of the same within microseconds on one CPU. `RecursionMissesAtMost` in the heartbeat is the most that can have been missed.
- **Many file operations through io_uring at a time, on a fully preemptible kernel from 6.0 to about 6.14** (`preempt=full`; as they come, none of the kernels in the kernel lab lost any). Each of them has a thread of its own, and while one is preempted in the middle of a report, another on the same processor cannot make one. With 60 threads on four emulated processors that was 63 of 1,200 on Debian 12 with `preempt=full`. Newer kernels let the sensor switch preemption off for that moment, and nothing was lost there, on Fedora and Arch included. What is lost is counted: `SensorDropped` with the reason `io_uring`, `IoUringLost` in the heartbeat.

The fix for the first item and the path problems is to hook the operation rather than the system call (fentry or BPF LSM). Which kernels allow that differs a great deal more, so it is not in this version.

**Not tested:** Kubernetes on more than one node, with SELinux, or from a cloud provider; Azure Monitor Agent itself; a cloud or SIEM vendor's own service at the other end of the shipper; Splunk's Universal Forwarder; suspend and resume; lockdown `confidentiality`; a distribution on real hardware or a real hypervisor (the lab emulates the processor, so nothing about speed can be read off it).

---

## Building from source

Needs clang with the BPF target, llvm-strip, libbpf and libelf development files, zlib, zstd, gcc, python3 and Go 1.22 or later (use a currently supported Go). No Go modules are downloaded.

```bash
sudo apt-get install -y clang llvm libbpf-dev libelf-dev zlib1g-dev libzstd-dev gcc golang      # Debian, Ubuntu
sudo dnf install -y clang llvm libbpf-devel libbpf-static elfutils-libelf-devel zlib-devel gcc golang   # RHEL, Fedora
cd sensor && ./build.sh
sudo ./bin/yelloweyed --doctor
```

On an arm64 host the same command builds for arm64, into `bin/aarch64/`. `./build.sh aarch64` cross-builds on x86_64; its first lines say which packages that takes. One build runs on every kernel and distribution of its architecture: the kernel programs adapt to the kernel when they are loaded (CO-RE), and both programs are static.

`build.sh` sets `CGO_ENABLED=0`; a cgo build cannot drop privileges on every thread and refuses to start. With the toolchain listed in [`sensor/bin/BUILDINFO`](sensor/bin/BUILDINFO) the build gives the files of `sensor/bin/SHA256SUMS` byte for byte.

---

## Upgrading

**From kit v12.** Run the one-line installer, or `sudo ./install.sh --enable`. The configuration, the table and the queries stay as they are; no event type and no column was added or renamed. Four things are different afterwards:

- From Linux 6.0 on, files opened, created, changed, deleted, renamed and linked [through io_uring](#known-gaps) are reported, with `ViaIoUring` in `AdditionalFields`. Few programs work that way, so expect few more events.
- `SensorDropped` can have the reason `io_uring`. [`sensor-loss.kql`](sentinel/queries/sensor-loss.kql) knows it now; a copy of your own that lists the reasons needs the word.
- On a kernel without these functions the heartbeat has `ye_uring` under `Kern.skipped`. That is no fault of the host and sets no health flag.
- **If you ship to Grafana Loki, run [`setup.sh`](shipping/README.md#grafana-loki) once more** with your settings: its configuration has changed, and an update leaves that alone. After an outage of more than an hour Loki could refuse part of what had been waiting, and the shipper got stuck on it.

**From kit v11.** Run the one-line installer, or `sudo ./install.sh --enable`. A configuration of your own stays as it is; the table has no new column, and no event type was renamed. What is different afterwards:

- **New hosts log more, old ones keep their profile.** What is installed is `verbose` now: every event type but `FileRead`, no rules, every raw detail. A host that has v11's configuration keeps it, and so its `balanced`, which writes what it did and the new types that belong to it. `--replace-config` changes such a host over. [How much each profile writes](#how-much-each-profile-writes) has the numbers; look at them first, if the destination is paid by volume.
- **21 more event types**: see the [table](#event-types). A query on `ActionType` that takes everything it does not know should be looked at.
- **The event files stay under 4 GB** and leave 256 MB of the disk free (`max-mb`, `min-free-mb`), even when `keep-hours` has not passed. v11 had no limit.
- **Fewer `LogonSuccess`**: programs of services that change their login id are `LoginUidSet`.
- **Redaction covers more**, in the sensor and in the DCR transform. Deploy the Sentinel side again (`sentinel/tools/deploy.py`): the transform, most of the functions and most of the queries have changed.
- **The unit is stricter.** A drop-in that starts the sensor from another directory than `/usr/local/libexec/yelloweye` needs an `ExecPaths=` for it.

**From kit v10.** Run the one-line installer, or `sudo ./install.sh --enable`. The configuration, the table and the queries stay as they are; no event type and no column was added or renamed. Seven things are different afterwards:

- The programs are in `/usr/local/libexec/yelloweye`, because SELinux lets nothing from `/usr/local/lib` use the network. The old directory becomes a link to the new one, so a drop-in or a script that names it goes on working.
- Failed logons and changes of accounts arrive on hosts where auditing is off as well, which is what stock Debian and Ubuntu are. Expect events where there were none.
- There are fewer `CredentialsChanged` events: a program that switches back and forth between two accounts, as sshd and cron do, is reported once for each direction. A change that the process had no right to is reported every time.
- Events about accounts have the name where the message only had a number, and those about groups have the number in `GroupId` and no longer in `AccountUid`.
- `RawSocketCreated` belongs to the `kernel` module, where it always stood in this documentation. A configuration with `network` and without `kernel` in `modules` no longer gets it.
- On a host where failed logons and account changes depend on its auditing after all, the heartbeat names them in `ActionsNeedAuditing`.
- A configuration with a number out of range (a heartbeat under a second or over a day, hours below 0) or a syslog target without a port is now refused, with the reason. v10 took it and did something else. `--check-config` says so before a restart does.

**From kit v9.** Install over it: `sudo ./install.sh --enable`. Then deploy the Sentinel side again (`sentinel/tools/deploy.py`): the table has four more columns, the DCR streams them, and there are two more functions. Until that is done the new columns are dropped on the way and everything else arrives. Three things change for existing queries:

- There are more event types. The profile `balanced` writes everything v9 did and most of the new ones; `minimal` leaves out some that v9 wrote (exits, failed connections, deletes, renames, changed credentials).
- `SensorHeartbeat` has more fields. No column was renamed or removed.
- The unit has no network namespace of its own any more, because the audit messages arrive only in the host's. `IPAddressDeny=any` and the list of address families keep the sensor off the network instead. A drop-in with `PrivateNetwork=no` from v9 can go.

**From kit v8 (`cmdwatchd`).** Up to v8 this was the "Linux Sensor Kit". Uninstall `cmdwatchd` with the v8 installer first and **do not run both sensors at once**; the steps are in [`REVIEW-V9.md` §4](REVIEW-V9.md#4-what-a-host-or-a-workspace-set-up-from-v8-has-to-change).

---

## Repository layout and documentation map

| Path | What it is |
|---|---|
| [`INSTALL.md`](INSTALL.md) | Installing, by distribution, by hand, without the internet, on many hosts. **Start here for a host** |
| [`shipping/README.md`](shipping/README.md) | Sending the events to a SIEM, a bucket or a queue, with and without the kit's shipper |
| [`kubernetes/README.md`](kubernetes/README.md) | The sensor and the shipper on the nodes of a cluster |
| [`shipping/RECEIVERS.md`](shipping/RECEIVERS.md) | The other end: setting up the SIEM or a central syslog server to receive them |
| [`DEPLOY-AND-TEST.md`](DEPLOY-AND-TEST.md) | The runbook for Microsoft Sentinel: offline checks, lab hosts, deployment, canary, rollout. **Start here for Sentinel** |
| [`sensor/README.md`](sensor/README.md) | The reference sensor in depth: modules, kernels, systemd versions, containers, syslog, tests |
| [`sensor/TROUBLESHOOTING.md`](sensor/TROUBLESHOOTING.md) | Symptom, cause and fix for every fault provoked on the test VM |
| [`exec-corpus/README.md`](exec-corpus/README.md) | The exec corpus: what any sensor sees, with host-safety guarantees |
| [`SECURITY-AND-PERFORMANCE.md`](SECURITY-AND-PERFORMANCE.md) | Kit v3: TOCTOU, argv spoofing, least privilege, the cost of each observer including auditd, Sentinel cost |
| [`REVIEW-V4.md`](REVIEW-V4.md) | Performance (syscall tax, per-event cost), security review, telemetry acceptance |
| [`REVIEW-V12.md`](REVIEW-V12.md) | This version: in the place of auditd, everything on by default, four reviews and what they found, and what stays open |
| [`REVIEW-V5.md`](REVIEW-V5.md) to [`REVIEW-V11.md`](REVIEW-V11.md) | Each earlier release's bug and security pass, what changed, what was run again, and what stayed open |
| [`COMMENTING.md`](COMMENTING.md) | What a comment in this kit says, and how a comments-only change is proven |
| (not in this repository) | The companion research document, *Linux Telemetry Sensor: snoopy, the Alternatives, and a Defender-Style Design for Sentinel*, which the reviews refer to as "the research doc" |
| `sensor/bpf/` | Kernel programs (`yelloweye.bpf.c`), CO-RE type declarations, wire ABI |
| `sensor/kern/` | `ye-kern.c`, the loader and ring-buffer reader |
| `sensor/daemon/` | The Go daemon and its tests |
| `sensor/replace-auditd.sh` | Puts the sensor in the place of auditd, and back |
| `sensor/yelloweyed.json`, `sensor/yelloweyed-example.json` | The default configuration, and one with every entry in use |
| `sensor/bin/` | The tested x86_64 binaries, and in `aarch64/` the arm64 ones, each with `SHA256SUMS` and `BUILDINFO` |
| `sentinel/functions/`, `sentinel/queries/` | KQL functions, health queries, hunting queries |
| `get.sh` | The one-line installer |
| `kubernetes/` | Two DaemonSets for kustomize, and the Dockerfile for their images |
| `.github/workflows/tests.yml` | What runs on GitHub for every pull request |
| `shipping/setup.sh`, `shipping/run.sh` | Sets up the shipper for a destination; keeps it from losing what a destination refuses |
| `shipping/vector/`, `shipping/agents/`, `shipping/receivers/`, `shipping/consumers/` | The 15 destinations; configurations for other agents; configurations and parsers for the receiving end; index templates, a bucket policy, SQL for Athena and DuckDB |
| `exec-corpus/kernel-lab/` | Fetches the kernels of distributions and runs the sensor on each in QEMU |
| `exec-corpus/distro-lab/` | Boots the publishers' cloud images and installs the kit with the one line |
| `exec-corpus/config-matrix/` | Every combination of the settings through `--check-config`, and every pair of them live |
| `exec-corpus/auditd/` | The same acts under auditd and under the sensor, compared rule by rule |
| `exec-corpus/shipping/` | Every destination with outages, crashes and refused credentials; the agents; the SQL files |
| `sentinel/tools/` | `deploy.py`, validators, synthetic event generator, redaction source, KQL checker and runner, Microsoft API specs used for validation |
| `exec-corpus/results/` | Every test result, per kit version (results up to v8 still say `cmdwatchd` and `cw-kern`) |

Files are kept byte for byte: [`.gitattributes`](.gitattributes) sets `* -text` so that no Git line-ending conversion changes the scripts, the checksummed binaries or the evidence.

---

## Licensing

The repository's [`LICENSE`](LICENSE) is MIT. Note also:

- The kernel program ([`sensor/bpf/yelloweye.bpf.c`](sensor/bpf/yelloweye.bpf.c)) and the loader ([`sensor/kern/ye-kern.c`](sensor/kern/ye-kern.c)) carry `SPDX-License-Identifier: GPL-2.0` headers. The BPF object declares `GPL`, which the kernel requires before it lets a program call GPL-only helpers.
- The static `ye-kern` binary contains libbpf, libelf (elfutils), zlib, zstd and glibc.

Have the obligations checked before you distribute binaries outside your organization, or link dynamically. See the licensing note in [`sensor/README.md`](sensor/README.md#licensing-note). This is not legal advice.
