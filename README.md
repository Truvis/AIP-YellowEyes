<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="branding/logo-light.svg">
  <img alt="Yelloweye" src="branding/logo-light.svg" width="480">
</picture>

# Yelloweye

**Yelloweye is an eBPF telemetry sensor for Linux that writes Microsoft Defender-shaped events for Microsoft Sentinel.** Kernel programs record process, file, network and kernel activity. A small daemon with no privileges turns them into JSON Lines whose columns carry Defender for Endpoint names (`DeviceProcessEvents` style). Azure Monitor Agent (AMA) then ships them into one Sentinel table. Yelloweye only watches: it never blocks, kills or changes anything on the host.

This repository holds the whole kit:

| Part | What it is |
|---|---|
| [`sensor/`](sensor/) | The reference sensor: BPF programs, the `ye-kern` loader, the `yelloweyed` daemon, a hardened systemd unit and the installer |
| [`sentinel/`](sentinel/) | The Sentinel side: the custom table, the data collection rule (DCR), four Defender-shaped functions, a syslog parser, health queries, and tools that render, validate and deploy all of it |
| [`exec-corpus/`](exec-corpus/) | The evidence. A host-safe test corpus that measures what *any* Linux sensor sees and misses (strace, auditd, eBPF, snoopy and Yelloweye side by side), plus the sensor's acceptance, loss, outage, hardening and lifecycle tests, with every result file |
| [`branding/`](branding/) | The name, the logo files, and the tools that draw and check them |

> [!IMPORTANT]
> **Status: kit v9 (2026-12-05). It has been tested in a lab, not run in production.** Every test in the kit passes on one kernel (6.18.44, x86_64). The BPF programs relocate cleanly against the BTF of 46 kernels from 5.8 to 7.0, but no other kernel has actually run them. Nothing has run on RHEL, with SELinux, in Docker or Kubernetes, or through a live Azure Monitor Agent. 17 code-review findings are open, and three of them matter before you deploy. Read [Known gaps and open defects](#known-gaps-and-open-defects) first.

## Contents

- [Why Yelloweye exists](#why-yelloweye-exists)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Output](#output)
- [Sentinel integration](#sentinel-integration)
- [Yelloweye compared with auditd](#yelloweye-compared-with-auditd)
- [Testing and evidence](#testing-and-evidence)
- [Known gaps and open defects](#known-gaps-and-open-defects)
- [Building from source](#building-from-source)
- [Upgrading from kit v8 (cmdwatchd)](#upgrading-from-kit-v8-cmdwatchd)
- [Repository layout and documentation map](#repository-layout-and-documentation-map)
- [Licensing](#licensing)

---

## Why Yelloweye exists

Linux servers that do not run Microsoft Defender for Endpoint still need process, file and network telemetry in Sentinel. It should arrive in a shape that existing hunting content can use without a rewrite, and come with proof that it is complete. The existing options each fail one of those tests, and the kit measures how:

| Option | What goes wrong | Evidence |
|---|---|---|
| **snoopy** (`LD_PRELOAD` into every process) | Saw **8 of 30** exec methods. It missed `execvp`, `execl`, `posix_spawn`, `fexecve`, raw `syscall()`, fileless memfd execution, static binaries, Go and Python's `subprocess`, among others. It also costs about as much as auditd. | [`exec-corpus/README.md`](exec-corpus/README.md#sandbox-results-2026-11-22-kernel-61844-ubuntu-24045-glibc-239-musl-124-lockdownintegrity), [`SECURITY-AND-PERFORMANCE.md` §3.1](SECURITY-AND-PERFORMANCE.md#31-exec-storm-what-each-observer-costs) |
| **auditd** (Linux Audit) | Sees every exec (30 of 30), but under an exec storm it cost **16 to 20%** of throughput. One event is split across several records that share an ID, the output is not Defender-shaped, and only one daemon can own the kernel's audit socket, so it competes with other audit consumers. Details in [the comparison](#yelloweye-compared-with-auditd). | [`SECURITY-AND-PERFORMANCE.md` §3.1](SECURITY-AND-PERFORMANCE.md#31-exec-storm-what-each-observer-costs) |
| **A generic eBPF script** (one perf-buffer record per event) | Under 2,000,000 opens, the workload dropped to **27%** of its normal speed and the sensor still **lost 2.9%** of events. | [`SECURITY-AND-PERFORMANCE.md` §3.2](SECURITY-AND-PERFORMANCE.md#32-open-storm-where-per-event-delivery-breaks) |
| **A naive eBPF sensor** (names read at syscall entry, `/proc` re-read for context) | Recorded the wrong file for **34%** of opens under a two-thread race (the "Phantom" TOCTOU attack). Re-reading `/proc` later reported an attacker's disguised command line (ATT&CK T1036.011). | [`SECURITY-AND-PERFORMANCE.md` §2.1 and §2.2](SECURITY-AND-PERFORMANCE.md#2-sensor-design-can-the-telemetry-be-trusted) |

Yelloweye was designed against those failures:

1. **Defender-shaped output.** Columns are named as in `DeviceProcessEvents`, `DeviceFileEvents` and `DeviceNetworkEvents`. A hunting query written for Defender runs against `LinuxDeviceProcessEvents` once the table name is changed, as far as it uses the columns both share, and [`defender-union.kql`](sentinel/queries/defender-union.kql) queries Defender-managed hosts and Yelloweye hosts together.
2. **Names come from kernel objects, not from attacker-controlled memory.** The executable comes from the file the kernel actually loaded, file names come from the `struct file` behind the returned descriptor, and argv is captured once, at exec, from the new process image.
3. **Every loss is counted.** Each event carries a per-start sequence number (`ReportId`), and anything the sensor drops is reported as a `SensorDropped` event with a reason. In the stress test, events written plus events reported lost equals what the load generator did, to the event.
4. **Least privilege.** Only `CAP_BPF` and `CAP_PERFMON`, held only long enough to load the programs. The process that parses untrusted bytes (argv, file names) holds no capability, and the process that touched the kernel does no parsing.
5. **It says what it cannot see.** On a kernel that cannot run everything, every heartbeat lists the event types that cannot arrive (`ActionsMissing`). Nothing is silently left out.
6. **Measured, not asserted.** Every measurement in this README links to the test and the result file in this repository that produced it. Facts about auditd and the kernel link to primary sources.

---

## How it works

### Architecture

```mermaid
flowchart TB
  subgraph kernel["Linux kernel"]
    direction LR
    TP["BTF tracepoints<br/>sched_process_exec / fork / exit<br/>sys_exit, inet_sock_set_state, module_load"] --> BPF["BPF programs<br/>yelloweye.bpf.o (CO-RE)"]
    BPF --> RB[("BPF ring buffer<br/>8 MiB, 25% kept free<br/>of file events")]
  end
  subgraph host["Host user space"]
    direction LR
    K["ye-kern (C, static)<br/>loads and attaches, freezes maps,<br/>then drops all capabilities"] -- "frames over a pipe" --> D["yelloweyed (Go, stdlib only)<br/>decode, attribute, redact, render JSON,<br/>heartbeat, self-check; no capabilities"]
    D --> F["/var/log/yelloweye/<br/>events-YYYYMMDDHH.json"]
    D -. "optional" .-> S["syslog<br/>unixgram / tcp / udp"]
  end
  subgraph azure["Collection (AMA on the host) and Sentinel"]
    direction LR
    AMA["Azure Monitor Agent"] --> DCR["DCR transform<br/>redacts again, drops FilePath"] --> T[("LinuxSensorEvents_CL")]
    T --> FN["LinuxDeviceProcessEvents<br/>LinuxDeviceFileEvents<br/>LinuxDeviceNetworkEvents<br/>LinuxDeviceTimeline"]
  end
  kernel -- "ring buffer records" --> host
  host -- "AMA reads the event files" --> azure
```

| Process | Language | Runs as | Job |
|---|---|---|---|
| `ye-kern` | C, static, with the BPF object embedded | Starts with `CAP_BPF` + `CAP_PERFMON`, then holds no capability | Loads and attaches the programs, freezes the maps, copies ring-buffer records to its stdout as frames |
| `yelloweyed` | Go, standard library only, `CGO_ENABLED=0` | No capability; its child gets an empty environment | Decodes frames, attributes events to processes, redacts secrets, writes JSON Lines and syslog, reports its own health |

Under systemd, the unit runs both processes as a dedicated `yelloweye` account. It sets `AmbientCapabilities` and `CapabilityBoundingSet` to the two capabilities, adds `NoNewPrivileges`, `ProtectSystem=strict`, no network (`RestrictAddressFamilies=AF_UNIX`), `MemoryDenyWriteExecute` and `SystemCallFilter=@system-service bpf`. `systemd-analyze security` scores it **1.0 OK**, against **9.4 UNSAFE** for a naive unit ([`sensor/yelloweyed.service`](sensor/yelloweyed.service), [`SECURITY-AND-PERFORMANCE.md` §2.5](SECURITY-AND-PERFORMANCE.md#25-the-unit)).

### What each module records

Choose modules with `--modules` (default `process,file,network,kernel`). Health events are always on.

| Module | `ActionType` values | Kernel hook |
|---|---|---|
| `process` | `ProcessCreated`, `ProcessExited` | `sched_process_exec`, `sched_process_fork`, `sched_process_exit` (tp_btf). Processes already running at start are read once with a BPF task iterator |
| `file` | `FileCreated` (also hard links, symlinks, `O_TMPFILE`), `FileDeleted`, `FileRenamed`, `FileModeChanged` | `sys_exit` (tp_btf), successful calls only |
| `network` | `ConnectionSuccess`, `ConnectionFailed`, `ListeningConnectionCreated`, `InboundConnectionAccepted` | `inet_sock_set_state` (tp_btf), and `accept` at `sys_exit`. TCP only |
| `kernel` | `MemfdCreated`, `ProcessTraced`, `CredentialsChanged`, `BpfProgramLoaded`, `KernelModuleLoaded` | `sys_exit`, `module_load` |
| health | `SensorHeartbeat`, `SensorDropped` | The daemon |

Every event carries the acting process as `InitiatingProcess*` columns (its command line, account, unique ID and its parent's file name), so a file or network event can be read without a join. Columns and types are in [`sentinel/table.json`](sentinel/table.json), and the columns each `ActionType` must carry are in [`sentinel/contract.json`](sentinel/contract.json).

### Why the names can be trusted

These rules came from attacking earlier designs in the lab ([`SECURITY-AND-PERFORMANCE.md` §2](SECURITY-AND-PERFORMANCE.md#2-sensor-design-can-the-telemetry-be-trusted)):

- **Capture identity once, at exec.** argv, the executable, credentials, cwd and tty are read in `sched_process_exec` from the new process image. Later events refer to the process by `ProcessUniqueId` (boot ID, PID and start time) and never re-read `/proc`. When a process rewrites its own argv and `comm` after exec (T1036.011, as used by BPFDoor), Yelloweye still holds the real command line.
- **Name files from the kernel object.** In the Phantom race, a hook at `sys_enter_openat` that copied the path from user memory recorded the wrong file for **68,666 of 200,000 opens (34.3%)**. The `struct file` behind the returned descriptor was right every time, and that is what Yelloweye reads.
- **Report what it cannot vouch for.** A process under seccomp or a tracer can make a syscall return "success" without running it. Such events are marked `SyscallFiltered`. With `--verify-entry` they are replaced by an attributed `SensorDropped` (`syscall_skipped`). A descriptor swapped between the syscall and the sensor's look is reported as `object_mismatch`.
- **Watch other BPF.** Every BPF program load that is not the sensor's own becomes `BpfProgramLoaded`, since that is how eBPF rootkits such as ebpfkit and TripleCross arrive.

### Integrity and loss accounting

| Mechanism | What it gives you |
|---|---|
| `ReportId` + `SensorBootId` | A gap-free sequence per sensor start. A hole means an event was written and never reached the table: lost on the way, or deleted from the file. [`reportid-gaps.kql`](sentinel/queries/reportid-gaps.kql) finds holes, and [`reportid-gaps-locate.kql`](sentinel/queries/reportid-gaps-locate.kql) shows where they are |
| `SensorDropped` | One event per loss, with a count and a reason. Capacity: `ring_full`, `rate_limit`, `output`, `decode`, `recursion`, `no_owner`. Integrity: `unaccounted` (another process read the ring buffer), `selfcheck_failed`, `syscall_skipped`, `object_mismatch`. Notice: `rate_limit_started`, which names the process |
| `SensorHeartbeat` (every 60 s) | Modules running, programs and event types missing, counters for everything written and dropped, ring high-water mark, PID namespace, self-check result. [`sensor-silence.kql`](sentinel/queries/sensor-silence.kql) flags a host whose heartbeats stop |
| Self-check | After every heartbeat, the daemon creates and deletes one file and expects its own two events back through the kernel, ring and pipe. A sensor that has gone blind says so within one interval (`SelfCheck` = `file:FAILED`) instead of looking healthy |
| Ring reserve | File events may not use the last 25% of the ring, so a file flood cannot push out process events. Before this reserve, 0 of 100 process events survived a flood; with it, 100 of 100 did |
| Per-process file-event rate limit | 500/s with a burst of 2,000 by default. Whatever is held back is counted and the process is named. Process, network and kernel events are never rate-limited |

### Kernel support

x86_64 with BTF (`/sys/kernel/btf/vmlinux`) and Linux 5.8 or later. The loader checks what the running kernel offers and decides at start:

| Kernel | What runs |
|---|---|
| 5.18 and later | Everything |
| 5.11 to 5.17 | Everything. Processes already running at start get their command lines from `/proc` (`Snapshot` = `lite`) |
| 5.8 to 5.10 | The process module, the network module without accepted connections, and module loads from the kernel module. Other file and kernel events need BPF task storage, which arrived in 5.11 |
| Older than 5.8, or no BTF | Nothing. The sensor exits with code 12 or 11 and says why. [`REVIEW-V6.md` §3](REVIEW-V6.md) explains why there is no fallback |

By default a sensor that cannot run everything starts with what it can, and every heartbeat lists `ProgramsMissing`, `ModulesMissing` and `ActionsMissing`. `--strict` makes it refuse to start instead. To check a kernel you do not have at hand, copy its `/sys/kernel/btf/vmlinux` and run `sudo ./bin/ye-kern --check-btf FILE`.

---

## Quick start

### 1. Offline check (any OS with Python 3, no root)

```bash
git clone https://github.com/Truvis/AIP-YellowEyes.git
cd AIP-YellowEyes
python3 -m pip install --user jsonschema
npm --prefix sentinel/tools/kqlcheck ci        # optional: Microsoft's Kusto.Language analyzer, for the KQL check
python3 sentinel/tools/selftest_kit.py
```

Expected: `30 passed, 0 failed`. Without Node.js it prints `SKIP kqlcheck.js` and reports `29 passed, 0 failed`. This validates the DCR and table bodies against Microsoft's published API specs, type-checks every KQL file against the table schema, runs the redaction corpus, and checks that each checker still catches its planted bad inputs. On Windows, use `py -3` instead of `python3`.

### 2. Can this host run the sensor?

Do this on a **Linux lab VM** first. The doctor and the tests run as root, so keep the kit in a root-owned directory; a copy your account owns lets anything running as you change what root executes.

```bash
sudo install -d -o root -g root -m 0755 /opt/yelloweye
sudo cp -r ./. /opt/yelloweye/                  # from the root of your clone
sudo chown -R root:root /opt/yelloweye
cd /opt/yelloweye/sensor
(cd bin && sha256sum -c SHA256SUMS)              # the binaries the tests ran against
sudo ./bin/yelloweyed --doctor
```

The doctor checks the kernel, BTF, lockdown, privileges, both binaries, the output directory and file-descriptor limits. It loads every kernel program once without attaching it, then runs one harmless, marked action per module and confirms each event arrives. On a host where everything works it prints this (captured on the test VM, from [`sensor/TROUBLESHOOTING.md`](sensor/TROUBLESHOOTING.md#1-start-here-the-doctor)):

```text
yelloweyed ref-0.5.0 doctor
  ok    kernel                 Linux 6.18.44-fc-v819
  ok    kernel BTF             /sys/kernel/btf/vmlinux
  info  lockdown               not readable (securityfs is not mounted, or the kernel has no lockdown)
  ok    privileges             uid 0 with CAP_BPF and CAP_PERFMON
  ok    pid namespace          the host's
  ok    loader                 /home/user/yelloweye/sensor/bin/ye-kern, version 0.3.2
  ok    kernel programs        every program loads on this kernel (nothing was attached); startup snapshot: full
  info  output directory       /var/lib/exec-corpus/diag/ev-doctor does not exist yet; the sensor creates it (mode 0750)
  info  service manager        PID 1 is "process_api", not systemd: install.sh and the unit do not apply
                               -> start it by hand or from your init system: setpriv --reuid yelloweye --regid yelloweye-logreaders --clear-groups --inh-caps +bpf,+perfmon --ambient-caps +bpf,+perfmon --bounding-set -all,+bpf,+perfmon --no-new-privs /home/user/yelloweye/sensor/bin/yelloweyed --out-dir /var/log/yelloweye
  ok    live test: process     started a program: the event arrived
  ok    live test: file        created and deleted a file: the event arrived
  ok    live test: network     opened a TCP connection on loopback: the event arrived
  ok    live test: kernel      created a memfd: the event arrived
result: ready (0 failed, 0 warnings)
```

Exit code `0` means ready, `3` means it can run with the warnings shown (for example, a 5.8 to 5.10 kernel), and `1` means it cannot run. Every finding that is not `ok` comes with a line that says what to do. `--json` prints the same findings as JSON, and `--no-live` skips the end-to-end test.

### 3. Install it as a service

```bash
sudo ./install.sh --dry-run      # checks this host and says what it would do; changes nothing
sudo ./install.sh --enable       # /usr/local/lib/yelloweye, account yelloweye, yelloweyed.service; checks that it came up
systemctl status yelloweyed
journalctl -u yelloweyed
sudo sh -c 'tail -f /var/log/yelloweye/events-*.json'   # quoted: the directory is 0750, so your own shell cannot expand the glob
sudo /usr/local/lib/yelloweye/yelloweyed --doctor        # with the service running, tests that sensor end to end
```

The installer runs the doctor first and installs nothing if the sensor cannot run on the host (`--force` overrides that). On systemd 245 and older (RHEL 8, Ubuntu 20.04), which cannot give a non-root account `CAP_BPF` and `CAP_PERFMON`, it installs a drop-in that starts the sensor as root with `CAP_SYS_ADMIN`; both programs give that up after loading. `--as-root` chooses that mode anywhere. Remove everything with `sudo ./install.sh --uninstall`.

> [!WARNING]
> The binaries in `sensor/bin/` were built with Go 1.24.7, which is no longer supported upstream. They exist so the test results can be reproduced byte for byte. **Rebuild before you use the sensor anywhere that matters** (see [Building from source](#building-from-source)); the installer then reports a local build, which is expected.

---

## Configuration

Yelloweye is configured by command-line flags only. There is no config file to drift or to be tampered with separately from the unit. Under systemd you change the flags with a drop-in for `ExecStart=`.

### Options

All flags are checked against [`sensor/daemon/main.go`](sensor/daemon/main.go).

| Option | Default | Meaning |
|---|---|---|
| `--modules` | `process,file,network,kernel` | Which modules to load |
| `--out-dir` | `/var/log/yelloweye` | Hourly `events-YYYYMMDDHH.json`, mode 0640. `""` turns file output off |
| `--group` | | Group that may read the files (root runs only; under systemd use `Group=`) |
| `--keep-hours` | `0` (never) | Delete the sensor's own files after this many hours. AMA needs at least 48 |
| `--stdout` | off | Also write events to stdout |
| `--syslog` | off | Also send events to syslog: `unixgram:/path`, `udp:host:514` or `tcp:host:514`. Facility local0, tag `yelloweye` |
| `--syslog-format` | `bsd` | Header for `udp:` and `tcp:` targets: `bsd` (RFC 3164) or `rfc5424` |
| `--syslog-max` | `8000` | Largest syslog message in bytes; longer events are shortened and counted (`SyslogShortened`) |
| `--syslog-queue` | `4096` | Messages that may wait for a slow receiver (16 to 65,536). When the queue is full, new messages are dropped and counted |
| `--heartbeat` | `1m` | `SensorHeartbeat` interval; a self-check runs after each one |
| `--rate`, `--burst` | `500`, `2000` | File events per second, and burst, per process. `--rate 0` means unlimited |
| `--ring-mb` | `8` | Ring buffer size in MiB (power of two) |
| `--reserve-pct` | `25` | Share of the ring that file events may not use |
| `--wake-bytes` | `65536` | Wake the reader once this much data is waiting. `0` wakes it per record, which costs about 25 times the CPU on an exec workload |
| `--cache-max` | `131072` | Most processes to keep context for (`0`: no limit) |
| `--verify-entry` | off | Also hook syscall entry, so a result faked with seccomp or a tracer is reported instead of logged. Adds a second program to every syscall (about +15 ns each) |
| `--redact` | on | Remove secrets from command lines. Turn off with `--redact=false` |
| `--hash` | off | SHA256 of executed files the daemon can read (`HashSkipped` counts the rest) |
| `--no-snapshot` | off | Skip the startup snapshot of processes already running |
| `--strict` | off | Do not start unless every requested program and the startup snapshot can run |
| `--procfs` | | Where the host's `/proc` is mounted, for a sensor in a container without the host's PID namespace |
| `--log-level` | `info` | `error`, `warn`, `info` or `debug` to stderr (the journal). `--debug` adds libbpf's own output while loading |
| `--doctor` | | Check this host, say what is in the way and how to fix it, and exit. Use with `--json` or `--no-live` |
| `--version` | | Print the version |
| `--kern`, `--kern-args`, `--frames`, `--record`, `--selftest-redact` | | Loader path, and testing aids |

### Example: the default service

The unit as shipped ([`sensor/yelloweyed.service`](sensor/yelloweyed.service), abridged):

```ini
[Service]
Type=notify
NotifyAccess=main
ExecStart=/usr/local/lib/yelloweye/yelloweyed --out-dir /var/log/yelloweye
Restart=always
RestartSec=5s
RestartPreventExitStatus=64 10 11 12 13
WatchdogSec=30s
User=yelloweye
Group=yelloweye-logreaders
UMask=0027
LogsDirectory=yelloweye
LogsDirectoryMode=0750
AmbientCapabilities=CAP_BPF CAP_PERFMON
CapabilityBoundingSet=CAP_BPF CAP_PERFMON
SystemCallFilter=@system-service bpf
SystemCallErrorNumber=ENOSYS
SystemCallArchitectures=native
```

The sensor reports readiness and liveness to systemd itself (`READY=1` once the programs are attached and existing processes are known, `WATCHDOG=1` after that). The unit restarts it after any failure that may pass, and stops for the ones a retry cannot change (exit codes 64 and 10 to 13), so a host that cannot run the sensor ends as a failed unit with the reason in the journal.

### Example: high-assurance host

Turn on entry verification (catches faked syscall results), file hashing, refuse to run degraded, and keep three days of files:

```bash
sudo systemctl edit yelloweyed
```

```ini
[Service]
ExecStart=
ExecStart=/usr/local/lib/yelloweye/yelloweyed --out-dir /var/log/yelloweye --verify-entry --hash --strict --keep-hours 72
```

The empty `ExecStart=` line clears the shipped command before the new one replaces it. `--verify-entry` roughly doubles the per-syscall cost (about 15 ns to about 30 ns in [`REVIEW-V4.md` §1.1](REVIEW-V4.md#11-what-the-sensor-costs)).

### Example: also send to syslog (rsyslog on its own socket)

This is the tested route that loses nothing the sensor does not count. It avoids `/dev/log`, which on a systemd host goes through journald and its rate limits.

```bash
echo 'input(type="imuxsock" Socket="/run/yelloweye-syslog.sock")' | sudo tee /etc/rsyslog.d/20-yelloweye.conf
sudo rsyslogd -N1 && sudo systemctl restart rsyslog
sudo systemctl edit yelloweyed
```

```ini
[Service]
ExecStart=
ExecStart=/usr/local/lib/yelloweye/yelloweyed --out-dir /var/log/yelloweye --syslog unixgram:/run/yelloweye-syslog.sock
```

To send over TCP to a listener on the same host instead, open the unit's network sandbox for loopback only:

```ini
[Service]
PrivateNetwork=no
IPAddressDeny=
IPAddressAllow=localhost
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
ExecStart=
ExecStart=/usr/local/lib/yelloweye/yelloweyed --out-dir /var/log/yelloweye --syslog tcp:127.0.0.1:5514
```

Files remain the transport to build detections on. Any local user can write a message tagged `yelloweye` to a syslog socket, and UDP lost more than half of a 20,000-event burst in the receiver tests. Each route's measured losses are in [`sensor/TROUBLESHOOTING.md` §6](sensor/TROUBLESHOOTING.md#6-syslog-output).

### Example: a quick look by hand

```bash
sudo ./bin/yelloweyed --out-dir /var/log/yelloweye --stdout                 # all modules, events on stdout too
sudo ./bin/yelloweyed --out-dir "" --stdout --modules process,network      # no files; process and network only
```

Run as root by hand, the sensor still drops everything it does not need after loading.

### Containers

The sensor is meant to run on the host. In a container it needs the two capabilities, `bpf()` allowed by the seccomp profile, and either the host's PID namespace (`--pid=host`, `hostPID: true`) or the host's `/proc` mounted and `--procfs DIR`. Without either it still runs, says so in the heartbeat (`PidNamespace` = `own`, `ProcLookups` = `off`), and leaves names out for processes that were already running. Docker and Kubernetes themselves have **not** been tested; a PID namespace made with `unshare` stood in.

### Redaction

Command lines are scrubbed before they are written. The daemon redacts with [`sensor/daemon/redact_rules.json`](sensor/daemon/redact_rules.json), and the DCR transform repeats it in Azure as defense in depth. Rules: `url-credentials`, `authorization-header`, `secret-flags`, `secret-assignments`, `curl-user`, `mysql-inline-password`, `sshpass`, `jwt`, `aws-access-key-id`. Both copies are generated from [`sentinel/tools/redaction.py`](sentinel/tools/redaction.py), and the self-test checks that they match. Redacted values appear as `[REDACTED]`, as in the `curl` example below.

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

Below is one short story: `bash` starts `curl` with a password on its command line, `curl` connects out and writes a file, then exits, and the sensor sends its heartbeat. These lines were **rendered by the daemon's own encoder** in [`sensor/daemon`](sensor/daemon) from the synthetic kernel records its unit tests use (`TestExecFileExitFlow`, plus one TCP connect). They are the exact bytes the sensor writes for those records. The host name, IDs, addresses (RFC 5737 documentation ranges) and times are illustrative, and `SensorBootId` is the test fixture's value; on a real host it is the kernel `boot_id` followed by the sensor's start time.

```json
{"TimeGenerated":"2026-12-05T18:22:13.000Z","DeviceName":"web-01","DeviceId":"0f3c9a1e5b7d4e2a8c6b1d0e9f8a7b6c","SensorBootId":"b007b007-test","SensorVersion":"ref-0.5.0","ActionType":"ProcessCreated","ReportId":1,"FileName":"bash","FolderPath":"/usr/bin/bash","FileSize":35000,"FileMode":"0755","ProcessId":100,"ProcessCommandLine":"bash","ProcessCreationTime":"2026-12-05T18:22:13.000Z","ProcessUniqueId":"b007b007:100:2aovcow","ProcessComm":"bash","ExecPath":"/usr/bin/bash","ProcessCurrentDirectory":"/home/user","ProcessTty":"pts0","IsMemfdExec":false,"IsLoaderExec":false,"AccountName":"alice","AccountUid":1000,"LoginUid":1000,"LoginSessionId":4,"InitiatingProcessId":1}
{"TimeGenerated":"2026-12-05T18:22:15.000Z","DeviceName":"web-01","DeviceId":"0f3c9a1e5b7d4e2a8c6b1d0e9f8a7b6c","SensorBootId":"b007b007-test","SensorVersion":"ref-0.5.0","ActionType":"ProcessCreated","ReportId":2,"FileName":"curl","FolderPath":"/usr/bin/curl","FileSize":35000,"FileMode":"0755","ProcessId":200,"ProcessCommandLine":"curl -u alice:[REDACTED] https://example.invalid/","ProcessCreationTime":"2026-12-05T18:22:15.000Z","ProcessUniqueId":"b007b007:200:37rmakg","ProcessComm":"curl","ExecPath":"/usr/bin/curl","ProcessCurrentDirectory":"/home/user","ProcessTty":"pts0","IsMemfdExec":false,"IsLoaderExec":false,"AccountName":"alice","AccountUid":1000,"LoginUid":1000,"LoginSessionId":4,"InitiatingProcessId":100,"InitiatingProcessFileName":"bash","InitiatingProcessFolderPath":"/usr/bin/bash","InitiatingProcessCommandLine":"bash","InitiatingProcessCreationTime":"2026-12-05T18:22:13.000Z","InitiatingProcessUniqueId":"b007b007:100:2aovcow","InitiatingProcessAccountName":"alice","InitiatingProcessParentId":1}
{"TimeGenerated":"2026-12-05T18:22:15.500Z","DeviceName":"web-01","DeviceId":"0f3c9a1e5b7d4e2a8c6b1d0e9f8a7b6c","SensorBootId":"b007b007-test","SensorVersion":"ref-0.5.0","ActionType":"ConnectionSuccess","ReportId":3,"RemoteIP":"203.0.113.7","RemotePort":443,"LocalIP":"192.0.2.10","LocalPort":40000,"Protocol":"Tcp","InitiatingProcessFileName":"curl","InitiatingProcessFolderPath":"/usr/bin/curl","InitiatingProcessId":200,"InitiatingProcessCommandLine":"curl -u alice:[REDACTED] https://example.invalid/","InitiatingProcessCreationTime":"2026-12-05T18:22:15.000Z","InitiatingProcessUniqueId":"b007b007:200:37rmakg","InitiatingProcessAccountName":"alice","InitiatingProcessParentId":100,"InitiatingProcessParentFileName":"bash","LoginUid":1000,"LoginSessionId":4}
{"TimeGenerated":"2026-12-05T18:22:16.000Z","DeviceName":"web-01","DeviceId":"0f3c9a1e5b7d4e2a8c6b1d0e9f8a7b6c","SensorBootId":"b007b007-test","SensorVersion":"ref-0.5.0","ActionType":"FileCreated","ReportId":4,"FileName":"out.bin","FolderPath":"/tmp/out.bin","FileMode":"0640","InitiatingProcessFileName":"curl","InitiatingProcessFolderPath":"/usr/bin/curl","InitiatingProcessId":200,"InitiatingProcessCommandLine":"curl -u alice:[REDACTED] https://example.invalid/","InitiatingProcessCreationTime":"2026-12-05T18:22:15.000Z","InitiatingProcessUniqueId":"b007b007:200:37rmakg","InitiatingProcessAccountName":"alice","InitiatingProcessParentId":100,"InitiatingProcessParentFileName":"bash","LoginUid":1000,"LoginSessionId":4}
{"TimeGenerated":"2026-12-05T18:22:17.000Z","DeviceName":"web-01","DeviceId":"0f3c9a1e5b7d4e2a8c6b1d0e9f8a7b6c","SensorBootId":"b007b007-test","SensorVersion":"ref-0.5.0","ActionType":"ProcessExited","ReportId":5,"FileName":"curl","FolderPath":"/usr/bin/curl","ProcessId":200,"ProcessCreationTime":"2026-12-05T18:22:15.000Z","ProcessUniqueId":"b007b007:200:37rmakg","InitiatingProcessId":100,"AdditionalFields":"{\"ExitCode\":3}"}
{"TimeGenerated":"2026-12-05T18:22:18.000Z","DeviceName":"web-01","DeviceId":"0f3c9a1e5b7d4e2a8c6b1d0e9f8a7b6c","SensorBootId":"b007b007-test","SensorVersion":"ref-0.5.0","ActionType":"SensorHeartbeat","ReportId":6,"AdditionalFields":"{\"Reason\":\"interval\",\"UptimeSec\":60,\"Modules\":\"process,file,network,kernel\",\"ModulesMissing\":\"\",\"ProgramsMissing\":\"\",\"ActionsMissing\":\"\",\"Snapshot\":\"full\",\"Written\":5,\"KernelSubmitted\":0,\"KernelDropped\":0,\"RateLimited\":0,\"RecursionMisses\":0,\"Unaccounted\":0,\"DecodeErrors\":0,\"OutputErrors\":0,\"UnknownActors\":0,\"CacheSize\":2,\"CacheEvictions\":0,\"RingBytes\":8388608,\"RingHighWater\":4096,\"PidNamespace\":\"host\",\"ProcLookups\":\"off\",\"LogLinesDropped\":0,\"LogBroken\":0,\"SelfCheck\":\"file:ok\",\"SelfChecksPassed\":1,\"SelfChecksFailed\":0,\"Uid\":0}"}
```

The same `ProcessCreated` event, pretty-printed:

```json
{
  "TimeGenerated": "2026-12-05T18:22:15.000Z",
  "DeviceName": "web-01",
  "DeviceId": "0f3c9a1e5b7d4e2a8c6b1d0e9f8a7b6c",
  "SensorBootId": "b007b007-test",
  "SensorVersion": "ref-0.5.0",
  "ActionType": "ProcessCreated",
  "ReportId": 2,
  "FileName": "curl",
  "FolderPath": "/usr/bin/curl",
  "FileSize": 35000,
  "FileMode": "0755",
  "ProcessId": 200,
  "ProcessCommandLine": "curl -u alice:[REDACTED] https://example.invalid/",
  "ProcessCreationTime": "2026-12-05T18:22:15.000Z",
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
  "InitiatingProcessCreationTime": "2026-12-05T18:22:13.000Z",
  "InitiatingProcessUniqueId": "b007b007:100:2aovcow",
  "InitiatingProcessAccountName": "alice",
  "InitiatingProcessParentId": 1
}
```

Things to notice:

- The password in `curl -u alice:...` is `[REDACTED]` in the process's own event *and* in every later event that quotes it as `InitiatingProcessCommandLine`.
- `ConnectionSuccess` and `FileCreated` carry the full actor (`curl`, its command line, its account) and its parent's name (`bash`) inline. No join is needed to know who did what.
- `LoginUid` and `LoginSessionId` are the kernel's audit login ID and session (auditd's `auid` and `ses`). They survive `sudo`, so a root command can be traced back to the person who logged in.
- `ProcessUniqueId` (`boot:pid:start`) is stable across PID reuse. A process that execs again gets a new ID, linked to the old one through `PreviousProcessUniqueId`.
- `ReportId` counts 1, 2, 3, ... across all event types since the sensor started. A gap is a lost or deleted event.

A heartbeat, pretty-printed. On a real host it also carries a `Kern` block describing the loader, and `KernelSubmitted` counts what the kernel programs sent:

```json
{
  "TimeGenerated": "2026-12-05T18:22:18.000Z",
  "DeviceName": "web-01",
  "DeviceId": "0f3c9a1e5b7d4e2a8c6b1d0e9f8a7b6c",
  "SensorBootId": "b007b007-test",
  "SensorVersion": "ref-0.5.0",
  "ActionType": "SensorHeartbeat",
  "ReportId": 6,
  "AdditionalFields": {
    "Reason": "interval",
    "UptimeSec": 60,
    "Modules": "process,file,network,kernel",
    "ModulesMissing": "",
    "ProgramsMissing": "",
    "ActionsMissing": "",
    "Snapshot": "full",
    "Written": 5,
    "KernelSubmitted": 0,
    "KernelDropped": 0,
    "RateLimited": 0,
    "RecursionMisses": 0,
    "Unaccounted": 0,
    "DecodeErrors": 0,
    "OutputErrors": 0,
    "UnknownActors": 0,
    "CacheSize": 2,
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

### Syslog form

The same JSON object, behind a traditional (RFC 3164) header, facility local0, level info (`<134>`). This line was received by rsyslog in the receiver test ([`exec-corpus/results/v9/receivers.md`](exec-corpus/results/v9/receivers.md)):

```text
<134>Dec  5 18:22:18 vm yelloweye[17864]: {"TimeGenerated":"2026-12-05 ...
```

Semicolons are escaped as `\u003b`, because Log Analytics strips them from syslog messages; the `LinuxSensorEventsSyslog` parser restores them.

### Event types

| `ActionType` | Module | Notes |
|---|---|---|
| `ProcessCreated` | process | Every exec, including fileless (`IsMemfdExec`) and `ld.so` direct launches (`IsLoaderExec`). `FolderPath` is the file the kernel resolved; `ExecPath` is the string passed to exec |
| `ProcessExited` | process | Exit code or signal in `AdditionalFields` |
| `FileCreated` | file | Includes hard links, symlinks (target as text) and `O_TMPFILE` (`Unnamed`) |
| `FileDeleted`, `FileRenamed`, `FileModeChanged` | file | `FileMode` in octal, e.g. `4755` |
| `ConnectionSuccess`, `ConnectionFailed` | network | Outgoing TCP, from the TCP state machine |
| `ListeningConnectionCreated`, `InboundConnectionAccepted` | network | TCP listen and accept |
| `MemfdCreated`, `ProcessTraced`, `CredentialsChanged`, `BpfProgramLoaded`, `KernelModuleLoaded` | kernel | Detail in `AdditionalFields` |
| `SensorHeartbeat`, `SensorDropped` | health | See [Integrity and loss accounting](#integrity-and-loss-accounting) |

### Exit codes

| Code | Meaning | Restarted by the unit |
|---|---|---|
| 0 | Stopped in order | No |
| 1 | A failure that may pass: out of descriptors or memory, unwritable output directory, loader died | Yes, every 5 s |
| 2, or ended by a signal | A crash (panic, or the watchdog's SIGABRT) | Yes |
| 10 | Not enough privilege to load BPF programs | No |
| 11 | The kernel has no BTF | No |
| 12 | The kernel lacks something the sensor cannot do without, or `--strict` and something is missing | No |
| 13 | The kernel's verifier rejected the process programs | No |
| 64 | A mistake in the arguments | No |

Codes 10 to 13 also appear in the last heartbeat (`Reason` = `kern_exit`, `KernExitCode`, `KernError`). The full list of symptoms, causes and fixes is in [`sensor/TROUBLESHOOTING.md`](sensor/TROUBLESHOOTING.md).

---

## Sentinel integration

The full runbook, with every command for bash, fish and PowerShell, is [`DEPLOY-AND-TEST.md`](DEPLOY-AND-TEST.md). In short:

```bash
cd sentinel
# 1. Render the table, DCR and function bodies, and validate them against Microsoft's API specs
python3 tools/deploy.py --subscription <sub-id> --resource-group <rg> --workspace <workspace> --location <region> --out build
python3 tools/check_bodies.py build                  # expect: 0 problem(s)

# 2. Deploy: table, then DCR, then the five functions (all PUTs, so safe to re-run)
python3 tools/deploy.py --subscription <sub-id> --resource-group <rg> --workspace <workspace> --location <region> --out build --deploy

# 3. Install AMA on each host and associate it with the DCR
az vm extension set --name AzureMonitorLinuxAgent --publisher Microsoft.Azure.Monitor --ids <vm-resource-id> --enable-auto-upgrade true
az monitor data-collection rule association create --name linux-sensor --rule-id <dcr-id> --resource <vm-resource-id>
```

On each host, AMA's account must be able to read the files and nobody else should (runbook §3.4). Before any real sensor runs, [`gen_events.py`](sentinel/tools/gen_events.py) writes contract-valid synthetic events (documentation IP ranges, a fake secret, deliberate `ReportId` gaps) so the whole ingestion path can be proven first.

What gets deployed:

| Object | Purpose |
|---|---|
| `LinuxSensorEvents_CL` | The table: 46 typed columns ([`table.json`](sentinel/table.json)) |
| DCR (`dcr-linux-sensor`) | AMA reads `/var/log/yelloweye/events-*.json`. The transform redacts secrets again and drops AMA's `FilePath`, which on synthetic data was about 10% of billable bytes |
| `LinuxDeviceProcessEvents`, `LinuxDeviceFileEvents`, `LinuxDeviceNetworkEvents` | Defender-shaped views, with `Timestamp` and Defender column names |
| `LinuxDeviceTimeline(device, lookback)` | One host as a single ordered timeline |
| `LinuxSensorEventsSyslog(lookback)` | The same 46 columns from the `Syslog` table, for the syslog transport |

Health queries in [`sentinel/queries/`](sentinel/queries/): `sensor-silence`, `sensor-integrity` and `reportid-gaps` are meant to become scheduled analytics rules before the first production ring (an ADS write-up is in [`ADS-sensor-health.md`](sentinel/queries/ADS-sensor-health.md)). `sensor-health`, `sensor-loss`, `sensor-rate-limited` and `smoke-test` are for operations.

### Example queries

All three were type-checked with Microsoft's Kusto.Language analyzer against the table schema and the kit's functions, using the kit's own checker (`sentinel/tools/kqlcheck`).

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

For one host as a single timeline: `LinuxDeviceTimeline("web-01", 1h)`.

**Volume.** In the benign and build runs an event averaged 535 billable bytes. At 200,000 events per host per day, that is about 0.107 GB per host per day ([`REVIEW-V4.md` §1.1](REVIEW-V4.md#11-what-the-sensor-costs)). Estimate your own with [`volume_estimate.py`](sentinel/tools/volume_estimate.py) on canary output.

---

## Yelloweye compared with auditd

auditd is the Linux Audit subsystem's user-space daemon. It is mature, ships everywhere and is mandated by compliance baselines. Yelloweye is not a drop-in replacement for it in every role. As a **source of EDR-style telemetry for Sentinel**, though, Yelloweye is the better tool, and the kit measured why. This section separates what the kit measured, what primary sources say, and where auditd still wins.

### Side by side

| | auditd | Yelloweye |
|---|---|---|
| **Exec visibility** (kit corpus, 30 exec methods) | 30 of 30 (kit v3 run) | 30 of 30 (v7 and v9 runs) |
| **Shape of one event** | Several records (`SYSCALL`, `EXECVE`, `CWD`, one `PATH` per path, `PROCTITLE`) that share one `msg=audit(time:serial)` ID and are closed by an `EOE` record. The consumer has to reassemble them [1][2] | One JSON object on one line |
| **Command-line encoding** | Any argument containing a space, a double quote, a control character or a byte outside `0x21` to `0x7e` is written in hex. `PROCTITLE` is the NUL-separated command line, so any multi-argument command is hex, and it is cut at 128 bytes. A long argv is split across several `EXECVE` records [3] | A plain JSON string, up to 4,095 bytes of argv, with truncation flagged (`ArgvTruncated`, `ArgvBytes`) |
| **Context on each event** | `pid`, `ppid`, `auid`, `ses`, `exe`, `comm`. The parent's command line means finding the parent's own exec event | The actor and its parent inline (`InitiatingProcess*`, including the parent's command line and the grandparent's name), plus the same kernel login fields (`LoginUid`, `LoginSessionId`) |
| **Schema for Sentinel** | Needs a parser or a plugin to become usable. Tools such as Laurel (an auditd plugin that writes JSON) and go-audit (a replacement daemon) exist for that reason [4] | Defender column names, a typed table, functions, a DCR, an event contract and validators |
| **Secrets on command lines** | Logged in full, hex-encoded only where the rule above applies; there is no redaction step | Redacted in the daemon, and again in the DCR transform |
| **Cost under an exec storm** (kit bench, 2 vCPU) | One `execve` rule: **0.80x to 0.84x** exec throughput, +22 to 24 µs of kernel time per exec, 102 ms of auditd CPU per 1,000 execs | `ye_exec` costs **2.5 to 2.7 µs** per exec, and an exec workload with all modules on stayed within noise (0.97x to 1.02x). This was a different harness; see the caveat below |
| **When it cannot keep up** | When the backlog (default 64) fills, the auditing process **waits**, up to `backlog_wait_time` (default 60 s), and then the failure flag decides: silent, printk or panic. Losses show in the `lost` counter of `auditctl -s` [5] | Never slows the workload. A full ring drops the record and counts it, and every loss arrives in Sentinel as a `SensorDropped` event with a count and a reason, while `ReportId` gaps catch anything lost after the sensor |
| **Sharing the host** | The kernel accepts one registered audit daemon and refuses to replace a live one. go-audit and osquery's audit mode compete with auditd for that socket. Since Linux 3.16 there is a best-effort, read-only multicast group, which needs `CAP_AUDIT_READ` and works only in the initial network namespace [6] | Uses BPF, not the audit socket, so it displaces neither auditd nor an audit plugin |
| **Containers** | Audit control is refused outside the initial user namespace. The "audit container identifier" patch series (last posted as v10 in December 2020) was never merged, so records carry no container ID [7] | `ContainerId` from the cgroup path. The heartbeat reports `PidNamespace`, and `--procfs` supports running without the host's PID namespace |
| **io_uring** | Syscall rules (`-S openat` and the like) do not see io_uring operations. Linux 5.16 added `AUDIT_URINGOP` records and a `uring` filter, but many operations opt out (READ, WRITE, SEND, RECV among them), so coverage is partial [8] | File operations through io_uring are **not seen** (a known gap). TCP connections made through io_uring are seen, because they come from the TCP state tracepoint ([`telemetry-default.md`](exec-corpus/results/v9/telemetry-default.md): `net_uring` 3 pass, `file_uring` known gap) |
| **Health in the SIEM** | `auditctl -s` on the host reports the backlog and the `lost` counter [5]. Liveness and end-to-end checks in the SIEM have to be built around it | A heartbeat every 60 s with every counter, a self-check that proves the pipeline end to end, and silence, integrity and gap queries in Sentinel |
| **Kernel support** | Any kernel with audit | Linux 5.8+ with BTF, x86_64 |
| **Compliance** | Required by baselines such as the DISA RHEL 9 STIG (V-258152, "RHEL 9 audit service must be enabled.") [9] | Not a compliance control |

**On the cost numbers.** The auditd rows come from `exec-corpus/bench/bench.py` (fork and exec of `/usr/bin/true`, 10,000 per run, 2 parallel loops; [`SECURITY-AND-PERFORMANCE.md` §3.1](SECURITY-AND-PERFORMANCE.md#31-exec-storm-what-each-observer-costs)). Yelloweye's rows come from `bpf_stats` run times and `bench/sensorbench.py` ([`REVIEW-V4.md` §1.1](REVIEW-V4.md#11-what-the-sensor-costs)). Both ran on the same class of 2-vCPU VM and the same kernel line, but the two harnesses differ, so read this as an order-of-magnitude comparison, not a head-to-head. Running auditd and Yelloweye through the same harness is the obvious next measurement. Elsewhere in the same bench, a minimal eBPF hook (one `printf` per exec) cost 6% of throughput, against auditd's 16 to 20%.

### What one event looks like

For auditd, Laurel's documentation shows a real event for a one-line Perl command ([laurel-about(7)](https://github.com/threathunters-io/laurel/blob/master/man/laurel-about.7.md)). It is **seven lines**: `SYSCALL`, `EXECVE`, `CWD`, three `PATH` records and `PROCTITLE`, all tied together only by the ID `1626611363.720:348501`. The script argument is a hex string in `EXECVE`, and so is the whole command line in `PROCTITLE`. Its first line begins:

```text
type=SYSCALL msg=audit(1626611363.720:348501): arch=c000003e syscall=59 success=yes exit=0 a0=55c094deb5c0
```

For Yelloweye, the same kind of event is the single `ProcessCreated` line shown in [Example events](#example-events): readable command line (with the secret removed), resolved path, parent and login identity, ready for `LinuxDeviceProcessEvents`.

### Where auditd is still the right tool

- **Compliance.** If a baseline (DISA STIG, CIS, PCI DSS evidence) requires auditd, keep it. Yelloweye does not replace that control.
- **Old or unusual kernels.** Below 5.8, without BTF, or on non-x86_64 hosts, Yelloweye cannot run, and auditd is the collector there.
- **"Never lose an event" over "never slow the host".** auditd can make processes wait, or panic the kernel (`-f 2`), rather than drop a record. Yelloweye never blocks the workload; it drops under extreme pressure and tells you exactly how much.
- **What Yelloweye does not record.** File reads and opens (an auditd watch such as `-w /etc/shadow -p r`), and the records other components write into the audit stream, such as PAM login records and SELinux denials.
- **Locked configuration.** `auditctl -e 2` makes the audit rules immutable until reboot. Yelloweye's tamper controls are detective instead: `ReportId` gaps, heartbeat silence, `BpfProgramLoaded`, and `unaccounted` reads of its ring buffer.

### Running both

Where auditd must stay, keep its rules to what compliance needs, and do not collect exec twice without a reason. Give auditd `-b 8192`, and decide deliberately between waiting (`backlog_wait_time`) and dropping (`-f`) ([`SECURITY-AND-PERFORMANCE.md` §3.3](SECURITY-AND-PERFORMANCE.md#33-recommendations-for-yelloweye)). Check for `-a never,task`: `auditctl(8)` says it makes every new process skip all audit rule processing and that many systems install it by default [5]. Even with no audit rules loaded, the kernel writes an `AUDIT_BPF` record for every BPF program load and unload whenever audit is not off, which gives a second, independent witness to tampering with Yelloweye's own programs ([`SECURITY-AND-PERFORMANCE.md` §2.4](SECURITY-AND-PERFORMANCE.md#24-watching-other-bpf)).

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

BPF facts used elsewhere in this README: the BPF ring buffer, https://www.kernel.org/doc/html/latest/bpf/ringbuf.html (added in 5.8, https://kernelnewbies.org/Linux_5.8); `CAP_BPF` and `CAP_PERFMON` since 5.8, `capabilities(7)` above; kernel BTF at `/sys/kernel/btf/vmlinux`, https://docs.kernel.org/bpf/libbpf/libbpf_overview.html; `auid` surviving `su` and `sudo`, https://access.redhat.com/articles/4409591 and `pam_loginuid(8)`, https://man7.org/linux/man-pages/man8/pam_loginuid.8.html.

---

## Testing and evidence

Every measurement in this README comes from a test in this repository, and the raw output is committed under [`exec-corpus/results/`](exec-corpus/results/) (v2 to v9). Results as of kit v7, re-run on the renamed v9 build where marked:

| Test | Command | Result |
|---|---|---|
| Kit self-test (offline) | `python3 sentinel/tools/selftest_kit.py` | 30 passed, 0 failed |
| Exec corpus (30 exec methods) | `exec-corpus/harness.sh` with `SENSOR_GLOB` | 30 of 30 seen (v9) |
| Telemetry acceptance | `sudo exec-corpus/telemetry/run.sh` | 4,168 expectations, 0 failures, in nine configurations (four with programs forced out). v9 re-ran three: default, non-root account, `--verify-entry` |
| Loss accounting | `sudo exec-corpus/telemetry/stress.sh` | 27 of 27: written + reported lost = done, to the event |
| Syslog outages | `sudo exec-corpus/telemetry/outage.sh` | 53 of 53: files complete whatever the receiver does |
| Syslog through real rsyslog and syslog-ng | `sudo exec-corpus/telemetry/receivers.sh` | rsyslog 8.2312: 50 pass, 0 fail; syslog-ng 4.3.1: 45 pass, 0 fail |
| Health queries (as models over real sensor output) | `sudo exec-corpus/telemetry/health.sh` | 57 checks: 54 pass, 0 fail, 2 blind by design, 1 informational |
| Diagnostics and fallbacks | `sudo exec-corpus/sensor-security/sensor-diagnostics.sh` | 68 of 68 |
| Unit and installer under a real systemd 255 | `sudo exec-corpus/sensor-security/sensor-systemd.sh` | 46 of 46 |
| Hardening | `sudo exec-corpus/sensor-security/sensor-hardening.sh` | 17 of 17 |
| Lifecycle (40 random starts and stops, then a soak) | `sudo exec-corpus/sensor-security/sensor-lifecycle.sh` | 5 of 5 |
| Daemon unit tests | `cd sensor/daemon && go test .` | Pass, also with `-race` |
| Planted bugs (mutation testing) | `python3 -I sensor/tools/mutation_check.py`, `exec-corpus/dev/diagnostics_mutations.py` | 132 of 132 (daemon), 63 of 63 (loader and diagnostics) caught |
| Fuzzing | `go test -fuzz` over 8 targets | No failure in 3.5 million executions |
| Loader decisions for other kernels | `./bin/ye-kern --self-test` | 86 of 86 |
| BTF relocation against real kernels | [`exec-corpus/results/v7/core-audit.md`](exec-corpus/results/v7/core-audit.md) | Fits 46 kernels, 5.8 to 7.0, including Azure, AWS and GCP Ubuntu kernels |

**Re-checked while preparing this README (2026-12-06).** In a cloud sandbox: `selftest_kit.py` gave 30 passed, 0 failed (with the Kusto analyzer installed); `go test .` passed for the daemon; `sha256sum -c` passed for `sensor/bin/` and `exec-corpus/prebuilt/x86_64/`. The sensor itself was not started there.

The tests that load BPF programs run as root and flood the host with events. **Run them on lab VMs only.** Several refuse to start next to a running sensor (`sudo systemctl stop yelloweyed` first).

---

## Known gaps and open defects

The file, kernel and accept paths hook the syscall, not the kernel object, because that is the most portable level. These limits are all measured in the acceptance test ([`sensor/README.md`](sensor/README.md#known-gaps-on-this-hook-level)):

- **io_uring file operations are not seen.** A file opened, created or deleted through io_uring never passes the syscall hooks. ([`uring-check.sh`](exec-corpus/uring-check.sh) shows the syscall hook missing both io_uring rows, while the TCP-stack tracepoint and fanotify see them.)
- **Delete, rename and mode events carry the path as the caller passed it.** A symlinked directory or `link/../name` gives the wrong path, and a second thread can rewrite the string between the kernel's read and the sensor's.
- **Descriptor races.** A second thread can replace a just-returned descriptor before the sensor looks at it. Creates confirmed by `O_CREAT|O_EXCL` are then reported as `object_mismatch`; other creates are missed without a trace.
- **`socketcall` accept.** A connection accepted through the 32-bit `socketcall` entry point produces no `InboundConnectionAccepted`.
- **Coverage limits.** UDP is not covered. Only the first 4,095 bytes of argv are captured (`ArgvTruncated`, `ArgvBytes`). File content changes (`FileModified`) are not reported.
- **The rate limit is per process.** Forty processes get forty allowances, and a process can spend its own allowance before acting. Held-back events are counted and the process is named, but the events are not written.

The fix for the first three is to hook the operation rather than the syscall (fentry or BPF LSM). That level could not be loaded in the test environment, so it is not in this version.

**Open defects to read before deploying** ([`REVIEW-V8.md` §4](REVIEW-V8.md)):

- **An empty host name** gives every event `ReportId` 0 and no `DeviceName`, which blinds the loss accounting. Without `/etc/machine-id` as well, the sensor panics at its first heartbeat and systemd restarts it forever. Workaround: `hostnamectl set-hostname NAME`.
- **`SecureBits=noroot-locked` in the unit** locks the kernel's noroot flag in the off position rather than setting it. Nothing is exposed, since the service is not root, but the line does less than it appears to.
- The third is the **`socketcall` accept** gap listed above. The other 14 findings are smaller and are in the same section.

**Not tested:** any kernel other than 6.18.44 actually running the programs; RHEL, SUSE, Debian, Amazon or Arch kernels; arm64 (the installer refuses it); IPv6; `KernelModuleLoaded`; any systemd other than 255; Docker and Kubernetes; Azure Monitor Agent itself; syslog over a real network; suspend and resume; lockdown `confidentiality`; SELinux.

---

## Building from source

Needs clang with the BPF target, llvm-strip, libbpf and libelf development files, zlib, zstd, gcc, python3 and Go 1.22 or later (use a currently supported Go). No Go modules are downloaded.

```bash
sudo apt-get install -y clang llvm libbpf-dev libelf-dev zlib1g-dev libzstd-dev gcc golang      # Debian, Ubuntu
sudo dnf install -y clang llvm libbpf-devel libbpf-static elfutils-libelf-devel zlib-devel gcc golang   # RHEL, Fedora
cd sensor && ./build.sh
sudo ./bin/yelloweyed --doctor
```

`build.sh` sets `CGO_ENABLED=0`; a cgo build cannot drop privileges on every thread and refuses to start. With the toolchain listed in [`sensor/bin/BUILDINFO`](sensor/bin/BUILDINFO) (Ubuntu 24.04.5, clang 18.1.3, gcc 13.3.0, go1.24.7, libbpf 1.3.0), the build reproduces `sensor/bin/SHA256SUMS` byte for byte; seven builds in different paths gave identical files.

---

## Upgrading from kit v8 (cmdwatchd)

Up to kit v8 this was the "Linux Sensor Kit", and its sensor was `cmdwatchd`, with the loader `cw-kern`. Kit v9 is v8 under the new name and nothing else. One table of nine rules renamed 3,079 places in 96 files, the kernel programs are identical instruction for instruction, and the tests passed again on the renamed build. A host or workspace set up from v8 needs manual steps: uninstall `cmdwatchd` with the v8 installer, and redeploy the DCR and the syslog parser. **Do not run both sensors at once**, and note that redeploying the DCR under its default name stops collection from hosts still running v8. Full steps are in [`REVIEW-V9.md` §4](REVIEW-V9.md#4-what-a-host-or-a-workspace-set-up-from-v8-has-to-change).

---

## Repository layout and documentation map

| Path | What it is |
|---|---|
| [`DEPLOY-AND-TEST.md`](DEPLOY-AND-TEST.md) | The runbook: offline checks, lab hosts, Sentinel deployment, canary, rollout. **Start here to deploy** |
| [`sensor/README.md`](sensor/README.md) | The reference sensor in depth: modules, kernels, systemd versions, containers, syslog, tests |
| [`sensor/TROUBLESHOOTING.md`](sensor/TROUBLESHOOTING.md) | Symptom, cause and fix for every fault provoked on the test VM |
| [`exec-corpus/README.md`](exec-corpus/README.md) | The exec corpus: what any sensor sees, with host-safety guarantees |
| [`SECURITY-AND-PERFORMANCE.md`](SECURITY-AND-PERFORMANCE.md) | Kit v3: TOCTOU, argv spoofing, least privilege, the cost of each observer including auditd, Sentinel cost |
| [`REVIEW-V4.md`](REVIEW-V4.md) | Performance (syscall tax, per-event cost), security review, telemetry acceptance |
| [`REVIEW-V5.md`](REVIEW-V5.md) to [`REVIEW-V9.md`](REVIEW-V9.md) | Each release's bug and security pass, what changed, what was run again, and what stays open |
| [`COMMENTING.md`](COMMENTING.md) | What a comment in this kit says, and how a comments-only change is proven |
| (not in this repository) | The companion research document, *Linux Telemetry Sensor: snoopy, the Alternatives, and a Defender-Style Design for Sentinel*, which the reviews refer to as "the research doc" |
| `sensor/bpf/` | Kernel programs (`yelloweye.bpf.c`), CO-RE type declarations, wire ABI |
| `sensor/kern/` | `ye-kern.c`, the loader and ring-buffer reader |
| `sensor/daemon/` | The Go daemon and its tests |
| `sensor/bin/` | The tested x86_64 binaries, with `SHA256SUMS` and `BUILDINFO` |
| `sentinel/functions/`, `sentinel/queries/` | KQL functions and health queries |
| `sentinel/tools/` | `deploy.py`, validators, synthetic event generator, redaction source, KQL checker, Microsoft API specs used for validation |
| `exec-corpus/results/` | Every test result, per kit version (results up to v8 still say `cmdwatchd` and `cw-kern`) |

Files are kept byte for byte: [`.gitattributes`](.gitattributes) sets `* -text` so that no Git line-ending conversion changes the scripts, the checksummed binaries or the evidence.

---

## Licensing

The repository's [`LICENSE`](LICENSE) is MIT. Note also:

- The kernel program ([`sensor/bpf/yelloweye.bpf.c`](sensor/bpf/yelloweye.bpf.c)) and the loader ([`sensor/kern/ye-kern.c`](sensor/kern/ye-kern.c)) carry `SPDX-License-Identifier: GPL-2.0` headers. The BPF object declares `GPL`, which the kernel requires before it lets a program call GPL-only helpers.
- The static `ye-kern` binary contains libbpf, libelf (elfutils), zlib, zstd and glibc.

Have the obligations checked before you distribute binaries outside your organization, or link dynamically. See the licensing note in [`sensor/README.md`](sensor/README.md#licensing-note). This is not legal advice.
