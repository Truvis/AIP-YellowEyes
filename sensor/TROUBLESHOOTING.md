# Troubleshooting the reference sensor

Every message quoted here was produced on the test VM by provoking the fault (the diagnostics test, `exec-corpus/sensor-security/sensor-diagnostics.sh`, does it again on any lab host). What could not be provoked there is marked **not tested**. What a real systemd does with the unit comes from `exec-corpus/sensor-security/sensor-systemd.sh`, which starts systemd 255 in namespaces of its own. Sensor: yelloweyed ref-0.9.0, ye-kern 0.7.0.

All commands run on the Linux host that carries the sensor. bash, zsh and fish take them as written; where fish needs another form, it is shown. macOS and Windows only come into it when you copy a file off a host, and `scp` reads the same in all four shells.

Paths assume the service install (`/usr/local/libexec/yelloweye`). From the unpacked kit, use `sensor/bin/` instead.

A kit you unpacked as yourself runs with `sudo` as it is. The two programs are then yours and not root's, and the doctor says so:

```
  info  loader owner           ye-kern and this yelloweyed belong to uid 65534, not to root: accepted because they lie side by side, as in a kit you unpacked
                               -> install.sh installs both as root. Until then, whoever can act as that user can replace them
```

The sensor says the same in a warning when it starts (`yelloweyed: ye-kern and yelloweyed belong to uid 65534, not to root: fine for a look from an unpacked kit, not for a sensor that stays (install.sh installs both as root)`). For a sensor that stays, install it, or give the unpacked kit to root: `sudo chown -R root:root /opt/yelloweye`.

## 1. Start here: the doctor

```
sudo /usr/local/libexec/yelloweye/yelloweyed --doctor
```

It checks the kernel, BTF, lockdown, privileges, the two binaries, the output directory and the limits of the shell, loads every kernel program once without attaching it, and then tests the sensor end to end. If no sensor is running it starts one for a few seconds in a private directory; if one is running it tests that one. In both cases it does one harmless thing per module (starts a program, creates and deletes a file, opens a loopback connection, creates a memfd), each carrying a mark, and looks for exactly those events. It reads nothing else from the event files and prints nothing from them.

Exit code 0: ready. 3: it runs, with the warnings shown. 1: it cannot run as it is. Every finding that is not `ok` has a line that says what to do. `--json` prints the same as JSON, `--no-live` skips the end-to-end test.

On a host where everything works (Ubuntu 24.04, with the service stopped):

```
yelloweyed ref-0.9.0 doctor
  ok    kernel                 Linux 6.8.0-155-generic
  ok    kernel BTF             /sys/kernel/btf/vmlinux
  ok    lockdown               none
  ok    privileges             uid 0 with CAP_BPF and CAP_PERFMON
  ok    pid namespace          the host's
  ok    configuration          /etc/yelloweye/yelloweyed.json (profile verbose, 39098eef955a24d0)
  ok    loader                 /usr/local/libexec/yelloweye/ye-kern, version 0.7.0
  ok    kernel programs        every program loads on this kernel (nothing was attached); startup snapshot: full
  info  auditing               switched off on this host: changes of audit rules, of the firewall and of the mode of a network card are not reported (AuditConfigChanged, FirewallRulesChanged, PromiscuousModeChanged). Everything else is reported
                               -> 'auditctl -e 1' switches it on until the next boot, the kernel parameter audit=1 for good. No audit rule is needed
  ok    output directory       /var/log/yelloweye, mode 0750, 17072 MiB free
  ok    service manager        systemd; yelloweyed.service is installed: systemctl status yelloweyed; journalctl -u yelloweyed
  ok    live test: process     started a program: the event arrived
  ok    live test: file        created and deleted a file: the event arrived
  ok    live test: network     opened a TCP connection on loopback: the event arrived
  ok    live test: kernel      created a memfd: the event arrived
result: ready (0 failed, 0 warnings)
```

With the service running, the same command reports the running sensor's own last heartbeat and tests through it:

```
yelloweyed ref-0.9.0 doctor
  ok    kernel                 Linux 6.8.0-155-generic
  ok    kernel BTF             /sys/kernel/btf/vmlinux
  ok    lockdown               none
  ok    privileges             uid 0 with CAP_BPF and CAP_PERFMON
  ok    pid namespace          the host's
  ok    configuration          /etc/yelloweye/yelloweyed.json (profile verbose, 39098eef955a24d0)
  ok    loader                 /usr/local/libexec/yelloweye/ye-kern, version 0.7.0
  ok    kernel programs        every program loads on this kernel (nothing was attached); startup snapshot: full
  info  auditing               switched off on this host: changes of audit rules, of the firewall and of the mode of a network card are not reported (AuditConfigChanged, FirewallRulesChanged, PromiscuousModeChanged). Everything else is reported
                               -> 'auditctl -e 1' switches it on until the next boot, the kernel parameter audit=1 for good. No audit rule is needed
  ok    output directory       /var/log/yelloweye, mode 0750, 17072 MiB free
  info  running sensor         a sensor is already running (pid 1532): the live test goes through that one and the files it writes
  ok    service manager        systemd; yelloweyed.service is installed: systemctl status yelloweyed; journalctl -u yelloweyed
  ok    running sensor: heartbeat 42 s ago (interval): up 186 s, modules process,file,network,kernel,logon, programs missing none, snapshot full, self-check file:ok (failed 0), written 286, kernel dropped 0, output errors 0
  ok    live test: process     started a program: the event arrived in /var/log/yelloweye, through the running sensor (pid 1532)
  ok    live test: file        created and deleted a file: the event arrived in /var/log/yelloweye, through the running sensor (pid 1532)
  ok    live test: network     opened a TCP connection on loopback: the event arrived in /var/log/yelloweye, through the running sensor (pid 1532)
  ok    live test: kernel      created a memfd: the event arrived in /var/log/yelloweye, through the running sensor (pid 1532)
result: ready (0 failed, 0 warnings)
```

On a kernel where one program cannot load (forced here with a test switch):

```
yelloweyed ref-0.9.0 doctor
  ok    kernel                 Linux 6.8.0-155-generic
  ok    kernel BTF             /sys/kernel/btf/vmlinux
  ok    lockdown               none
  ok    privileges             uid 0 with CAP_BPF and CAP_PERFMON
  ok    pid namespace          the host's
  ok    configuration          /etc/yelloweye/yelloweyed.json (profile verbose, 39098eef955a24d0)
  ok    loader                 /usr/local/libexec/yelloweye/ye-kern, version 0.7.0
  WARN  kernel programs        not everything can run here: ye_sys_exit: left out on request (--test-fail). Event types that will not arrive: FileCreated,FileModified,FileDeleted,FileRenamed,FileModeChanged,FileOwnerChanged,FileCapabilitiesChanged,FileAttributesChanged,FileTimesChanged,DirectoryCreated,DirectoryDeleted,SensitiveFileRead,RawDeviceOpened,FileAccessDenied,ListeningConnectionCreated.Udp,InboundConnectionAccepted,UnixSocketConnected,MemfdCreated,ProcessTraced,ProcessMemoryWritten,ProcessMemoryRead,ProcessSignaled,TerminalInputInjected,FileOpenedByHandle,CredentialsChanged,BpfProgramLoaded,KernelModuleUnloaded,KexecLoaded,FileSystemMounted,FileSystemUnmounted,NamespaceChanged,RootDirectoryChanged,RawSocketCreated,IoUringCreated,SystemTimeChanged,HostnameChanged,SystemCall,OperationDenied
                               -> the sensor starts without them and says so in every heartbeat (ProgramsMissing, ModulesMissing, ActionsMissing, Snapshot). --strict refuses to start instead
  info  auditing               switched off on this host: changes of audit rules, of the firewall and of the mode of a network card are not reported (AuditConfigChanged, FirewallRulesChanged, PromiscuousModeChanged). Everything else is reported
                               -> 'auditctl -e 1' switches it on until the next boot, the kernel parameter audit=1 for good. No audit rule is needed
  ok    output directory       /var/log/yelloweye, mode 0750, 17072 MiB free
  ok    service manager        systemd; yelloweyed.service is installed: systemctl status yelloweyed; journalctl -u yelloweyed
  ok    live test: process     started a program: the event arrived
  skip  live test: file        ye_sys_exit cannot run on this kernel (see kernel programs)
  ok    live test: network     opened a TCP connection on loopback: the event arrived
  skip  live test: kernel      ye_sys_exit cannot run on this kernel (see kernel programs)
result: can run, with the warnings above (0 failed, 1 warnings)
```

## 2. The sensor does not start

`yelloweyed` ends with an exit code that names the cause. Under systemd: `systemctl status yelloweyed` shows it as `status=N`, and `journalctl -u yelloweyed -n 30` has the sensor's own words. Codes 10 to 13 are also in the last heartbeat of the events file (`Reason` `kern_exit`, `KernExitCode`, `KernError`), which is how `sentinel/queries/sensor-silence.kql` can tell you why a host went quiet. The unit does not restart the sensor for codes 64 and 10 to 13 (`RestartPreventExitStatus=`): trying again changes nothing there. Everything else is retried after five seconds, a crash included.

| Exit code | The log says | Cause | What to do |
|---|---|---|---|
| 64 | `--modules: unknown module "bogus" (the modules are process, file, network, kernel, logon)`; `--log-level must be one of error, warn, info, debug`; `no output: give --out-dir, --syslog or --stdout`; `flag provided but not defined` ; `configuration: ...` with the line | A mistake in the arguments or in the configuration file | Fix the line the message names (`yelloweyed --config FILE --check-config` checks a file and starts nothing), or `ExecStart=` in the unit, then `systemctl daemon-reload` and `systemctl restart yelloweyed` |
| 2, or ended by a signal | `panic: ...` or `SIGABRT: abort` followed by the Go runtime's list of goroutines; `ye-kern: signal: ...` | The sensor crashed, or systemd's watchdog ended a sensor that had stopped answering (`WatchdogSec=30s` sends SIGABRT). Exit status 2 is what a Go program ends with in both cases, which is why a mistake in the arguments is 64 and not 2 | Nothing: the unit starts it again after five seconds. Keep the lines from the journal; they hold no data of other processes. Until kit v6 the unit did not restart after status 2 |
| 10 | `ye-kern: not enough privilege to load BPF programs: this process has no CAP_BPF and no CAP_PERFMON` and `ye-kern: hint: start it as root, or give it CAP_BPF and CAP_PERFMON (the unit does: AmbientCapabilities=CAP_BPF CAP_PERFMON)`. With one of the two: `this process has no CAP_PERFMON`. With both and still refused: `the kernel refused to load BPF programs although CAP_BPF and CAP_PERFMON are there: ...` | The process did not get both capabilities, or something else forbids `bpf` | See "Exit code 10" below |
| 11 | `ye-kern: cannot run on this kernel: the kernel has no BTF` and `hint: /sys/kernel/btf/vmlinux is missing: the kernel must be built with CONFIG_DEBUG_INFO_BTF=y. Without it only process events and logons are possible, through the proc connector (--fallback)` | The kernel was built without BTF | `--fallback`, which `install.sh` sets up by itself on such a host ("A kernel without BPF for this" in section 3), or another kernel. Kit v6 and older printed the same message on a kernel that has BTF when a system-call filter answered `EPERM` to `faccessat2`: see "Older systemd" below |
| 12 | `cannot run on this kernel: the kernel has no BPF ring buffer (it came with Linux 5.8)`; or `--strict: 1 program(s) asked for cannot run on this kernel (see above)`; or `--strict: the startup snapshot cannot run on this kernel: ...` | The kernel has no BPF ring buffer, or `--strict` is set and something is missing | Without `--strict` the sensor starts with what the kernel can run and reports the rest (section 3). Without a ring buffer: `--fallback`, as for exit code 11 |
| 13 | `the process programs do not load on this kernel: ...` and `hint: run 'ye-kern --check -v' for the full verifier output and report it with the kernel version` | The kernel's verifier rejected the three programs every module depends on. **Not tested**: no kernel at hand does this | Run that command and keep its output; it is what a fix needs |
| 1 | `... too many open files (out of file descriptors: raise the limit with ulimit -n, or LimitNOFILE= in the unit; the sensor needs about 32)` or `ye-kern: hint: the process ran out of file descriptors: ...` | The limit on open files is below what the sensor needs. Measured on the test VM: it starts with 28 and fails with 27 | `ulimit -n 1024` in the shell that starts it. A systemd service gets its limit from the unit, not from your shell, and the default there is far above this |
| 1 | `output directory: mkdir ...: no such file or directory (the parent directory does not exist: create it, or choose another --out-dir)` | `--out-dir` points below a directory that is not there | Create the parent or change the option |
| 1 | `output directory: ... permission denied (this user may not create or open it: create it for the sensor's account, as install.sh does, or choose another --out-dir)` | The account may not write there | Under systemd `LogsDirectory=yelloweye` creates `/var/log/yelloweye` for the account. By hand: `install -d -o yelloweye -g yelloweye-logreaders -m 0750 /var/log/yelloweye` |
| 1 | `output directory: ... is writable by group or others: anyone who can write there can replace the log` | The directory is open to other accounts | `chmod 0750` on it |
| 1 | `output directory: mkdir ...: read-only file system (the filesystem is read-only)` | As it says | Another `--out-dir`, or remount. Because the unit retries exit code 1, the sensor starts by itself once the filesystem is writable again |
| 1 | `ye-kern: stat ...: no such file or directory (ye-kern belongs next to yelloweyed: build both with sensor/build.sh, or point --kern at it)` | The loader is not where the daemon looks | Install both files together (`install.sh` does) |
| 1 | `... ye-kern is writable by group or others (mode 0777); refusing to run it` | The loader could have been replaced by another account, and it is the program that runs with capabilities | `chown root:root` and `chmod 0755` on it, after making sure it is the file you built |
| 1 | `... ye-kern is owned by uid 65534; it must belong to root, to the user running the sensor, or to the owner of the yelloweyed next to it` | The loader belongs to an account the sensor has no reason to trust: not root, not the account the sensor runs as, and not the owner of the `yelloweyed` it lies next to | If it is the file you built or unpacked: `chown root:root` and `chmod 0755` on it and on `yelloweyed`. A kit you unpacked yourself and start with `sudo` is not refused: there both files are yours, next to each other |

When the sensor did not start, the daemon ends its log with `the sensor did not start. '... --doctor' checks this host and says what is in the way`.

### Exit code 10

Started by hand without root: use `sudo`, or give the process the three capabilities the way the unit does. Without systemd:

```
ulimit -l unlimited      # as root; only Linux before 5.11 needs it
setpriv --reuid yelloweye --regid yelloweye-logreaders --clear-groups --inh-caps +bpf,+perfmon,+audit_read --ambient-caps +bpf,+perfmon,+audit_read --bounding-set -all,+bpf,+perfmon,+audit_read --no-new-privs /usr/local/libexec/yelloweye/yelloweyed --out-dir /var/log/yelloweye
```

Under systemd, the capabilities come from `AmbientCapabilities=CAP_BPF CAP_PERFMON CAP_AUDIT_READ` in the unit (the third one is for the kernel's own messages about logons: without it the sensor runs, and says `ProgramsMissing` `audit` where it depends on them). Three things can keep them from arriving:

1. A systemd older than 246 (Ubuntu 20.04 has 245, RHEL 8 has 239). It cannot give an account the first two at all: see "Older systemd" below. `install.sh` sees this and installs the service to start as root instead.
2. A kernel older than 5.8, which knows neither of the two. Where it can run the programs all the same (RHEL 8), or runs the fallback, the service starts as root or with other capabilities; `install.sh` sees to that.
3. SELinux or another LSM denying `bpf` to the service. `ausearch -m avc -ts recent | grep -e yelloweye -e ye-kern` shows a denial if there is one. The policies of the distributions tested (`exec-corpus/results/v12/distributions.md`) denied nothing.

A container is a fourth: it needs the capabilities, access to `bpf()` through its seccomp profile, and the host's PID namespace or the host's `/proc`. See "A container, or any PID namespace of its own" in section 3.

### Older systemd

`install.sh` handles what follows by itself and says what it did. The table is for reading its output and for units installed by hand. It was read from systemd's sources at each release and from the systemd packages of Ubuntu 20.04 and 22.04 (`exec-corpus/results/v7/systemd-versions.md`); 219, 237, 239, 241 and 245 then ran the unit on the distributions that have them (`exec-corpus/results/v12/distributions.md`).

| systemd | Found on | What differs | What happens |
|---|---|---|---|
| 247 and later | Debian 11 and later, Ubuntu 22.04 and later, RHEL 9 | nothing | the unit as shipped |
| 246 | no distribution release looked at | `@system-service` has no `faccessat2`; `ProtectProc=` is ignored | the unit as shipped: it answers a filtered call with ENOSYS since kit v7 (below) |
| 245 | Ubuntu 20.04 | as 246, and `CAP_BPF` and `CAP_PERFMON` are unknown, by name and by number | `install.sh` adds `yelloweyed-as-root.conf` (below) |
| 239 | RHEL 8 | as 245, and `@system-service` also lacks `pidfd_open`, `pidfd_send_signal` and `rseq`; `ProtectClock=`, `ProtectHostname=`, `ProtectKernelLogs=` and `RestrictSUIDSGID=` are ignored | the same. RHEL 8.4 and later kernels run the programs (`exec-corpus/results/v12/kernel-lab.md`) |
| 219 | RHEL 7 | as 239, and there is no `@system-service` group and no `LogsDirectory=` | `install.sh` also adds `yelloweyed-old-systemd.conf` and makes the log directory; the kernel there runs the fallback only |

**Capabilities.** Before 246 systemd knows the capabilities of the kernel headers it was built with and no others, and it refuses a number above the last one it has a name for. So neither `AmbientCapabilities=CAP_BPF CAP_PERFMON` nor `AmbientCapabilities=38 39` works there; the second was this guide's advice in kit v6 and it was wrong. `install.sh` checks the systemd version and, on an older one, whether its library knows the name (`grep -a cap_bpf /usr/lib/systemd/libsystemd-shared-*.so`). If not, it installs `/etc/systemd/system/yelloweyed.service.d/10-as-root.conf`:

```
[Service]
User=root
SecureBits=
AmbientCapabilities=
CapabilityBoundingSet=
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_AUDIT_READ
```

The service then starts as root with CAP_SYS_ADMIN and CAP_AUDIT_READ as the only capabilities it can have. Both programs give them up once the kernel programs are attached, as they do when started with `sudo`, and cannot get them back by running a program, because `NoNewPrivileges` stays on (tested: with it the capability sets stay empty after an exec, without it CAP_SYS_ADMIN is back). What is weaker than the account `yelloweye`: the two processes are uid 0 without capabilities, so inside the unit's sandbox they can still signal other processes of root and write root's files where the sandbox allows writing, which is `/var/log/yelloweye`. `sudo ./install.sh --as-root` chooses this on any systemd; installing again without the option removes the drop-in where it is not needed.

**The system-call filter.** A call that is not in `@system-service` gets the error the unit names. Until kit v6 that was `EPERM`. The C library inside `ye-kern` asks for the kernel's type information with `faccessat2`, falls back to the older call only on `ENOSYS`, and so reported `/sys/kernel/btf/vmlinux` as inaccessible: the sensor ended with exit code 11, "the kernel has no BTF", on a kernel that has it. Since v7 the unit answers `ENOSYS` (`SystemCallErrorNumber=ENOSYS`) and `ye-kern` falls back on `EPERM` as well, which also covers container runtimes whose filters answer that way. If you maintain your own unit or seccomp profile for the sensor, use `ENOSYS` for calls outside the list.

### Lockdown

`cat /sys/kernel/security/lockdown` shows the mode in brackets. `integrity`, which Secure Boot usually selects, does not restrict what the sensor does. `confidentiality` restricts BPF programs that read kernel memory [VERIFIED: https://www.man7.org/linux/man-pages/man7/kernel_lockdown.7.html lists BPF among the restricted features]. Whether the sensor's programs still load there is **not tested**; the doctor warns and lets its loader check decide, because that check loads every program for real.

## 3. It runs, but events are missing

### The kernel cannot run everything: degraded mode

By default the sensor starts with whatever the kernel can run and says exactly what is missing, in the journal at start and in every heartbeat:

| Heartbeat field | Meaning |
|---|---|
| `ProgramsMissing` | Kernel programs that were asked for and are not running |
| `ModulesMissing` | Modules that send nothing at all from this host |
| `ActionsMissing` | The `ActionType` values that cannot arrive from this host. This is the one to join detections against |
| `Snapshot` | How processes older than the sensor were learned: `full`, `lite` (command lines read from `/proc`, no loss), `none` (switched off with `--no-snapshot`), `unavailable` (asked for, cannot run: such processes stay unknown until they exec or fork, and `UnknownActors` counts their events) |

All three `...Missing` fields are empty strings when everything asked for is running. What to expect by kernel, as measured on 35 distribution kernels (`exec-corpus/results/v12/kernel-lab.md`):

| Kernel | Runs | Missing |
|---|---|---|
| 6.0 and later (arm64: 6.4), and the current kernels of RHEL 9 and 10 | Everything | Nothing |
| 5.18 and 5.19, and arm64 before 6.4 | Everything but [file operations through io_uring](../README.md#known-gaps) | Nothing; `ye_uring` stands under `Kern.skipped`, because no setting of the host would bring it |
| 5.8 to 5.17 with BTF, and RHEL 8.4 and later (4.18) | The same; snapshot `lite` | The same |
| No BTF or no ring buffer, down to 3.10 | With `--fallback`: processes, changed credentials, logons, accounts | `ProgramsMissing` `bpf`; `ModulesMissing` `file,network`; all their event types and most of the kernel module's in `ActionsMissing` |
| The same, before 3.16 (RHEL 7) | The kernel passes audit messages to auditd only: successful logons come from session numbers, failed ones and account changes not at all | also `audit`, with those event types |
| A kernel built without kprobes and without fentry (some virtual machine monitors do that) | Everything but UDP; failed logons and accounts only while auditing is on | `ProgramsMissing` `ye_audit,ye_udp4,ye_udp6`; `ActionsMissing` `ConnectionSuccess.Udp,DnsQuery`; the others in `ActionsNeedAuditing` |

A kernel whose tracepoint passes other arguments than the programs read (a different order, another type) loses that one program, with `the kernel's ... tracepoint passes other arguments than the ones this sensor reads` as the reason; the loader compares them at every start (since v7). None of the kernels looked at does.

Ubuntu 20.04's 5.8 kernel (`5.8.0-63-generic`) was built without BTF, and its 5.11 (`5.11.0-46-generic`) with it: on that release, whether a kernel can run the sensor depends on the build, and the doctor's first lines say which.

The doctor's live test is the check to run on each new kernel.

The journal line at start looks like this (one program forced out):

```
ye-kern: ye_sys_exit is not running (file and kernel events, accepted connections): left out on request (--test-fail)
ye-kern: DEGRADED: 1 program(s) asked for are not running; modules that still send events: process,network,kernel,logon
yelloweyed: started: yelloweyed ref-0.9.0, ye-kern 0.7.0, Linux 6.8.0-155-generic, modules process,network,kernel,logon, snapshot full, output to files in /opt/x/ev
yelloweyed: DEGRADED: programs not running: ye_sys_exit: left out on request (--test-fail). Modules without any events: file. Event types that cannot arrive: FileCreated,FileModified,FileDeleted,FileRenamed,FileModeChanged,FileOwnerChanged,FileCapabilitiesChanged,FileAttributesChanged,FileTimesChanged,DirectoryCreated,DirectoryDeleted,SensitiveFileRead,RawDeviceOpened,FileAccessDenied,ListeningConnectionCreated.Udp,InboundConnectionAccepted,UnixSocketConnected,MemfdCreated,ProcessTraced,ProcessMemoryWritten,ProcessMemoryRead,ProcessSignaled,TerminalInputInjected,FileOpenedByHandle,CredentialsChanged,BpfProgramLoaded,KernelModuleUnloaded,KexecLoaded,FileSystemMounted,FileSystemUnmounted,NamespaceChanged,RootDirectoryChanged,RawSocketCreated,IoUringCreated,SystemTimeChanged,HostnameChanged,SystemCall,OperationDenied. Every heartbeat says so (ProgramsMissing, ModulesMissing, ActionsMissing); --strict makes this fatal
```

`--strict` turns all of this into a refusal to start (exit code 12), for fleets where a partly blind sensor is worse than none.

In Sentinel, `sentinel/queries/sensor-health.kql` flags such hosts in `Attention` ("runs degraded, cannot send: ...") and has the three fields as columns. Hosts a detection on one event type is blind on:

```kql
LinuxSensorEvents_CL
| where TimeGenerated > ago(1h) and ActionType == "SensorHeartbeat"
| summarize arg_max(TimeGenerated, AdditionalFields) by DeviceName
| extend h = parse_json(AdditionalFields)
| where tostring(h.ActionsMissing) has "FileCreated"
| project DeviceName, KernelRelease = tostring(h.Kern.release), ProgramsMissing = tostring(h.ProgramsMissing), ActionsMissing = tostring(h.ActionsMissing)
```

### A kernel without BPF for this

`--fallback` lets the sensor run where the BPF programs cannot: RHEL 7, Debian 10, Ubuntu 20.04 with 5.4 or 5.8, SLES 15 SP3, UEK 6. It needs CAP_NET_ADMIN (the kernel's proc connector), CAP_SYS_PTRACE (what programs of other accounts run) and CAP_AUDIT_READ; `install.sh` installs `yelloweyed-fallback.conf` for that. What to expect:

- `ProcessCreated`, `ProcessExited`, `CredentialsChanged`, and the logon module. No file, network or other kernel events. The heartbeat has `"rung":"proc"` in `Kern`.
- The kernel only says that something happened to a process; the rest is read from `/proc` a moment later. A program that ended by then has no command line (`ImageUnavailable`), one that runs another in its place at once (`timeout`, `env`) shows the second one twice, and one that rewrote its command line at once is shown with the forgery.
- When another program on the host switches the proc connector off (on older kernels one counter serves all its users), the sensor notices within seconds, ends with exit code 1, and the unit starts it again.
- `SensorDropped` with `Reason` `proc_read_blocked`: reading about this process in `/proc` did not come back. A process can bring that about for itself, so it is worth a look.

### No logons, or logons without an address

The logon module reads what sshd, login, sudo, su and the account tools report to the kernel's audit system. Where the BPF programs run, it reads that at the entrance (`ye_audit`), and it does not matter whether auditing is switched on. The heartbeat says whether it does: `ProgramsMissing` must have neither `ye_audit` nor `audit`.

On a kernel without BPF for this (`"rung":"proc"` in `Kern`), or with `ye_audit` among the missing programs, only what the kernel passes on is there, and it passes nothing on while auditing is off, as stock Debian and Ubuntu leave it:

```
sudo auditctl -s | head -n 1        # "enabled 1" is what it takes there; "enabled 0": nothing is passed on
```

auditd turns auditing on, and so does systemd's journal where `Audit=yes` holds (`/etc/systemd/journald.conf`). `audit=1` on the kernel command line does it for good. Without it `LogonSuccess` comes from new session numbers (`Source` `session_id`), without an address and a few seconds later, and there are no failed logons and no account changes. Before Linux 3.16 (RHEL and CentOS 7) that is so with auditing on as well: the kernel gives the messages to auditd alone, and `ProgramsMissing` has `audit`. The heartbeat lists these event types in `ActionsNeedAuditing`, because the sensor has no right to ask the kernel whether auditing is on; the doctor, as root, does ask. The kernel passes messages on in the host's own network and user namespace only: a sensor in a container needs `--net=host` for them. auditd and the sensor do not disturb each other; the sensor reads a copy. Whenever `ProgramsMissing` has `audit`, the reason is in the journal.

One tool says nothing to anybody: `chpasswd` of RHEL 7 to 9, their relatives and Amazon Linux 2, which is built without PAM there. `passwd`, `passwd --stdin`, `usermod -p` and `useradd` report themselves.

### An event type I expected is not there

In this order:

1. `ActionsMissing` in the heartbeat: this kernel cannot send it (above).
2. `ActionsOff`: the configuration has it switched off. What each profile leaves out is in `../README.md`, "Event types".
3. `FilteredByRule`: a rule of the configuration or of the profile dropped it. The rules that come with the profile can be switched off with `"profile_filters": false`.
4. `RepeatsCounted`, `KernelRepeats`: the same thing had been reported a moment before. An event that stands for repeats has `RepeatCount`.
5. `WithheldByOutput`: this output has a list of event types of its own.

`yelloweyed --config FILE --check-config` says in words what a configuration amounts to.

### A container, or any PID namespace of its own

The process ids in events are the kernel's: the ones the host sees. A sensor that runs in a PID namespace of its own (a container started without the host's) is told by the kernel only about the processes of that namespace when it starts, and its `/proc` numbers processes differently, so it must not look anything up there. Kit v6 did: its self-check and the doctor's network test failed in such a container, and a process of the host could be given the name of a container process with the same number. Since v7 the sensor says where it runs and stops looking:

```
yelloweyed: this sensor is not in the host's PID namespace, as in a container started without it. Events carry the kernel's process ids all the same. But the kernel shows a sensor only the processes of its own namespace at start, and /proc here numbers other processes, so nothing is looked up in it: a program of the host that was already running has no name and no history until it starts another. Start the sensor in the host's PID namespace (docker --pid=host, Kubernetes hostPID: true); if that cannot be, mount the host's /proc and pass --procfs, which gives such programs their name
```

The heartbeat has `PidNamespace` (`host`, `own` or `unknown`) and `ProcLookups` (`on` or `off`), `sensor-health.kql` flags such hosts, and the doctor warns:

```
  WARN  pid namespace          not the host's, as in a container started without it. Events carry the kernel's process ids all the same. But the kernel shows a sensor only the processes of its own namespace at start, and /proc here numbers other processes, so the sensor looks nothing up in it: a program of the host that was already running has no name and no history until it starts another (this process is 1 here and 17835 for the kernel)
                               -> start the sensor in the host's PID namespace (docker --pid=host, Kubernetes hostPID: true). If that cannot be, mount the host's /proc into the container and pass --procfs with its path: that gives such programs their name, not their history
```

What is lost with `ProcLookups` `off`: processes that were already running when the sensor started have no name and no history until they start a program (`UnknownActors` counts their events). Events of processes that start later are complete. The ways out, best first:

1. Give the container the host's PID namespace: `docker run --pid=host`, or `hostPID: true` in a Kubernetes pod.
2. Mount the host's `/proc` into the container and start the sensor with `--procfs /host/proc`. The first self-check compares that mount with the kernel's number for the sensor itself and stops using it if it is not the host's. The startup snapshot still covers only the container.

Tested by putting the sensor into a PID namespace with `unshare`, with a host process and a namespace process sharing a number; and with Docker, both ways (`../README.md`, "Containers", has the command with the capabilities and the seccomp setting it needs). **Not tested** with Kubernetes.

### Loss

The heartbeat counts every way an event can fail to arrive: `KernelDropped` (ring buffer full: raise `--ring-mb`), `RateLimited` (one process over `--rate` events of one kind a second: by design, and reported per process as `SensorDropped`), `OutputErrors` (a file or syslog write failed: disk full, receiver down), `DecodeErrors`, `Unaccounted` (another process read the sensor's ring buffer). `RecursionMissesAtMost`, on kernels from 7.0 on that can preempt everything, is no count of losses but the most there can have been. `sentinel/queries/sensor-loss.kql` and `sensor-integrity.kql` read them.

### The self-check and the doctor disagree with you

`SelfCheck` in the heartbeat is the sensor's own test event, sent through the kernel every heartbeat when the file module runs: `file:ok`, `file:FAILED`, or `not_run`. The doctor's live test covers all four modules. If either fails on a kernel this sensor was not tested on, with the programs loaded, that is the finding that matters: keep the output of `ye-kern --check -v` and the kernel version.

## 4. More detail from a running sensor

The sensor logs to stderr, which under systemd is the journal. At the default level it writes one line at start, one at stop, and warnings. Lines carry the journal's priority, so `journalctl -u yelloweyed -p warning` shows only what is wrong.

```
yelloweyed: started: yelloweyed ref-0.9.0, ye-kern 0.7.0, Linux 6.8.0-155-generic, modules process,file,network,kernel,logon, snapshot full, output to files in /var/log/yelloweye
yelloweyed: stopped after 42s: 26 events written
```

Two signals change that without a restart:

```
sudo systemctl kill --kill-whom=main -s USR1 yelloweyed
sudo systemctl kill --kill-whom=main -s USR2 yelloweyed
```

`USR1` prints the state once: counters, outputs, what is loaded. `USR2` switches debug logging on, and off again when sent a second time. Older systemd spells the option `--kill-who=main`. Without it the signal goes to both processes of the unit, which is harmless: the loader ignores these two [VERIFIED: https://man7.org/linux/man-pages/man1/systemctl.1.html, `--kill-whom=` defaults to `all`]. Not under systemd: `sudo pkill -USR1 -x yelloweyed`.

A state dump:

```
yelloweyed: state: version ref-0.9.0, up 230s, log level info, modules process,file,network,kernel,logon, missing none
yelloweyed: state: events written 362, decode errors 0, unknown actors 0, own test events consumed 8, handler panics 0
yelloweyed: state: kernel submitted 628, dropped 0, rate limited 0, unaccounted 0, ring high water 17744 of 8388608 bytes
yelloweyed: state: process cache 126 entries, 0 evictions; self-check file:ok, passed 4, failed 0
yelloweyed: state: output files in /var/log/yelloweye: 0 event(s) lost, last error: <nil>; writing events-2026122507.json, 1 event(s) not yet on disk, 0 MB in all files, 0 file(s) removed early
yelloweyed: state: heap 3998 KiB, from the system 16598 KiB, goroutines 8, log lines dropped so far 0
yelloweyed: state: PID namespace host: this process is 1532 here and 1532 for the kernel (0: no event of its own yet); process ids are looked up in /proc
yelloweyed: state: loader {"kern":"0.7.0","abi":4,"release":"6.8.0-155-generic","machine":"x86_64","rung":"tracepoint","variant":"current","udp_hook":"fentry","audit":"program","preempt_guard":false,"kinds":1054499430988830,"seen_s":60,"watch":75,"named_calls":55,"modules":31,"active":"process,file,network,kernel,logon","programs":["ye_exec","ye_fork","ye_exit","ye_tcp_state","ye_udp4","ye_udp6","ye_audit","ye_kmod","ye_sys_exit"],"skipped":{},"missing":{},"snapshot":"full","ring_bytes":8388608,"wake_bytes":65536,"rate":500,"burst":2000,"file_limit":6291456,"verify_entry":false,"uid":999,"lockdown":"none"}
```

For debug logging from the first line, start it with `--log-level debug` (or `--debug`, which also passes on what libbpf says while loading). The log never contains anything a process did: no command lines, file names, addresses or user names, at any level. That is tested (a marked command line and file name must be in the events and absent from the log, with debug on and a state dump taken).

Two requests for the state within three seconds each get their dump (until kit v6 the second could be lost and a false warning about a silent loader printed).

The log cannot stop or kill the sensor. Lines go through a bounded queue; when stderr is not read (a stalled journal) they are dropped and counted, and the next line that gets through says `N log line(s) were dropped: stderr was not being read, or there were too many`. A closed stderr is ignored. Both are tested with the events still flowing.

If journald is stopped for good and started again while the sensor runs, the sensor's connection to it is dead until the service restarts; a restart or a crash of journald alone does not break it (systemd keeps the connection). The sensor keeps running and writing events. Its heartbeat then has `LogBroken` 1 and counts in `LogLinesDropped`, and `sensor-health.kql` says "its own log is not being written: restart the service to reconnect it".

**No core files.** Both programs hold command lines as the kernel saw them, before secrets are removed for the output. They mark themselves as not dumpable when they start, and the unit sets `LimitCORE=0`: a crash writes no core file, and another process of the same account cannot read their memory or attach to them. Root still can (`strace -p`, `gdb -p`). To chase a crash, the journal has the Go runtime's report or the loader's last line, and `--debug` and the state dump show what led up to it.

## 5. Before you roll out to a kernel you do not have at hand

Copy the kernel's type information off one host that runs it and let the loader check it on any machine that has the kit. Nothing is loaded into that kernel.

On the target host the file is `/sys/kernel/btf/vmlinux`. From your workstation (the same line in bash, zsh, fish and PowerShell 7):

```
scp target-host:/sys/kernel/btf/vmlinux ./target.btf
```

Then, on a Linux machine with the kit, as root (root is needed because the programs are offered to the local kernel to let libbpf resolve them against the copied file; nothing is attached):

```
sudo ./sensor/bin/ye-kern --check-btf ./target.btf
```

`result: ready` means every program fits that kernel's layout. The feature lines say which modules would run. For the same Ubuntu kernel:

```
ye-kern 0.7.0 check: Linux 6.18.44-fc-v5796 x86_64, against BTF from /tmp/target.btf
  kernel BTF             ok       /tmp/target.btf
  ring buffer            ok       Linux 5.8
  task storage           ok       Linux 5.11; without it the variants of the syscall programs for older kernels are used
  copy_from_user_task    ok       Linux 5.18; without it the startup snapshot has no command lines
  registers              ok       the saved registers are the ones this build reads
  program ye_exec        ok       process start
  program ye_fork        ok       fork
  program ye_exit        ok       process exit
  program ye_sys_exit    ok       file and kernel events, accepted connections
  program ye_sys_enter   ok       --verify-entry
  program ye_create      ok       file creations (only used before Linux 4.19)
  program ye_create_n    ok       file creations on ext4 and btrfs (only used before Linux 4.19)
  program ye_tcp_state   ok       TCP connections
  program ye_udp4        ok       UDP flows and DNS queries over IPv4
  program ye_udp6        ok       UDP flows and DNS queries over IPv6
  program ye_kmod        ok       kernel module loads
  program ye_audit       ok       logons and changes of accounts, whether auditing is switched on or not
  program ye_uring       ok       file operations through io_uring
  program ye_snap        ok       startup snapshot with command lines
  program ye_snap_lite   ok       startup snapshot without command lines
  relocations            ok       2139 field and type lookups: 2072 resolve against this BTF, 67 are for what other kernels have instead, 0 missing
  startup snapshot       full
  modules                process,file,network,kernel (asked for: process,file,network,kernel)
result: ready: nothing speaks against it; run as root to load the programs for real
```

And against a layout that lacks a field the programs read (a copy of the test VM's file with one field renamed, as a control):

```
ye-kern 0.7.0 check: Linux 6.18.44-fc-v5705 x86_64, against BTF from ./renamed.btf
  kernel BTF             ok       ./renamed.btf
  ring buffer            ok       Linux 5.8
  task storage           ok       Linux 5.11; without it the variants of the syscall programs for older kernels are used
  copy_from_user_task    ok       Linux 5.18; without it the startup snapshot has no command lines
  registers              ok       the saved registers are the ones this build reads
  program ye_exec        ok       process start
  program ye_fork        ok       fork
  program ye_exit        ok       process exit
  program ye_sys_exit    ok       file and kernel events, accepted connections
  program ye_sys_enter   ok       --verify-entry
  program ye_create      ok       file creations (only used before Linux 4.19)
  program ye_create_n    ok       file creations on ext4 and btrfs (only used before Linux 4.19)
  program ye_tcp_state   ok       TCP connections
  program ye_udp4        ok       UDP flows and DNS queries over IPv4
  program ye_udp6        ok       UDP flows and DNS queries over IPv6
  program ye_kmod        no       kernel module loads: kernel has no module support
  program ye_audit       ok       logons and changes of accounts, whether auditing is switched on or not
  program ye_uring       ok       file operations through io_uring
  program ye_snap        ok       startup snapshot with command lines
  program ye_snap_lite   ok       startup snapshot without command lines
  relocations            FAIL     1541 field and type lookups: 1495 resolve against this BTF, 42 are for what other kernels have instead, 4 missing
  unresolved: "prog 'ye_exec': relo #23: <byte_off> [106] struct task_struct.real_parent (0:3 @ offset 24)","prog 'ye_fork': relo #20: <byte_off> [106] struct task_struct.real_parent (0:3 @ offset 24)","prog 'ye_snap': relo #28: <byte_off> [106] struct task_struct.real_parent (0:3 @ offset 24)","prog 'ye_snap_lite': relo #28: <byte_off> [106] struct task_struct.real_parent (0:3 @ offset 24)"
  startup snapshot       full
  modules                process,file,network,kernel (asked for: process,file,network,kernel)
result: cannot_run: the sensor cannot run on this kernel
hint: this kernel's layout lacks 4 field(s) or type(s) the programs read (listed as unresolved): report them with the kernel version; the sensor cannot run there as built
```

This answers "do the programs fit", not "do the events arrive": the doctor's live test on one host of that kind answers the second.

## 6. Syslog output

`syslog target not reachable now (...): starting anyway, messages are counted as lost until it answers` at start is a warning, not a failure: file output is not affected, and the sensor reconnects by itself (`SyslogReconnects` in the heartbeat). A target that cannot be parsed is exit code 64.

**The header.** Every message is `<134>Mmm dd hh:mm:ss [host] yelloweye[pid]: {the event as JSON}`: facility local0, level info, the traditional format (RFC 3164), with the host name on `udp:` and `tcp:` targets. rsyslog 8.2312 and syslog-ng 4.3 take that apart correctly as they are installed, over a unix socket, UDP and TCP (`exec-corpus/telemetry/receivers.sh`). Until kit v6 network targets got RFC 5424. rsyslog reads that too, but a syslog-ng `network()` source without `flags(syslog-protocol)` files every such message under the program name `1`, and a query for `yelloweye` then finds nothing. `--syslog-format rfc5424` brings the old header back for receivers set up for it.

**Which road loses what.** About 60,000 events in a burst down each road a host offers, under systemd 255 with rsyslog 8.2312. The sensor's own file had every event each time, and the sensor's count of what it could not hand over was 0 each time: everything in this table is lost after the sensor has handed the message over.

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

So: for volume, give the syslog daemon a socket of its own, or use `tcp:` to a listener on the same host. `/dev/log` is fine for a quiet host on Debian or Ubuntu and a poor choice on RHEL. UDP is for where loss does not matter (on the loopback address, 12,078 of 20,455 events of the receivers test never reached rsyslog and 12,842 of 20,455 never reached syslog-ng, with the sensor's count at 0). What a receiver drops after taking a message shows only downstream, as holes in `ReportId` (`reportid-gaps.kql` through `LinuxSensorEventsSyslog`).

The two better roads in full. A socket rsyslog reads itself (tested with RHEL's module lines as well: the system socket they switch off is another one):

```
echo 'input(type="imuxsock" Socket="/run/yelloweye-syslog.sock")' | sudo tee /etc/rsyslog.d/20-yelloweye.conf
sudo systemctl restart rsyslog
sudoedit /etc/yelloweye/yelloweyed.json      # add:  "options": { "syslog": "unixgram:/run/yelloweye-syslog.sock" }
sudo systemctl restart yelloweyed
```

fish: the same lines. Check the configuration with `sudo rsyslogd -N1` before the restart. On Ubuntu 24.04 and later the AppArmor profile of rsyslog does not let it make this socket (`journalctl -u rsyslog` has `Permission denied`), until `/etc/apparmor.d/rsyslog.d/yelloweye` has the line `/run/yelloweye-syslog.sock rwl,` and `sudo apparmor_parser -r /etc/apparmor.d/usr.sbin.rsyslogd` has read it; then restart rsyslog. Some RHEL 9 releases read `/etc/rsyslog.d` before the module lines of `rsyslog.conf` (Red Hat bug 2165899, https://bugzilla.redhat.com/show_bug.cgi?id=2165899); if the check complains there, put the line into `rsyslog.conf` after them. Both ways, this one and TCP below, were run on every distribution of the lab, with its SELinux or AppArmor as it comes (`exec-corpus/results/v12/distributions.md`).

TCP to a listener on the same host needs the unit's network sandbox opened for the loopback address, and nothing else:

```
[Service]
IPAddressDeny=
IPAddressAllow=localhost
RestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6
```

and `"options": { "syslog": "tcp:127.0.0.1:5514" }` in the configuration file.

**Through `/dev/log`.** On a host with systemd that socket is journald's; `yelloweyed --doctor --syslog unixgram:/dev/log` says so. It is reachable inside the unit's sandbox (tested). Three things happen to a message there, and the sensor is told about none of them:

1. *journald keeps a copy* in the journal under `yelloweyed.service`, so the events are on disk there as well, up to its limit per service: `RateLimitBurst=10000` in 30 seconds by default, scaled by the free space the journal may use (the test VM kept 27,499 of 60,086 events of a burst). `LogRateLimitIntervalSec=0` in the unit does **not** lift that (systemd reads 0 there as "not set"; this guide said otherwise until kit v6); `LogRateLimitBurst=1000000000` does. (In `journald.conf` itself a 0 turns the limit off, for every service [VERIFIED: https://www.freedesktop.org/software/systemd/man/255/journald.conf.html]; that was not tested here.) journald's log has `Suppressed N messages from yelloweyed.service`.
2. *Debian and Ubuntu: journald hands each message on to rsyslog* (`ForwardToSyslog=yes`, which rsyslog's package sets) without waiting for it. Between the two is a queue of `net.unix.max_dgram_qlen` messages. The kernel's value is 10; systemd raises it to 512 when it boots a host [VERIFIED: https://raw.githubusercontent.com/systemd/systemd/v255/src/core/main.c, `bump_unix_max_dgram_qlen`; https://raw.githubusercontent.com/torvalds/linux/v6.18/net/unix/af_unix.c, `sysctl_max_dgram_qlen = 10`]. With rsyslog stopped for two seconds, all 359 events of a run in which 300 arrived meanwhile were in rsyslog's file afterwards; of the 1,256 events of a run with 1,200 only 553 were, and journald's log said `Forwarding to syslog missed` for 703, which is exactly the difference. journald writes that count to its own log at most every 30 seconds, and nowhere else. The value belongs to the network namespace, and a new one starts with 10 again. Where systemd could not raise it (a container with a network namespace of its own and a read-only `/proc/sys`), the same burst lost 13,055 of 60,083 events on the way to rsyslog instead of 2,296 of 60,086, and one quiet run in about eight lost 10 of 56 because rsyslog was busy for a moment. The doctor warns when it finds less than 512 (`syslog queue`).
3. *RHEL and its relatives: rsyslog reads the journal itself* (`imjournal`) and has the system socket switched off [VERIFIED: https://git.almalinux.org/rpms/rsyslog/src/commit/203cd69dcbb8bbb52eeaaf88bdae413455ae0337/rsyslog.conf, the configuration AlmaLinux builds its package from]; journald forwards to a syslog daemon only where a distribution switches that on [VERIFIED: https://www.freedesktop.org/software/systemd/man/255/journald.conf.html, "By default, only forwarding to wall is enabled"]. rsyslog then sees only what step 1 kept, and it has a limit of its own, 20,000 messages in 10 minutes by default [VERIFIED: https://docs.rsyslog.com/doc/reference/parameters/imjournal-ratelimit-burst.html and imjournal-ratelimit-interval.html]. That is 33 events a second, which a busy host exceeds; rsyslog's log then has `imjournal: begin to drop messages due to rate-limiting`. This road also feeds back: rsyslog saves its place in the journal after every 10 messages by writing a file [VERIFIED: https://docs.rsyslog.com/doc/reference/parameters/imjournal-persiststateinterval.html], the sensor records that as file events of `rsyslogd`, and those are messages again (in a burst, 4,719 of 64,811 events were rsyslog's own, 7 percent on top; the sensor's limit per process is what held it there). Staged on the test VM with Ubuntu's rsyslog and the two module lines of RHEL's `rsyslog.conf`; **not run on RHEL**, and not with SELinux.

To look at a host:

```
sysctl net.unix.max_dgram_qlen
journalctl -u systemd-journald --since -1h | grep -e Suppressed -e 'Forwarding to syslog missed'
journalctl -u rsyslog --since -1h | grep -i rate-limiting
```

fish: the same lines.

**Size.** The sensor keeps each message under `--syslog-max` (8,000 bytes) by shortening long columns and marking them (`SyslogShortened` counts). rsyslog takes 8 KiB by default: with `--syslog-max 16000` it cut the one message that was longer, which then is no JSON any more. Raise the sensor's limit only together with the receiver's (`global(maxMessageSize="64k")` in rsyslog; syslog-ng's default is 64 KiB).

## 7. Removing it

```
sudo ./sensor/install.sh --uninstall
```

stops the service and removes the unit, its drop-ins and the two binaries. `/etc/yelloweye`, `/var/log/yelloweye`, the account `yelloweye` and the group `yelloweye-logreaders` stay; remove them by hand once the logs are no longer needed.

**In the place of auditd.** Where `replace-auditd.sh` (or `get.sh --replace-auditd`) has run, `--uninstall` starts auditd again with the rules in `/etc/audit` before it stops the sensor. When auditd does not start, the sensor stays and the script says so; `journalctl -u auditd` has the reason. The going back alone, with the sensor left in place, is `sudo ./sensor/replace-auditd.sh --undo`.

| `replace-auditd.sh` says | What it means |
|---|---|
| `against it: of the rules above: 1 not covered` | A rule asks for something the sensor does not record; the list above that line names it. Take the rule out, keep both programs running, or `--force` |
| `against it: ... 1 not understood` | A line that is no rule (a path with a space in it, as `auditctl -l` prints it), or one that takes another out again (`-W`, `-d`). The list has the reason next to it |
| `2 of the exceptions above are not carried over` | Rules that say `never` and could only be followed by leaving out more than auditd did. Nothing is lost: what they left out is reported now. Drop it with a filter of your own if it is too much ([Recipes](../README.md#recipes)) |
| `the kernel is set to stop this host when it loses an audit record` | The rules had `-f 2`. With no daemon to take the records that would stop the host sooner or later, so it becomes `-f 1`; `--undo` puts it back |
| `the sensor does not run ... --force does not go that far` | auditd was not touched. Start the sensor first: section 1 |
| `auditd runs, but without rules` (after `--undo`) | `/etc/audit` has rules and the kernel took none of them. `sudo augenrules --load` says which line it stops at |
| `against it: ... is active: another program gets its events from auditd` | A plugin below `/etc/audit/plugins.d` reads auditd's stream and would go without. Give it the sensor's files or syslog output first |
| `setroubleshoot gets SELinux's denials from auditd and will not explain new ones` | Nothing to do: it is said and not held against it. The denials are in the events (`SecurityPolicyDenied`), without setroubleshoot's advice |
| `still started with this host: auditd.service` | Something else enables auditd again, or its unit cannot be disabled. The sensor has the rules already; `systemctl disable auditd` says why |
| `against it: ... has settings of your own` | The configuration is no longer the one that was installed. Put the two together by hand (`--from-audit` prints what the rules amount to), or `--replace-config`, which keeps the old file beside the new |
| `against it: this kernel cannot run the sensor's BPF programs` | The sensor reports processes and logons only there, and auditd more. Leave auditd in its place |
| `The rules are locked (-e 2)` | Nothing can change them before the host starts again. The sensor has its configuration; auditd goes at the next start |

## What this guide could not test

Most messages above come from one VM without SELinux and lockdown. The unit, the installer and logons were tried on 21 distribution releases with their own systemd (219 to 262), SELinux enforcing or AppArmor, in an emulator ([results](../exec-corpus/results/v12/distributions.md)); Docker was tried on the VM. Not reproduced, and written from documentation, source code and stand-ins: an SELinux policy that denies something to the sensor, lockdown `confidentiality`, RHEL's rsyslog setup (its two module lines were given to Ubuntu's rsyslog), Kubernetes, Azure Monitor Agent behind rsyslog or syslog-ng (the agent's forwarding configuration was used, pointed at a listener), and arm64 hardware.
