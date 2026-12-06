# Yelloweye v6: Bug and Security Check, Fallbacks, Diagnostics

TachTech Detection Engineering · Review · 23 November 2026

Scope: the reference sensor in `sensor/` (loader `ye-kern` 0.3.0, daemon `yelloweyed` ref-0.4.0), its unit and installer, the test tooling in `exec-corpus/` and the health queries in `sentinel/`. The kernel programs did not change. The brief was a further bug and security check, plus debug logging, troubleshooting and compatibility fallbacks, "so this can be as plug and play as possible".

Tags: [VERIFIED: source], [INFERENCE: basis], [ASSUMPTION: basis], [SPECULATION]. "Sandbox" as a source means a file in `exec-corpus/results/v6/`.

## Bottom line

1. **The log could stop or kill the sensor, in every version up to v5 (finding 1).** The daemon wrote its log lines to stderr from the event loop. With stderr closed, the first line killed it (SIGPIPE). With stderr full and unread, it stopped where it stood. Whoever reads the sensor's stderr (the journal, a pipe, a container runtime) could therefore blind the host by stalling or dying. Fixed and tested both ways.
2. **Two more defects in what v5 shipped (findings 2 and 3).** The two diagnostic signals and SIGHUP, sent to the whole service as `systemctl kill` does by default, ended the loader without a drain. And a sensor that could not start said so with one generic line and exit code 1, which the unit answered by starting it again every five seconds for ever.
3. **The sensor now degrades instead of refusing, and says exactly what is missing (section 3).** v5 loaded all programs or none. v6 starts with what the kernel can run and reports the rest in the journal and in every heartbeat, down to the list of `ActionType` values that host cannot send. `--strict` restores all-or-nothing.
4. **Which kernels it fits is now measured, not assumed (section 3.1).** Twelve kernels from 5.8 to 7.0: every field and type the programs read resolves on each. Floors: 5.8 for the process and network modules, 5.11 for file and kernel events, 5.18 for the full startup snapshot (5.11 to 5.17 fall back to `/proc` without loss). Only the 6.18 kernel of the test VM ran the programs.
5. **Troubleshooting is one command (section 4).** `yelloweyed --doctor` checks the host, loads every program, and tests one marked event per module end to end, through a sensor it starts or through the one already running. Every failure has its own exit code and a line that says what to do. `sensor/TROUBLESHOOTING.md` is written from faults provoked on the test VM.
6. **Debug logging cannot hurt the sensor and cannot leak (section 4.2).** Levels, journal priorities, a state dump and a debug switch by signal. No line at any level contains anything a process did; a test puts a marker through the sensor with debug on and requires it in the events and nowhere in the log.
7. **The finished archive failed on first contact, and no test had seen it (finding 8).** Unpacked by a normal user and run with `sudo`, the way a kit is usually first tried, the doctor answered `cannot run as it is` and the installer installed nothing, on a host that runs the sensor: `ye-kern` had to belong to root or to the user running the sensor, and under `sudo` it belongs to neither. Every run until then had used a root-owned copy. Fixed with one argued exception to the ownership rule, tested in both directions; the installed service is not affected.
8. **State of the final build.** Every suite passes: 4,168 acceptance expectations with 0 failures in nine configurations (five full, four degraded), 50 diagnostics checks, 58 unit tests, 94 of 94 and 41 of 41 planted bugs caught, 6.0 million fuzz executions, no race or sanitizer report. The kernel programs are byte-identical to v4's.
9. **Not built, on purpose (section 3.3):** a fallback for kernels without BTF, anything below 5.8, a second variant of the syscall programs for 5.8 to 5.10, and arm64. Each needs kernel-side code that cannot be run here. The third is the one to build next if your fleet has 5.10 kernels; that was the question in the plan.
10. **Not proven.** One kernel, no systemd, no SELinux, no lockdown, Ubuntu kernels only in the relocation audit. The list is in section 6.

## 1. What was checked and how

| # | Area | How | Outcome |
|---|---|---|---|
| 1 | The log channel as a failure domain | a harness that starts the sensor with stderr closed, and with stderr a full pipe nobody reads (`sensor-security/stderr_fault.py`), against v5 and v6 | finding 1 |
| 2 | Signals as systemd delivers them | USR1, USR2 and HUP to each process and to both; what a new process inherits | findings 2 and 7e |
| 3 | Start failures | every cause staged: no privilege, one capability of two, no BTF (a private mount namespace with an empty `/sys/kernel/btf`), programs forced out, 6 to 32 file descriptors, bad arguments, missing or unsafe loader, unusable output directory | findings 3, 5 and 7f |
| 4 | Kernel compatibility | libbpf's own relocation of the programs against the BTF of 12 other kernels; the loader's rules checked for kernels this VM is not (`ye-kern --self-test`) | finding 4; section 3 |
| 5 | Degraded operation | each program forced out in turn, through the acceptance test (4,168 expectations) and the health queries | finding 7a; section 3.2 |
| 6 | Secrets in diagnostics | a marked command line and file name with debug logging on and a state dump taken; the acceptance test at debug level | none found; now a standing test |
| 7 | New code | 58 unit tests under the race detector, 8 fuzz targets, the loader built with ASan and UBSan and driven through every failure path, `gcc -fanalyzer`, `clang --analyze` | findings 7b to 7d, all in code written during this pass |
| 8 | The tests themselves | 94 bugs planted in the daemon, 41 in the loader and the diagnostics paths, 31 in the query models, 24 kinds of damage to sensor output | every one caught |
| 9 | Regression | the whole v5 matrix again on the final build | section 5 |
| 10 | First contact | the finished archive unpacked as another account and run by root, before sending it | finding 8 |

## 2. Findings

Severity is my judgement for a host-telemetry sensor: High means events are lost or the sensor stops without anyone being told.

| # | Severity | In | Finding | Fixed | Test that fails without the fix |
|---|---|---|---|---|---|
| 1 | High | v1 to v5 | The log channel could stop or kill the sensor | yes | `sensor-diagnostics.sh` section 3; `TestLoggerNeverBlocks`, `TestLoggerSurvivesBrokenStderr` |
| 2 | Medium | v5 | USR1, USR2 or HUP reaching the loader ended it without a drain | yes | `sensor-diagnostics.sh` section 4; `sensor-lifecycle.sh` (`hup-kern`, `usr-term`) |
| 3 | Medium | v1 to v5 | Every start failure looked the same, and the unit retried all of them for ever | yes | `sensor-diagnostics.sh` section 1; `install_selftest.sh` |
| 4 | Medium | v1 to v5 | Minimum kernel stated two ways (5.8 in the README, 5.11 in the loader) and verified neither way; one program that could not load took the whole sensor down | yes | `ye-kern --self-test`; `sensor-diagnostics.sh` section 2; the acceptance test in four degraded configurations |
| 5 | Low | v1 to v5 | Out of file descriptors: misleading or bare errors, and between two limits the sensor started without its startup snapshot | yes | `sensor-diagnostics.sh` section 1 (12 and 20 descriptors), section 2 (snapshot) |
| 6 | Low | v1 to v5 | Loader: an unchecked `strdup`; a startup snapshot that could not run was reported as "none", the same word as one switched off | yes | ASan run; `sensor-diagnostics.sh` section 2 |
| 7 | n/a | this pass | Six defects in code written during this pass, found by its own tests and review before release | yes | see 2.7 |
| 8 | Low | v4 to v5 (sensor), this pass (installer) | A kit unpacked by a normal user and run with `sudo` was refused, with advice that led in a circle | yes | `sensor-diagnostics.sh` section 7; `install_selftest.sh` (two rows); `TestKernOwnerRule`, `TestCheckKernFile`, `TestBesideSelf` |

### 2.1 The log channel could stop or kill the sensor (High)

The daemon logged with direct writes to stderr from the goroutine that also reads kernel records and writes events.

- **stderr closed.** A Go program that has not asked for SIGPIPE exits on a write to a broken pipe on descriptor 1 or 2 [VERIFIED: https://go.dev/src/os/signal/doc.go, section SIGPIPE]. Measured: the v5 daemon with a closed stderr ended with SIGPIPE on its first log line, 0 events written [VERIFIED: sandbox, `stderr-before-fix.txt`].
- **stderr full and unread.** The write blocks. Measured: the v5 daemon stayed alive and wrote 0 events in 4 seconds; it never got as far as starting the loader [VERIFIED: sandbox, same file]. Later in a run the same write would have stopped the event loop: no events, no heartbeat, and after 30 seconds the watchdog.
- **Who can cause it.** Whatever reads the sensor's stderr. Under systemd that is journald. systemd sets SIGPIPE to ignored for services by default [VERIFIED: https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html, `IgnoreSIGPIPE=`], which protects a C program and, by the Go documentation above, not a Go one. [INFERENCE: the two documents together; the v5 daemon was also run with SIGPIPE ignored at start, see `stderr-before-fix.txt`; not reproduced under a real systemd.] Measured as far as the test VM allows: the v5 daemon started with SIGPIPE already ignored, as a service is, still ended with SIGPIPE on its first log line. [VERIFIED: sandbox, `stderr-before-fix.txt`]
- **Why it matters for a sensor.** The party that can silence it does not need any privilege over the sensor, only over its log sink, and nothing in the events says why they stopped.

Fix: the log is a bounded queue with one writer. A line that does not fit is dropped and counted, and the count is the first thing written when stderr moves again. The daemon asks for SIGPIPE and never reads it, which is the documented way for a Go program to get EPIPE instead of an exit. The loader's stderr no longer goes to the same descriptor: the daemon relays it, so the loader cannot be stalled by the log either. Lines are capped at 400 a second.

Result on the final build, closed and stalled alike: alive, heartbeats one second apart, orderly stop, `ReportId` without a hole [VERIFIED: sandbox, `diagnostics.md`].

### 2.2 Signals to the service ended the loader (Medium)

`systemctl kill -s SIGNAL unit` sends to every process of the unit unless told otherwise [VERIFIED: https://man7.org/linux/man-pages/man1/systemctl.1.html, `--kill-whom=` defaults to `all`]. The loader had no handler for SIGHUP, SIGUSR1 or SIGUSR2, so each ended it at once: no drain of the ring buffer, and a `kern_exit` instead of a `stop`. Measured with the v5 binaries [VERIFIED: sandbox, `signals-before-fix.txt`]. v5 had no use for USR1 and USR2, so this was a trap for whoever tried them; v6 gives them a meaning, which would have turned it into a way to end the sensor with its own diagnostics.

Fix: the loader treats HUP like TERM, and ignores USR1 and USR2. The daemon also starts it with both already ignored (an ignored signal stays ignored across exec), so there is no moment after exec in which one could end it. A stand-in loader that prints its inherited signal mask shows both bits set [VERIFIED: sandbox, `diagnostics.md`, "ye-kern is started with USR1 and USR2 already ignored"].

### 2.3 Every start failure looked the same, and was retried for ever (Medium)

v5 ended with exit code 1 and libbpf's last words whatever the cause. The unit had `Restart=always`, `RestartSec=5s` and no start limit, so a host that could never run the sensor (no BTF, no capability) tried every five seconds for ever. v5 hid part of this behind `ExecStartPre=ye-kern --probe`, but the setting that exempts exit codes from restarting only looks at the main process [VERIFIED: https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html, `RestartPreventExitStatus=`].

Fix: the loader's exit codes name the cause (10 privilege, 11 no BTF, 12 the kernel lacks a feature or `--strict`, 13 the verifier), each with a hint. Its last message also travels to the daemon as a frame, so the daemon's final heartbeat carries `KernExitCode` and `KernError`: a host where the sensor cannot start says why in the same file its events would have gone to, and `sensor-silence.kql` shows it. The daemon passes the code on as its own, uses 2 for mistakes in its arguments, and the unit lists 2 and 10 to 13 under `RestartPreventExitStatus=`. The probe is gone from the unit. [INFERENCE: the unit's behaviour follows from the manual page; no systemd on the test VM. The installer's reading of each exit code was tested against a stand-in `systemctl`.]

### 2.4 Minimum kernel, and all-or-nothing loading (Medium)

The README said 5.8 as an inference; the loader's error said 5.11. Both were partly right: the process and network programs need the ring buffer (5.8), the syscall programs need task storage for tracing programs (5.11), the full snapshot needs `bpf_copy_from_user_task` (5.18). Because v5 loaded the object as a whole, a kernel between 5.8 and 5.10 got nothing, with a verifier message about a helper. Section 3 has what replaced it.

### 2.5 File descriptors (Low)

Started with a low limit on open files, v5 failed with whatever libbpf said at the point it ran out. With the limit between two values the loader could attach everything except the startup snapshot, and then ran without it: processes older than the sensor stayed unknown, with one line on stderr. Measured on the final build: the sensor starts with a limit of 28 descriptors and fails with 27 [VERIFIED: sandbox, `fd-limits.txt`]. A systemd service has a soft limit of 1,024 by default, so this takes a deliberate setting or a shell with a small `ulimit -n`.

Fix: running out of descriptors or memory is fatal at every step, named as such, with the limit and the need in the message, from the loader and from the daemon. The doctor warns below 64.

### 2.6 Smaller things in the loader (Low)

An unchecked `strdup`. And a startup snapshot that was asked for and could not run was reported as `"snapshot":"none"`, the word for `--no-snapshot`. It is now `unavailable`, in the hello, in every heartbeat (`Snapshot`), in a warning at start, and fatal under `--strict`.

### 2.7 Defects in this pass's own code, caught before release

Reported because a review that only lists other people's bugs is not one.

| | Defect | Caught by |
|---|---|---|
| a | The first version of degraded mode reported a module as missing while one of its event types still arrived through another program (accepted connections, module loads). Replaced by an exact rule and by `ActionsMissing` | reading the loader against the acceptance scorer's table; now `ye-kern --self-test` and a scorer check that derives the lists independently |
| b | A refactor of the doctor filtered event lines by its mark and so dropped the one event that carries none (the connection) | `sensor-diagnostics.sh`, three rows |
| c | The doctor took the last line that contained the word `SensorHeartbeat` for a heartbeat. A command line containing that word could have made it print a made-up state | review; now `TestDoctorTestsTheRunningSensor` with a decoy |
| d | `ye-kern --check-btf --json` could cut the list of unresolved lookups in the middle of an entry and print invalid JSON | review, then a kernel BTF with many unresolved lookups |
| e | Between its exec and its own `signal()` calls the loader had the default action for USR1 and USR2 | writing the lifecycle test for it; now closed by inheritance (2.2) |
| f | A failure for lack of descriptors was explained with the verifier's last, unrelated line | the descriptor sweep (2.5) |

### 2.8 A kit unpacked by a normal user was refused (Low)

Low by the scale above: no event is lost. It is here at length because it is the first thing a new user would have met. Found by the last check before delivery: unpack the finished archive as another account, then run it as root (`tar -xzf`, `cd`, `sudo ./bin/yelloweyed --doctor`).

- **What happened.** `yelloweyed` starts `ye-kern` only if nobody else could have replaced it: a regular file that group and others cannot write, owned by root or by the user running the sensor. Under `sudo` that user is root and the files are the user's. The doctor reported `FAIL loader ... is owned by uid N` and `result: cannot run as it is` on a host where every other line was `ok`, and the sensor did not start [VERIFIED: sandbox, `kit-owner-before-fix.txt`].
- **The circle.** The doctor's advice was that `install.sh` puts both files where they belong. v6's `install.sh` asks the doctor first and installs nothing when it fails, so each tool sent the user to the other. The sensor's check is from v4. The dead end is this pass's own: v5's installer asked `ye-kern --probe`, which has no such check, and installed.
- **Why no test saw it.** The runbook copies the kit to `/opt` and makes it root's before anything runs, and so did every run here. And the ownership rule had no test in any version: no unit test, no row, no planted bug. The file's mode was tested, its owner was not.

Fix: one more case in the rule. `ye-kern` may also belong to whoever owns the `yelloweyed` that is running, if the two lie in the same directory and `ye-kern` is a file, not a link. The argument: the owner of the running program already decides what this process does, so starting that owner's `ye-kern` from the same directory trusts nobody new. Installed, both files are root's and the new case is the old one.

What stays refused, each with a test: another account's `ye-kern` next to root's `yelloweyed`; the kit owner's `ye-kern` in another directory (`--kern`); a link; a file group or others can write. The sensor says in a warning at start, and the doctor in a line of its own, whose files are being run and that the installer installs both as root. The doctor's advice for a file it refuses now says what to do with the file. Result on the final build: `diagnostics.md` section 7 and the last two rows of `install-selftest.md`; the same rows against the first build of v6 are in `kit-owner-before-fix.txt`, and five of the seven fail there.

Two edges of the argument were checked by reading, not by a test. A `yelloweyed` its owner cannot change (a read-only filesystem) has no changeable `ye-kern` in the same directory. And a `yelloweyed` with file capabilities, which its owner cannot change without losing them, gives `ye-kern` nothing: the daemon passes on only what it was started with and raises no capability itself. [INFERENCE: `dropPrivileges` in `daemon/host.go`; capabilities(7) on ambient capabilities]

What the fix does not change: from an unpack a normal user owns, whoever can act as that user can replace the programs until the installer has copied them. Installer and doctor say so. For a sensor that stays, unpack as root (`sudo tar -xzf linux-sensor-kit-v6.tar.gz -C /opt`), as the runbook does.

## 3. Compatibility and fallbacks

### 3.1 What was measured

The programs are compiled once and fitted at load time to the kernel's own type information (CO-RE). `ye-kern --check-btf FILE` lets libbpf do that fitting against a copy of another kernel's `/sys/kernel/btf/vmlinux`, and reads from the same file which helpers and tracepoints that kernel has.

| Kernel BTF | Relocations checked | Unresolved | Ring buffer (5.8) | Task storage (5.11) | copy_from_user_task (5.18) | Module loads | Modules that would run | Programs missing | Snapshot | Result | Exit |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Oracle UEK 5.4.17 (BTFHub archive; control: too old) | 234 | 12 | no | no | no | no | none | ye_exec,ye_fork,ye_exit,ye_sys_exit,ye_sys_enter,ye_tcp_state,ye_kmod | - | cannot_run | 12 |
| Ubuntu 5.8.0-63 (BTFHub archive) | 370 | 0 | yes | no | no | yes | process,network,kernel | ye_sys_exit,ye_sys_enter | lite | degraded | 3 |
| Ubuntu 5.15.0-25 (kernel image package) | 386 | 0 | yes | yes | no | yes | process,file,network,kernel | none | lite | ready | 0 |
| Ubuntu 5.19.0-50 (kernel image package) | 431 | 0 | yes | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.2.0-39 (kernel image package) | 431 | 0 | yes | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.5.0-45 (kernel image package) | 431 | 0 | yes | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.8.0-31 (kernel image package) | 431 | 0 | yes | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.11.0-29 (kernel image package) | 431 | 0 | yes | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.14.0-37 (kernel image package) | 431 | 0 | yes | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.17.0-42 (kernel image package) | 431 | 0 | yes | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| 6.18.44 (the test VM, /sys/kernel/btf/vmlinux) | 424 | 0 | yes | yes | yes | no | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 7.0.0-14 (kernel image package) | 431 | 0 | yes | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 7.0.0-44 (kernel image package) | 431 | 0 | yes | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |

All from `exec-corpus/results/v6/core-audit.md`, which also names the packages the BTF came from. A control with one field renamed in a copy of the test VM's own BTF is part of the diagnostics test: the loader names the four lookups that fail and ends with exit code 12.

What this shows: on these kernels the programs get as far as the verifier, and the modules listed would be asked for. What it does not show: that the verifier accepts them there, or that the events arrive. [INFERENCE: the feature floors match the kernel versions in which the helpers were introduced; only 6.18 ran the programs.] RHEL, AlmaLinux, Debian, SUSE, Amazon Linux and Arch kernels are not in the table: their mirrors were not reachable from the test VM.

### 3.2 What the sensor does with it

| Situation | v5 | v6 |
|---|---|---|
| One program cannot load (kernel too old for it, or the verifier says no) | nothing starts | the loader finds out which by loading each alone, starts the rest, and reports the missing ones with the kernel's reason |
| The full startup snapshot cannot run | the short one was chosen when the kernel's BTF lacked the helper; a full one refused at load took the sensor down | the short one also takes over when the load itself fails; command lines come from `/proc`; `Snapshot` in every heartbeat says `lite` |
| No snapshot program at all | silent | `Snapshot` `unavailable`, a warning, `UnknownActors` counts the effect |
| The three process programs cannot load | exit 1 | exit 13 (verifier) or 12 (kernel), with the reason |
| `--strict` | n/a | any of the above is exit 12 |

A sensor that runs degraded says so in four places: the loader's hello (`missing`, with reasons), a warning in the journal at start, every heartbeat, and the doctor. The heartbeat has three fields, each an exact statement:

- `ProgramsMissing`: kernel programs asked for and not running.
- `ModulesMissing`: modules that send nothing at all.
- `ActionsMissing`: the `ActionType` values that cannot arrive. A module can run and still lack one (5.8 to 5.10: the network module without `InboundConnectionAccepted`).

A program left out because the host cannot do the thing at all (module loads on a kernel without module support) is listed as `skipped`, not as missing.

How it was tested without other kernels: `--kern-args --test-fail=PROGRAM` makes the loader treat a program as not loadable. The acceptance test then runs unchanged: expectations for event types the sensor declared missing must be absent (`MODULE OFF`), everything else is scored as usual, and the scorer works out from its own table what the heartbeat ought to say and compares.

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

"Expectations met" includes the documented limits of hooking syscalls (known gaps, races the test lost), as in v4 and v5. Files: `telemetry-*.md`.


`sensor-health.kql` puts such hosts in `Attention` and has the three fields as columns; `sensor-silence.kql` shows `KernExitCode` and `KernError` for a sensor that could not start. Both models were extended and their planted bugs with them.

### 3.3 What was not built, and why

| Fallback | What it would take | Why not now |
|---|---|---|
| Kernels without BTF | Shipping or fetching type information per kernel build | A file per kernel build, or a download at install: the opposite of simple, and a supply chain of its own. Which kernels at 5.8 or later lack BTF is [ASSUMPTION: few among current distribution kernels; not surveyed] |
| Kernels older than 5.8 | A second implementation: perf buffer instead of ring buffer, other program types, CAP_SYS_ADMIN instead of the two narrow capabilities | Twice the kernel code, none of it runnable here. auditd is the tool for those hosts |
| File and kernel events on 5.8 to 5.10 | A variant of the two syscall programs that keeps its per-thread state in a hash map instead of task storage | About a hundred lines of kernel code that no kernel at hand can load. This is the one to do next if the fleet has 5.10 kernels, on a 5.10 host |
| arm64 | Register and syscall-number variants of the syscall programs | The same: nothing to run it on. The installer refuses the architecture; the loader would run the process and network modules, untested |

Kernel-side code that cannot be executed is a liability in a sensor, however plausible it reads. Until one of these can be tested on its kernel, the honest behaviour is the one v6 has: run what is known to work, say what is not there.

## 4. Diagnostics

### 4.1 The doctor

`yelloweyed --doctor` is the preflight and the troubleshooter. In order: kernel version, BTF, lockdown, privileges, the loader (present, not replaceable by others, same wire format), every kernel program loaded once without being attached, the output directory, the syslog target, the limits of the shell, a running sensor, the service manager, SELinux, container, clock. Then the live test: one harmless marked action per module, and a search for exactly those events, either through a sensor started for a few seconds in a private directory or, if one is already running, through that one and the files it writes. For a running sensor it also reports the last heartbeat. Exit 0 ready, 3 warnings, 1 cannot run; `--json` for machines.

It never prints an event. It reads lines that carry its own mark and heartbeats, nothing else, and a test with someone else's command line in the same file checks that.

The installer runs it before touching the host and installs nothing if it fails. From a kit that a normal user unpacked it runs as well, and says in a line of its own whose files it ran (finding 8).

### 4.2 Logging

| Rule | How it is kept |
|---|---|
| The log never stops or slows the sensor | bounded queue, one writer, drop and count; section 2.1 |
| The log never holds what a process did | no log call takes event data; a marker test at debug level with a state dump; the acceptance test's debug configuration |
| One stream | the loader's stderr is relayed by the daemon; its own lines at warning level, libbpf's at debug |
| Levels that mean something | `error`, `warn`, `info`, `debug`; under systemd each line carries the journal's priority prefix [VERIFIED: https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html, `SyslogLevelPrefix=` and `$JOURNAL_STREAM`; https://man7.org/linux/man-pages/man3/sd-daemon.3.html]. The prefix is only written when stderr is the journal stream, checked by device and inode as the manual says. [INFERENCE: not run under a real journald] |
| No restart to look closer | SIGUSR2 switches debug on and off; SIGUSR1 prints the state |

At the default level a healthy sensor writes two lines in its life: what is running at start, how much it wrote at stop.

### 4.3 The loader's own checks

`ye-kern --check` (what this kernel can run, each program loaded alone, nothing attached), `--check-btf FILE` (the same question for another kernel, from a copy of its BTF), `--self-test` (the fallback rules, for kernels this host is not). `--check-btf` parses the file as root when asked to relocate, so it is for files from hosts you trust; without privilege it reads the feature list only and says so.

## 5. Results on the final build

Binaries: `yelloweyed` sha256 `a4e3bf09142b48b1441133148e846a02c7fcca344aa4a8f7c41ced6ce92a984e`, `ye-kern` `845a8c2113c0ee00a5e9e367914fbc048aa9f86aaa6205975c66f3bdea39016a`, `yelloweye.bpf.o` `e5692f751ee0cd3efe9e0ddf75a23650647a2dee6194d8eee4b2a242d698a0bb` (unchanged since v4). Test VM: kernel 6.18.44, 2 vCPUs, no systemd.

| Suite | Result | File |
|---|---|---|
| Unit tests (`go test`, also `-race`) | 58 pass | |
| Planted bugs, daemon | 94 of 94 caught | `fault-injection.txt` |
| Planted bugs, loader and diagnostics | 41 of 41 caught | `fault-injection.txt` |
| Planted bugs, query models | 31 of 31 caught | `fault-injection.txt` |
| Damaged sensor output against the acceptance scorer | 24 kinds reported, 1 control passed | `fault-injection.txt` |
| Fuzzing, 8 targets | 5,964,542 executions, 0 failures | `fuzz.txt` |
| Loader self-test | 60 of 60 | `diagnostics.md` |
| Diagnostics test | 50 pass, 0 fail, 0 skipped | `diagnostics.md` |
| Installer self-test (stand-in `systemctl`) | 17 of 17 | `install-selftest.md` |
| Acceptance, five full configurations | 4,168 expectations each, 0 failures | `telemetry-default.md` and four more |
| Acceptance, four degraded configurations | 0 failures; see 3.2 | `telemetry-no-*.md`, `telemetry-process-only.md` |
| Loss accounting | 27 of 27 | `stress.md` |
| Syslog outages | 53 checks: 53 pass, 0 fail | `syslog-outage.md` |
| Health queries | 52 checks: 49 pass, 0 fail, 2 blind by design, 1 informational | `health-queries.md` |
| Hardening | 15 of 15 | `sensor-hardening.md` |
| Lifecycle, with the new signal cases | 5 checks: 5 pass, 0 fail | `sensor-lifecycle.md` |
| Exec corpus through the sensor | 30 of 30 | `exec-corpus-reference-sensor.md` |
| Race detector (daemon) through acceptance, outage and diagnostics tests | 0 reports | `sanitizers.txt` |
| ASan and UBSan (loader) through acceptance, stress and diagnostics tests | 0 reports | `sanitizers.txt` |
| `gcc -fanalyzer`, `clang --analyze` on the loader | 0 warnings, 0 findings | `sanitizers.txt` |
| Older harnesses and the kit self-test | 37 passed, 0 failed; 29 passed, 0 failed; 30 passed, 0 failed; all KQL parses and type-checks against the kit schema | `kit-selftests.txt` |


## 6. What is not verified

- **Other kernels running the sensor.** Section 3.1 is about fit, not behaviour.
- **systemd.** No systemd on the test VM. Unverified there: that the unit stops restarting for the listed exit codes, the capability names on systemd older than 247, journal priorities, `Type=notify` and the watchdog. The unit passes `systemd-analyze verify` (255) offline, and the installer was tested against a stand-in `systemctl`, which tests the installer and nothing about systemd.
- **journald as the cause of finding 1.** The two failure modes were produced with pipes. That a stalled or dead journald produces them for a service is [INFERENCE: stream logging as described in systemd-journald.service(8)].
- **Lockdown `confidentiality`, SELinux, containers.** The doctor warns and lets its loader check decide; none was available.
- **RHEL, SUSE, Debian, Amazon Linux, Arch and CachyOS kernels.** Not even for relocation. On a CachyOS or Proxmox host, `yelloweyed --doctor` is the first thing to run, and its output is the thing to send back if it is not all `ok`.
- **A real `sudo` from a real home directory.** Finding 8 was staged by giving the files to another account and running them as root. `sudo` itself was not in play, nor a home directory mounted `noexec`, where the shell refuses the program before the sensor has a say.
- **arm64.**

## 7. Self-review

Assumptions made: that degrading is the right default for your fleet (the alternative is one flag); that x86_64 and kernels from 5.8 are the target; that the first real host will be CachyOS or a Proxmox guest.

Most likely to be wrong:

1. **The verifier on older kernels.** Relocation resolving says nothing about verifier limits on 5.8 to 5.15. If a program is rejected there, the new code turns that into a degraded sensor or exit 13 with the verifier's words, which is the point of it, but the events of that program are then missing until someone fixes the program.
2. **The unit under a real systemd.** Everything about it is from documentation.
3. **Descriptor numbers.** 28 is this build on this kernel; a kernel with module support loads one more program and needs about two more.
4. **The feature test for helpers.** The loader reads helper availability from BTF function names. A vendor kernel that backports a helper under another name, or strips functions from BTF, would be judged wrongly. For the second case the loader says the helpers cannot be checked and lets the load decide.
5. **The ownership exception (finding 8).** It is an argument, not a measurement: the owner of the running `yelloweyed` already controls the process, so its neighbour of the same owner adds nobody new. If you would rather keep the old rule, it is one condition in `kernOwnerOK`, and the planted bugs in `mutation_check.py` show which tests notice. Then the first step on a host is `sudo tar -xzf ... -C /opt` instead of plain `tar`.

Failure modes of the new parts: a doctor live test that fails on a busy host because the sensor took longer than six seconds to write (it would say "no event arrived"; run it again); a state dump that does not appear because the event loop is stuck in an output (the daemon then says so after three seconds, from another goroutine); log lines lost at more than 400 a second (counted and reported).

Not done: no end-to-end benchmark was rerun; the daemon's event path was measured again (1.30 to 1.33 µs per record in three runs, 7 allocations). v5 and the first build of v6, whose event path is the same code, measured 1.23 to 1.31 µs with the same allocations: the difference is the spread of the test VM [INFERENCE: same code, same bytes and allocations per record]. The cost in the kernel did not change because the kernel programs did not.
