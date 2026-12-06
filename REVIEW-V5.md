# Yelloweye v5: Bug and Security Checks

TachTech Detection Engineering · Review · 23 November 2026

Scope: the same as v4. The reference sensor in `sensor/`, the test tooling in `exec-corpus/` and the Sentinel content in `sentinel/`. This pass looked for defects and fixed them; it added no feature and changed no query. `REVIEW-V4.md` stays the reference for cost, threat model and health queries. Everything ran in one sandbox: kernel 6.18.44, x86_64, 2 vCPUs, no systemd as service manager. Nothing ran in Azure.

Tags: [VERIFIED: source], [INFERENCE: basis], [ASSUMPTION: basis], [SPECULATION]. "Sandbox" as a source means a file in `exec-corpus/results/v5/`.

## Bottom line

1. **One serious defect, fixed (findings 1 and 2).** v4 wrote syslog from inside the event loop. A receiver that stopped reading stopped the whole sensor: file output, the reading of kernel records, heartbeats and the watchdog ping. A syslog target that was missing at start kept the sensor from starting at all. Syslog now sits behind a bounded queue with its own writer. In eleven outage scenarios the files stayed complete and the heartbeat never paused. [VERIFIED: sandbox, `syslog-outage.md`, `outage-before-fixes.txt`]
2. **Seven smaller defects fixed** (section 2): an unhandled SIGHUP, a unit that could stay down for good, a build variant that died at start, a cleanup that trusted file names, a heartbeat that could slip, and two in the test tooling.
3. **Checked and found sound** (section 3): x32 syscall numbers, pid reuse, exec from a non-leader thread, setuid exec, deep paths, clocks, data races, memory errors in the loader, leaks, and 40 random start and stop rounds.
4. **Open** (section 4): the file-event rate limit is per process, so 40 processes got 40 times the allowance, and a process can spend its own allowance before it acts. The sensor's syslog loss count is a lower bound, and over UDP often nothing. io_uring and the four syscall-level weaknesses of v4 are unchanged.
5. **State of the final build.** Every suite passes: 4,168 acceptance expectations with 0 failures in four configurations, 34 unit tests, 52 of 52 planted bugs caught, 2.6 million fuzz executions, no race or sanitizer report. Only `yelloweyed` changed; the loader and the kernel programs are byte-identical to v4. [VERIFIED: sandbox, `sensor/bin/SHA256SUMS`]
6. **Not proven.** One kernel, no systemd, no real syslog daemon, no Azure. The list is in the self-review.

## 1. What was checked

| # | Area | How | Outcome |
|---|---|---|---|
| 1 | Output under failure | new test `telemetry/outage.sh`: a receiver that stalls, restarts, comes up late, hangs on connect or refuses, over a unix socket, TCP and UDP | findings 1, 2, 6 and 9; section 2.1 |
| 2 | Evasions not tried before | three new activities in the acceptance test (pid reuse, exec from a non-leader thread, setuid exec); a fork swarm against the rate limit; x32 numbering and 80-level paths | sound; one open item (4.1) |
| 3 | Memory safety and races | Go race detector, ASan and UBSan builds run through the real tests, `gcc -fanalyzer`, `clang --analyze`, fuzzing | no report; finding 5 came up while building for it |
| 4 | Lifecycle | new test `sensor-security/sensor-lifecycle.sh`: 40 random starts and stops, then a soak; clock sources read | finding 4; no leak |
| 5 | Tooling, installer, unit | review, shellcheck, ruff, hardening test rerun | findings 3, 7 and 8; shellcheck without a warning, ruff clean except four style notes in the two v4 benchmark scripts, which this pass did not touch |
| 6 | Rerun | the full v4 matrix plus the two new tests on the final build | section 5 |

## 2. Found and fixed

| # | Weakness in v4 | Consequence | Fix | Evidence |
|---|---|---|---|---|
| 1 | Syslog was written from the event loop, with no deadline | A receiver that stops reading stops file output, kernel reads and heartbeats. Measured: a 6 s stall paused the heartbeat 6.1 s. The watchdog ping comes from the same loop, so a stall longer than `WatchdogSec=30s` would have systemd kill the sensor again and again [INFERENCE: not run under systemd] | Bounded queue (`--syslog-queue`, default 4,096), one writer, 5 s write deadline, 3 s connect timeout, retry pause from 1 s up to 30 s | 11 scenarios: files complete, longest heartbeat pause 1.0 s |
| 2 | The sensor exited at start when the syslog target was not reachable | A secondary output decided whether there was any telemetry | Starts anyway, says so on stderr, counts what is lost, keeps trying | receiver 4 s late: 727 lost and 727 counted, delivery resumed; hanging connects: started in 1.2 s |
| 3 | Unit: `RestartSec=2s` and systemd's default start limit | A sensor that fails at start (finding 2, at boot) is restarted 5 times in 10 s and then left down [INFERENCE: not run under systemd] | `StartLimitIntervalSec=0`, `RestartSec=5s` | `systemd-analyze verify`; score still 0.9 |
| 4 | SIGHUP was not handled | The daemon died without its last flush and stop heartbeat: buffered events gone, and the stop looks like a crash | SIGHUP is an orderly stop | lifecycle test: every HUP round left the stop heartbeat |
| 5 | A cgo build cannot drop privileges | A build made without `build.sh` died at start with "operation not supported" | A message that names the cause and the fix | Go documents the limit [VERIFIED: `go doc syscall.AllThreadsSyscall`, go1.24.7] |
| 6 | `--keep-hours` cleanup matched any ten characters between `events-` and `.json` | A file with a sensor-like name in the output directory could be deleted | Ten digits only | unit test with a non-digit name, a planted symlink (the link goes, its target stays) and a directory |
| 7 | `maptamper` touched every `ye_` map on the host, and the hardening test counted all of them | On a host with a sensor installed, the test would take records from that sensor's ring buffer | Limited to the test's own sensor by PID. Tests that read kernel objects refuse to run next to another sensor; the others warn | the refusal caught a sensor I had left running (section 8) |
| 8 | The hardening test traced the sensor's syscalls without syslog switched on | A unit filter that broke syslog would not have been noticed | Traced with syslog: 60 syscalls, all inside `@system-service bpf` | `sensor-hardening.md`, 15 of 15 |
| 9 | The heartbeat was decided when the loader's once-a-second statistics arrived, with an exact comparison | Statistics that arrived a millisecond early postponed the heartbeat by a second: 2.0 s pauses in 3 of 38 scenario runs at `--heartbeat 1s` | 250 ms of slack | 0 of 22 scenario runs since; unit test |

Start-limit defaults: [VERIFIED: https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html and `/etc/systemd/system.conf` in the sandbox: `DefaultStartLimitIntervalSec=10s`, `DefaultStartLimitBurst=5`]. Finding 1 belongs to ATT&CK T1685 (Disable or Modify Tools) when someone causes the stall on purpose. [INFERENCE: same mapping as the health queries in v4]

Two smaller changes: the installer now says when the binaries are not owned by root and whether they match the tested build, and hourly rotation compares hours as integers.

### 2.1 What the syslog loss count means now

The design rule is unchanged: files are the transport that must not lose events, syslog is the convenient one. The principle behind fix 1 is that a secondary output must not be able to fail the primary one (independent failure domains). It serves NIST CSF 2.0 PR.PS-04 and CIS Controls v8 safeguards 8.2 and 8.9. [VERIFIED: https://csf.tools/reference/nist-cybersecurity-framework/v2-0/pr/pr-ps/pr-ps-04/, https://controls-assessment-specification.readthedocs.io/en/stable/control-8/]

| Scenario | Received | Missing | Counted by the sensor |
|---|---|---|---|
| receiver stops reading 6 s, default queue | 1,858 of 1,858 | 0 | 0 |
| the same, queue of 256 | 1,441 of 1,861 | 420 | 420 |
| receiver absent for the first 4 s | 1,137 of 1,864 | 727 | 727 |
| unix socket gone for 3 s | 1,507 of 1,864 | 357 | 346 |
| TCP receiver gone for 3 s | 1,500 of 1,871 | 371 | 370 |
| TCP port whose connects hang | 0 of 1,872 | 1,872 | 1,872 at exit; 1,757 in the last heartbeat |
| UDP port closed for 3 s | 1,495 of 1,864 | 369 | 358 |

[VERIFIED: sandbox, `syslog-outage.md`]

- **Exact:** a full queue, no connection, failed connects and writes, and whatever is still queued at shutdown. After the sinks close the daemon prints one line to stderr: `yelloweyed: stopped: N of M events were not delivered to <sink>`. The stop heartbeat is written before that and cannot contain it.
- **A lower bound:** messages the kernel accepted and the receiver never read. A receiver that dies takes its unread queue with it (11 of 357 and 1 of 371 above). Plain TCP syslog is not fully reliable; RELP adds application-level acknowledgements for that and is not implemented here. [VERIFIED: https://docs.rsyslog.com/doc/tutorials/reliable_forwarding.html, https://docs.rsyslog.com/doc/whitepapers/reliable_logging.html]
- **UDP:** the sender learns of a refused datagram only from the error on its next send. [VERIFIED: https://man7.org/linux/man-pages/man7/udp.7.html] The sensor counts those (358 of 369 here, 342 of 342 in a second run). Where nothing answers, it counts nothing, and Linux limits such answers to one per second per destination by default, so over a network expect a small fraction. [VERIFIED: https://docs.kernel.org/networking/ip-sysctl.html for `icmp_ratelimit` and `icmp_ratemask`] [INFERENCE: only loopback was tested]
- **New heartbeat field `SyslogReconnects`:** how often an open connection broke. Above zero with `OutputErrors` at zero means loss was possible and could not be counted.
- **The check that sees everything** is on the receiving side: `reportid-gaps.kql` through `LinuxSensorEventsSyslog`.
- **Memory:** the queue holds rendered messages, so it is bounded by queue length times `--syslog-max`: about 33 MB at the defaults, about 524 MB at the largest queue allowed (65,536). [INFERENCE: arithmetic from the two limits]

## 3. Checked and found sound

- **x32 syscall numbers.** The kernel program removes the x32 bit before the table lookup. [VERIFIED: `sensor/bpf/yelloweye.bpf.c` lines 876 and 892] This kernel is built without x32, so it could not be exercised. [VERIFIED: `/proc/config.gz`]
- **Pid reuse.** A second process forced onto the pid of one that had just exited is kept apart: 7 of 7.
- **Exec from a thread that is not the leader.** One `ProcessCreated`, exactly one `ProcessExited`: 5 of 5.
- **Setuid exec.** uid 65534 runs a setuid-root program: account 65534, file mode 4755, effective uid 0: 2 of 2.
- **Deep paths.** A 3.7 KB path arrives complete, and a file 80 directories deep arrives with its tail and `PathTruncated` set, never silently wrong: 3 of 3.
- **Exec techniques.** The reference sensor sees 30 of 30 on the exec-visibility corpus, `fexecve` and memfd included; `FolderPath` comes from the kernel's file object. [VERIFIED: sandbox, `exec-corpus-reference-sensor.md`]
- **Clocks.** Event times come from the boot-time clock and the offset to wall time is refreshed with every heartbeat. [VERIFIED: source] Suspend and resume could not be tested in this VM.
- **Data races.** A race-detector build of the daemon ran the unit tests, the acceptance test and the outage test: 0 reports.
- **Memory errors in the loader.** An ASan and UBSan build of `ye-kern` ran the acceptance and stress tests: 0 reports. A deliberate out-of-bounds read built the same way is reported. `gcc -fanalyzer` and `clang --analyze`: nothing. [VERIFIED: sandbox, `sanitizers.txt`]
- **Fuzzing.** 2,646,558 executions over four targets, no failure.
- **Leaks.** Open descriptors stayed at 9 and 26 in every soak. Daemon memory levelled at 8.3 MB in a five-minute run. A sensor I left running by mistake for 37 minutes, with the rest of the matrix running next to it, wrote 173,514 events without a gap, passed 446 of 446 self-checks, ended at 9.1 MB and stopped cleanly. [VERIFIED: sandbox, `sensor-lifecycle.md`, `sensor-lifecycle-soak300.txt`, `unplanned-soak.txt`]
- **Start and stop.** 40 rounds, each ended at a random moment by TERM, INT, HUP or KILL to the daemon, TERM or KILL to the loader, or a pause. Run with seed 47 on the final build and seed 23 on the build before it: both processes gone, no map left in the kernel, every line valid JSON, no hole in `ReportId`. [VERIFIED: sandbox, `sensor-lifecycle.md`, `sensor-lifecycle-seed23.txt`]
- **Two sensors on one host.** The same accident put a second instance next to four acceptance runs: 0 failures, and no ring loss or unaccounted record on either instance. Those runs were repeated alone for the results quoted here.
- **Cost of the daemon's event path.** 1.23 to 1.31 µs per record with 7 allocations, against 1.23 to 1.34 µs in v4. [VERIFIED: sandbox, `bench-daemon.txt`]

## 4. Open

### 4.1 The rate limit is per process

`--rate` and `--burst` bound the file events of one process. Two consequences, both measured:

- **A swarm multiplies it.** 40 processes with a burst of 100 each wrote 4,113 file events, 40 times one process's allowance. The books still balance: 2,069 creates written plus 9,931 held back is 12,000, all 40 processes are named in `rate_limit_started`, and all 40 exits are logged. The model of `sensor-rate-limited.kql` returns 40 rows for that run, one per process. [VERIFIED: sandbox, `stress.md`, `swarm-rate-limited-query.txt`]
- **A process can spend its own allowance and then act.** The action is counted and the process is named, but the event itself is not written. Process, network and kernel events are never limited, so the process stays visible. [VERIFIED: `sensor/bpf/yelloweye.bpf.c`, the limit is applied in the file handlers only]

Not changed, because the obvious fix has a cost. A budget shared by a user or by the host would bound volume, and it would let one process spend the budget of others, which turns a volume problem into a way to blind. [INFERENCE: design reasoning, not tested] For yelloweye I would add a generous second budget per uid with its own `SensorDropped` reason, and treat many `rate_limit_started` notices in a short time as a signal. Neither is built, and the second would need its own detection write-up.

### 4.2 Unchanged from v4

- **io_uring.** File operations through io_uring leave nothing. An `IoUringCreated` event from the existing syscall-exit hook would at least show which processes hold a ring. Not built: it changes the kernel programs and the wire format, which is a feature and not a fix.
- **Syscall-level weaknesses.** Descriptor swap, path rewrite, symlinked paths and faked syscall results are as described in `REVIEW-V4.md` section 2.3. The race rates moved: over the runs of this pass the sensor was beaten in 1 to 47% of descriptor swaps (40 to 46% in the final four runs) and 1 to 50% of path rewrites. Treat both as "up to about half" on a 2-vCPU VM.
- **Syslog can be forged** by any local user, as before.

## 5. The final build

| Suite | v4 | v5 |
|---|---|---|
| Telemetry acceptance, four configurations | 4,154 expectations, 32 activities, 0 fail | 4,168 expectations, 35 activities, 0 fail; files and syslog identical for 4,632 events |
| Loss accounting (`stress.sh`) | 20 of 20 | 27 of 27 (adds the swarm) |
| Syslog outages (`outage.sh`) | did not exist; run against v4, three scenarios fail (`outage-before-fixes.txt`) | 53 of 53 |
| Health queries (`health.sh`) | 48 checks, 0 fail | 48 checks: 45 pass, 0 fail, 2 blind by design, 1 informational |
| Hardening | 15 of 15 | 15 of 15 |
| Lifecycle (`sensor-lifecycle.sh`) | did not exist | 5 of 5 |
| Exec-visibility corpus, reference sensor as the observer | not in the v4 results | 30 of 30 |
| Unit tests | 25 | 34, also under the race detector |
| Planted bugs caught: daemon, acceptance scorer, health scorer | 37, 22, 26 | 52 of 52, 22 of 22, 26 of 26 |
| Fuzzing | 2.4 million executions | 2.6 million, no failure |
| Harness host safety, tooling security, kit self-test | 37, 29, 30 | 37, 29, 30 |

[VERIFIED: sandbox, `README.md` in the results folder lists the file for each row]

Binaries: `yelloweyed` ref-0.3.0, sha256 `e2ccceed...`; `ye-kern` 0.2.0 and `yelloweye.bpf.o` unchanged from v4 (`6ddd04d1...`, `e5692f75...`). Because the loader and kernel programs are the same bytes, the kernel-side costs in `REVIEW-V4.md` section 1.1 still apply. The end-to-end benchmarks were not rerun.

## 6. What changed in the kit

| Path | Change |
|---|---|
| `sensor/daemon/output.go`, `main.go`, `health.go`, `host.go` | asynchronous syslog sink, `--syslog-queue`, start without a receiver, exit summary, SIGHUP, cleanup rules, heartbeat slack, `SyslogReconnects`, cgo message |
| `sensor/daemon/output_test.go` and others | 9 new unit tests; `tools/mutation_check.py` plants 15 more bugs |
| `sensor/yelloweyed.service`, `install.sh` | no start limit, `RestartSec=5s`, notes on syslog; installer reports ownership and checksum match |
| `exec-corpus/telemetry/outage.sh`, `syslog_fault.py`, `outage_score.py` | new: the syslog outage test |
| `exec-corpus/sensor-security/sensor-lifecycle.sh`, `lifecycle_score.py` | new: start and stop rounds, soak |
| `exec-corpus/telemetry/acts.c`, `stress.sh` | three new activities; the swarm run |
| `exec-corpus/lib/xcbase.sh`, `sensor-security/maptamper.c`, `sensor-hardening.sh` | guards against a second sensor; PID filter; syslog in the syscall trace |
| `exec-corpus/results/v5/` | every result quoted here |

Nothing in `sentinel/` changed. Earlier results (`results/`, `results/v2`, `results/v3`, `results/v4`) are untouched.

## 7. Running the two new tests

On a lab VM, as root, from a root-owned copy of the kit. Linux only; bash and fish are identical. Stop an installed sensor first (`sudo systemctl stop yelloweyed`): the lifecycle, hardening and health tests refuse to run next to one.

```bash
cd /opt/yelloweye/exec-corpus
sudo ./telemetry/outage.sh
sudo ./sensor-security/sensor-lifecycle.sh
sudo env SEED=47 ROUNDS=40 SOAK=300 ./sensor-security/sensor-lifecycle.sh
```

Pass: `53 checks: 53 pass, 0 fail` and `5 checks: 5 pass, 0 fail`. The UDP row needs a host that answers a closed loopback port; a firewall that drops on loopback changes that row's numbers, not its result. `DEPLOY-AND-TEST.md` phase 2b has the rest.

## 8. Self-review

**Assumptions.**
- Fixes were mine to make, as stated in the plan. Each is in section 2.
- A sensor unit should never give up restarting. [ASSUMPTION: a crash loop shows in the journal and as many `SensorBootId` values; a unit left in the failed state shows only through the silence query]
- When the syslog queue is full, the new message is dropped and the queued ones are kept. The other choice, dropping the oldest, keeps the freshest events instead. I took the simpler one.

**Most likely to be wrong.**
- Everything about systemd: the watchdog reasoning in finding 1, the start limit in finding 3, `/dev/log` inside the unit's private `/dev`. The unit passed `systemd-analyze` and never ran under systemd. journald does listen on `/run/systemd/journal/dev-log` as well. [VERIFIED: https://www.freedesktop.org/software/systemd/man/latest/systemd-journald.service.html]
- The receiver in the outage test is a Python stand-in. journald, rsyslog and AMA have their own queues and limits (`REVIEW-V4.md` section 2.5) and none of them ran here.
- The UDP figures. They come from loopback, where every refusal is reported.
- The soak lengths. 37 minutes is the longest any instance ran.

**Failure modes to watch on a real host.**
- On a host whose kernel cannot load the programs, the unit now retries every 5 s without end. `install.sh` probes before it enables the unit; a kernel update can still get there. [INFERENCE: from `Restart=always` with the start limit off]
- `SyslogReconnects` above zero with `OutputErrors` at zero: check `reportid-gaps` for that host.
- A large `--syslog-queue` with long command lines uses real memory during an outage; the unit's `MemoryHigh=384M` throttles before it kills.

**Not tested.** Anything in a Sentinel workspace (no query changed, and the kit self-test and health test still pass), x32 (the kernel lacks it), suspend and resume, systemd as service manager, journald, rsyslog and AMA as receivers, syslog over a real network (including 8,000-byte UDP datagrams, which fragment), IPv6 targets, a soak longer than 37 minutes, and everything in the v4 list: other kernels, arm64, fentry and LSM hooks, Azure.

**Defects in my own work this pass.**
- My first version of the new sink retried a refused UDP datagram and dropped the error: 361 messages lost, 0 counted. The UDP scenario I added afterwards showed it. v4's code would have counted most of them. [INFERENCE: from its source; v4 was not run over UDP] Fixed before release: 358 of 369.
- I started a sensor by hand for the exec-corpus run and forgot it for 37 minutes. Ten test runs happened next to it. The guard from finding 7 stopped the eleventh. I reran all of them alone on the final build, and every stage of the matrix now checks for a running sensor first.
- The outage scorer was wrong twice: it expected loss where TCP buffers absorb a 6 s stall, and it compared against the last heartbeat instead of the exit line.
- Two false failures in the pid-reuse activity: I matched a column that `ProcessExited` does not carry.
- One planted bug survived because my test file name was one character short, so the test did not test what its name said.
- I first read the 2.0 s heartbeat pause as VM noise. It was finding 9.

## References

systemd: [systemd.unit](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html) · [systemd-journald.service](https://www.freedesktop.org/software/systemd/man/latest/systemd-journald.service.html)

Linux: [udp(7)](https://man7.org/linux/man-pages/man7/udp.7.html) · [IP sysctl](https://docs.kernel.org/networking/ip-sysctl.html)

Syslog: [rsyslog, reliable forwarding](https://docs.rsyslog.com/doc/tutorials/reliable_forwarding.html) · [rsyslog, how reliable should reliable logging be](https://docs.rsyslog.com/doc/whitepapers/reliable_logging.html)

Frameworks: [NIST CSF 2.0 PR.PS-04](https://csf.tools/reference/nist-cybersecurity-framework/v2-0/pr/pr-ps/pr-ps-04/) (mirror of NIST CSWP 29) · [CIS Controls v8, Control 8](https://controls-assessment-specification.readthedocs.io/en/stable/control-8/) · ATT&CK T1685, as cited in `REVIEW-V4.md`
