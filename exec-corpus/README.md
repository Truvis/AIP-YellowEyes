# exec-corpus: what does your Linux sensor actually see?

A benign regression corpus for Linux process telemetry. It starts the same harmless target
(copies of `/usr/bin/true` named `mark-TNN`, plus one `#!` script) 28 different ways (30 scored
rows) and scores what each observer recorded: strace (ground truth), auditd, eBPF, snoopy, and
your own sensor's output. Use it to compare mechanisms and as the acceptance test for yelloweye on
every kernel before you ship. Nothing here is offensive tooling.

## Requirements (test host, as root)

| Need | Why | Debian/Ubuntu | RHEL/Fedora |
|---|---|---|---|
| gcc + libc headers | `launcher` is built on the host, against its own glibc (that is what is tested) | `apt install gcc libc6-dev` | `dnf install gcc` |
| python3 | scoring; T17/T18 | usually present | usually present |
| bpftrace | eBPF observer (optional) | `apt install bpftrace` | `dnf install bpftrace` |
| auditd running | audit observer (optional) | `apt install auditd` | `dnf install audit` |
| strace | ground truth (optional; falls back to auditd + eBPF) | `apt install strace` | `dnf install strace` |
| snoopy | snoopy observer (optional) | `apt install snoopy` | EPEL |
| util-linux | `findmnt`, `unshare` (T27), `setpriv` (security tests) | present | present |

Static helpers for x86_64 are prebuilt in `prebuilt/x86_64/` (glibc static, musl static, Go,
io_uring and fanotify helpers; `SHA256SUMS` and `BUILDINFO` included). `build.sh` uses them only
when the checksums match, and `FROM_SOURCE=1` ignores them. Other architectures build from `src/`.

## Run

Linux only. These commands are identical in bash and fish (macOS and Windows don't apply). Root
runs this kit, so keep it in a root-owned directory: a copy your account owns lets anything
running as you change what root executes (`build.sh` warns; `STRICT_KIT=1` makes it fatal).

```bash
sudo install -d -o root -g root -m 0755 /opt/exec-corpus
sudo cp -r ./. /opt/exec-corpus/ && sudo chown -R root:root /opt/exec-corpus && cd /opt/exec-corpus
sudo ./build.sh
sudo ./harness.sh                                          # all available observers
sudo env NO_STRACE=1 ./harness.sh                          # without ptrace
sudo env SENSOR_GLOB='/var/log/yelloweye/events-*.json' ./harness.sh   # also score your sensor
sudo ./uring-check.sh                                      # file/network: syscall hooks vs io_uring
sudo ./sensor-security/run.sh                              # sensor design tests (see its README)
sudo python3 -I bench/bench.py --workers 2                 # observer cost under an exec storm
sudo ./bench/loss-check.sh                                 # where per-event delivery starts dropping
```

Results: `/var/lib/exec-corpus/out/results.md` and `results.json`. Cells read `seen`, `MISSED`,
`n/a` (observer could not run here) or `not run` (prerequisite missing, e.g. no python3).

## Where it runs from, and why it refuses some paths

Everything the kit stages, executes, writes or deletes lives under `XC_BASE` (default
`/var/lib/exec-corpus`). Kit v2 used the fixed path `/tmp/xc`, and any local user who created it
first could get a script run as root (`results/v3/lpe-poc-before.txt`). `lib/xcbase.sh` now
creates `XC_BASE` with `mkdir -m 0700` and refuses to run if: it is a symlink; it or any ancestor
is not owned by root, or is group- or world-writable (root-owned sticky directories such as
`/tmp` are allowed as ancestors only); it sits on a `noexec` mount (CIS hardening of `/tmp`,
`/var/tmp`, `/dev/shm`); or the path holds anything but letters, digits and `. _ / + -`. A real
exec probe after staging also catches fapolicyd, SELinux, AppArmor or IPE denials. `OUT` is only
ever deleted if the kit created it (`.xc-owned` marker). `dev/security-selftest.sh` attacks all of
this as an unprivileged user: 29 of 29 refused on 2026-11-22.

## Next to a running sensor

The tests of the reference sensor start their own instance. `telemetry/health.sh`, `sensor-security/sensor-hardening.sh`,
`sensor-security/sensor-lifecycle.sh`, `sensor-security/sensor-diagnostics.sh`, `sensor-security/sensor-systemd.sh` and
`dev/install_selftest.sh` read, count or take from the sensor's kernel objects, or require that nothing is left running, so
they refuse to start while another `yelloweyed` or `ye-kern` is running (stop it first: `sudo systemctl stop yelloweyed`).
`telemetry/run.sh`, `stress.sh`, `outage.sh` and `receivers.sh` only add load: they print a note and run, and the other
instance logs their floods as well.

## Host safety

The harness snapshots everything it changes (`/etc/ld.so.preload`, `/etc/snoopy.ini`, one audit
rule with a per-run key, a tracefs mount) and restores it on exit, including Ctrl-C and SIGTERM.
It never flushes, reorders or rotates existing audit configuration, finds audit events by time
window and marker, skips the audit observer when rules are locked (`-e 2`) or no daemon is
registered, and leaves an already-deployed snoopy alone unless `FORCE_SNOOPY=1`. The eBPF and
audit observers see every exec on the host during the run, so raw logs are cut to corpus lines
unless `KEEP_RAW=1`. Output is written mode 0700. `dev/selftest.sh` proves it in seven modes,
including SIGINT and SIGTERM while snoopy is live in `/etc/ld.so.preload`: 37 of 37 on 2026-11-22.
`bench/` adds an execve audit rule and floods the audit log for its run; lab VMs only.

## Files

| File | Purpose |
|---|---|
| `src/launcher.c` | T01 to T14, T24 to T26: exec family, `fexecve`, `posix_spawn(p)`, `system`, `popen`, raw `syscall`, memfd + `execveat`, `#!` script, `vfork`, relative `execveat` |
| `src/launcher_static.c`, `src/goexec/` | T15 glibc static, T28 musl static, T16 Go `os/exec` |
| `tests.sh` | Runs all targets, incl. T17 to T23 and T27 (Python, `env`, `timeout`, `xargs`, `bash -c`, `ld.so` direct, `unshare --pid`) |
| `harness.sh`, `score.py` | Observers, host-safe setup/teardown, scoring |
| `lib/xcbase.sh` | The path and ownership checks every script sources |
| `lib/sdguest.sh` | A systemd of the test's own, as PID 1 of namespaces on a copy-on-write view of the host, for the tests that install something |
| `xc.bt`, `argv.bt` | eBPF observer; single-hook check |
| `uring-check.sh`, `uring.bt`, `src/uring_ops.c`, `src/fan_watch.c` | io_uring vs syscall-entry, TCP-stack and fanotify observers |
| `sensor-security/` | TOCTOU, argv spoofing, capabilities, BPF-load visibility, hardened systemd unit; `sensor-hardening.sh`, `sensor-lifecycle.sh`, `sensor-diagnostics.sh` and `sensor-systemd.sh` test the kit's reference sensor itself |
| `sensor-security/sensor-systemd.sh` | The unit and the installer under a real systemd, which the test starts as PID 1 of namespaces of its own on a copy-on-write view of the host: install, notify and watchdog, capabilities, the system-call filter, journald failing, restart rules, the cases of older systemd, the roads a syslog message takes through journald and rsyslog, the life cycle. Needs the systemd package installed, not booted |
| `sensor-security/oneline.sh` | The one-line installer and the shipper under that systemd: 25 wrong uses that have to leave nothing behind, the installation, updating, updating the shipper too, a destination that refuses, a share that is not mounted, a relay, what the shipper's account could do to root, uninstalling |
| `telemetry/run.sh`, `acts.c`, `score_telemetry.py` | Telemetry acceptance: 69 activities with known ground truth (file, process, network, kernel, evasions), scored against a sensor's output. Tests the reference sensor by default, another sensor with `SENSOR_GLOB` |
| `telemetry/stress.sh`, `stress_score.py` | Loss accounting under a file flood, a stalled reader and a swarm of 40 processes: written plus reported lost must equal what the load did |
| `telemetry/outage.sh`, `syslog_fault.py`, `outage_score.py` | Syslog outages: a receiver that stalls, restarts, comes up late, hangs or refuses (unix socket, TCP, UDP). The files must stay complete and the heartbeat on time; what syslog lost is compared with what the sensor counted |
| `telemetry/receivers.sh`, `receivers_score.py`, `recv_lines.py`, `recv_load.py` | The sensor's syslog output through the rsyslog and syslog-ng installed on the host, each with a configuration of its own, over a unix socket, UDP and TCP, and on through the forwarding configuration Azure Monitor Agent installs, to a listener: is every message taken apart as meant, and what arrives of a burst |
| `telemetry/health.sh`, `benign.sh`, `health_score.py` | The health queries in `sentinel/queries`, as Python models, over real sensor output in 15 situations, among them a sensor that runs degraded, one that cannot start and one in a PID namespace of its own |
| `telemetry/query_cross_check.py` | The same queries, as KQL this time (`sentinel/tools/kqlcheck/kqlrun.js` runs the files), against their models: over what `health.sh` kept, and over random changes to it, both have to return the same rows |
| `telemetry/kubernetes.py` | The two DaemonSets of `../kubernetes/` on a real node (k3s on the host itself), set up with the commands of its guide: rights, events of pods and of the node, a sensor that hangs, a shipper that is replaced |
| `telemetry/docker.py` | The sensor and real Docker containers: what it sees in them from the host, the sensor in one, and the commands of `../INSTALL.md`, "Without systemd", in Debian and Alpine |
| `kernel-lab/fetch.py`, `run.py`, `init.sh`, `table.py` | The telemetry acceptance test on the kernels of real distributions, in QEMU, without root (below) |
| `distro-lab/fetch.py`, `run.py`, `images.py`, `acts.sh`, `syslog.sh`, `state.sh`, `audit-on.py`, `auditd.sh`, `table.py` | The one line on the publishers' own cloud images, in QEMU, without root (below) |
| `config-matrix/matrix.py` | Every combination of the settings, checked and live (below) |
| `shipping/lab.py`, `guard.py`, `agents.py`, `receivers.py`, `consumers.py` | Every destination of the shipper, the configurations for other agents and for the receiving end, and the SQL files (below) |
| `auditd/compare.py` | Does the sensor see what auditd sees? Both record the same 70 acts at the same time, auditd with a set of rules and the sensor with the configuration made from them; a key that only auditd has is a failure unless the test knows the reason (below) |
| `auditd/as-verbose.rules` | Rules that ask auditd for about what the sensor reports as installed, for comparing the cost of the two |
| `bench/` | Exec-storm cost of each observer; open-storm event loss by delivery shape; `sensorbench.py`, `syscall-tax.py` and `exit-cost.py` for the reference sensor, the first with `--audit-rules` for auditd too; `volume.py`, what each profile writes about the same work |
| `dev/selftest.sh`, `dev/security-selftest.sh` | Host-safety and tooling-security tests (lab VM only) |
| `dev/telemetry_mutations.py`, `dev/health_mutations.py` | Fault injection: plants errors in sensor output and in the query models and requires the scorers to fail |
| `dev/query_mutations.py` | The same for the KQL files: plants errors in the health, hunting and other queries and requires their tests to fail |
| `dev/diagnostics_mutations.py` | Fault injection for the loader and the diagnostics paths: plants one bug at a time in `ye-kern.c` or the daemon, rebuilds, and requires `sensor-diagnostics.sh` to fail (lab VM only, about 40 s per bug) |
| `dev/install_selftest.sh` | The installer's logic on a host without systemd: a private mount namespace and a stand-in `systemctl`, also from a kit that another account unpacked, and against stand-ins for a systemd that cannot grant the two capabilities (lab VM only) |
| `dev/docs_check.py` | Does what the documentation shows work as shown: configurations, `setup.sh` commands, options, links, anchors |
| `dev/btf_tracepoints.py` | What a kernel's tracepoints pass, read from a copy of its `/sys/kernel/btf/vmlinux` without libbpf: the second opinion on the loader's own comparison, and the tool that builds kernels that do not exist for the diagnostics test |
| `dev/bpf_floors.py` | Which kernel each of the sensor's programs needs, read from the compiled object (the helpers it calls); fails when a program calls something newer than the sensor promises |
| `dev/syscall_tables.py` | Are the system call numbers in the loader's three tables the kernel's? Compares them with the files the kernel is built from; `--self-test` proves that it can fail |
| `dev/fuzz_score.py` | Property-based fuzzing of the log parsers (hypothesis) |
| `dev/fixture_sensor.py` | Throwaway stand-in for the sensor's process module |
| `dev/comments_only.py`, `dev/comments_only_controls.py` | Is the difference between two copies of the kit comments only? Each file is compared by a method that fits its language; the second tool shows with 48 planted changes that the first can fail (`../COMMENTING.md`) |
| `dev/bpfobj_compare.py`, `dev/binaries_compare.py` | The same question for the built binaries of two kits: do they differ in line information only? (needs Go) |
| `dev/mutations_apply.py` | Does every planted bug of the three fault-injection tools that edit sources (430 entries) still find its text? A second's check after any edit, comments included |
| `dev/rename_kit.py`, `dev/bpfobj_renamed.py` | Kit v9 is kit v8 under another name. The first applies the table of the rename and checks that a copy of the kit is that rename and nothing else; the second asks the same of the built kernel programs (`../REVIEW-V9.md`) |
| `results/v13/` | What was run again for ref-0.9.0, 2027-01-01: file operations through io_uring, Kubernetes |
| `results/v12/` | Kit v12 results, 2026-12-25: next to auditd and in its place, what each costs, and the earlier tests on the final build; its README lists every file |
| `results/v11/` | Kit v11 results, 2026-12-24: real distributions, every combination of settings, every destination, and the earlier tests on the final build; its README lists every file |
| `results/v10/` | Kit v10 results, 2026-12-24: 35 kernels, and the tests on the final build; its README lists every file |
| `results/v9/` | Kit v9 results, 2026-12-05: the proof that v9 is v8 renamed, and the tests run again on the renamed build; its README lists every file |
| `results/v8/` | Kit v8 results, 2026-11-24: the proof that v8 changed comments only, the reruns on the rebuilt binaries, and the evidence for the findings of `../REVIEW-V8.md`; its README lists every file |
| `results/v7/` | Kit v7 results for the reference sensor, 2026-11-24; its README lists every file. `results/v6/` to `results/v2/` and `results/` are earlier runs, kept for comparison. Everything up to v8 is kept as the tests wrote it and says `cmdwatchd` and `cw-kern` where this kit says `yelloweyed` and `ye-kern` |

## The kernel lab

`kernel-lab/` answers one question for a kernel nobody has a host of: do the programs load there, and are the events right? It boots the distribution's own kernel package in QEMU with an initramfs of busybox, the sensor and the test activities, and scores the events outside with the same scorer as `telemetry/run.sh`.

```bash
sudo apt-get install -y qemu-system-x86 qemu-system-arm busybox-static cpio     # Debian, Ubuntu
cd kernel-lab
python3 -I fetch.py --out ~/kernels                              # 35 kernel packages from the distributions' mirrors
python3 -I run.py --kernels ~/kernels --out ~/lab --jobs 4       # about 25 minutes; --only rhel8-4.18,arch-latest for some
python3 -I table.py ~/lab --kernels ~/kernels                    # the Markdown table; exit status 1 if a kernel failed
```

It needs no root, no KVM and no network in the guest. It says nothing about a distribution's systemd, PAM, SELinux policy or log agent, and nothing about speed: the guests are emulated. For arm64 give `--sensor-arm` (built with `sensor/build.sh aarch64`) and `--busybox-arm`. To add a kernel, add a line to the table in `fetch.py`.

## The distribution lab

`distro-lab/` asks what the kernel lab leaves out: does the kit work with a distribution's own systemd, sshd, PAM, account tools, SELinux or AppArmor? It boots the publisher's cloud image, runs `curl ... | sudo bash` in it with this working tree in the place of GitHub, does ordinary administration, logs in over ssh, restarts the host, runs the line again and uninstalls. Each act has to be in the events.

```bash
sudo apt-get install -y qemu-system-x86 qemu-system-arm qemu-efi-aarch64 qemu-utils genisoimage openssh-client sshpass
cd distro-lab
python3 -I fetch.py --out ~/images                               # 23 images, about 14 GB, checksums compared
python3 -I run.py --images ~/images --out ~/distros --jobs 3     # five to twenty minutes for a guest; --only debian12,alma9 for some
python3 -I table.py ~/distros                                    # the Markdown table; exit status 1 if something failed
```

With `--ship DIR` (a directory with Vector's archives) the line also sets up the shipper, and everything the sensor wrote has to arrive at the test. `--then "COMMAND"` runs a command in the guest instead of the test: that is how the live part of the matrix runs where every kernel program can. `--auditd` gives auditd a few rules first, puts the sensor in its place with `sensor/replace-auditd.sh`, restarts the guest, and gives the place back; it is for images that come with auditd.

## Next to auditd

```bash
sudo python3 -I auditd/compare.py --out /root/cmp /usr/share/doc/auditd/examples/rules/30-stig.rules     # lab VM only; several files are done one after the other
sudo python3 -I bench/sensorbench.py --bin ../sensor/bin --only "all modules (default)" --audit-rules auditd/as-verbose.rules
sudo python3 -I bench/volume.py --out /root/volume --audit-rules /usr/share/doc/auditd/examples/rules/30-stig.rules
```

All three load audit rules and take them out again, and do not start where rules are loaded or an auditd is running. `--audit-root DIR` and `--lib DIR` take an auditd that was unpacked and not installed.

## The configuration matrix

```bash
cd config-matrix
python3 -I matrix.py --check --mistakes                          # no root: 11,628 configurations and 125 with a mistake or close to one, about a minute
sudo python3 -I matrix.py --live                                 # lab VM only: 67 runs with every pair of 29 settings, about a minute
```

`--check` compares what `yelloweyed --check-config` says it will report with what a second reading of the documentation says it should. `--live` starts the sensor with each configuration, does one act of every kind, and compares the events, their shape and the sensor's own account of itself.

## The shipping lab

```bash
cd shipping
python3 -I lab.py --vector /path/to/vector --jobs 2              # needs docker; every destination, about half a minute each
python3 -I lab.py --vector /path/to/vector --poison              # events the destination will never take, a wrong setting, a crash
python3 -I lab.py --vector /path/to/vector --bare --only splunk  # Vector without run.sh: this has to fail
python3 -I lab.py --vector /path/to/vector --backlog 220 --only gcs  # three days of event files are waiting: memory, objects; two minutes, no docker for gcs
python3 -I guard.py                                              # run.sh and a Vector that says what the test wants; a minute, no docker
python3 -I agents.py                                             # Fluent Bit, Filebeat, the OpenTelemetry Collector, rsyslog
python3 -I receivers.py --vector /path/to/vector --pantherlog /path/to/pantherlog   # rsyslog, syslog-ng, Logstash, Graylog, Panther's schema, the SecOps parser
python3 -I consumers.py --vector /path/to/vector --events DIR    # needs duckdb and sqlglot
```

## Sandbox results (2026-11-22, kernel 6.18.44, Ubuntu 24.04.5, glibc 2.39, musl 1.2.4, lockdown=integrity)

| Observer | Seen (of 30) |
|---|---|
| strace (ground truth) | 30 |
| auditd, exit rule on execve + execveat | 30 |
| eBPF `sched_process_exec` | 30 |
| snoopy 2.5.1 via /etc/ld.so.preload | 8 |
| `dev/fixture_sensor.py` (eBPF to Defender-profile JSONL) | 30 |
| the kit's reference sensor (`../sensor`, ref-0.5.0), run on 2026-11-24: `results/v7/exec-corpus-reference-sensor.md` | 30 |
| the same sensor under its new name, run on 2026-12-05 (kernel build fc-v1252): `results/v9/exec-corpus-reference-sensor.md` | 30 |
| the same sensor, ref-0.6.0, run on 2026-12-24 with strace as the only other observer: `results/v10/exec-corpus-reference-sensor.md` | 30 |

What the new rows show: for T24 auditd's `exe` is the interpreter (`/usr/bin/dash`) while
`sched_process_exec` reports the script; for T26 `sched_process_exec`, the syscall hook and the
fixture sensor all report the relative path `mark-T26` while auditd resolves it. A sensor must
take `ExecPath` from the kernel's file object, not from the exec argument; `validate_events.py`
now warns on relative paths. T17 depends on the Python build (see `results/v2`).
