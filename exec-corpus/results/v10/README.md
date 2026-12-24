# Results, kit v10 (2026-12-24)

What the tests printed for `../../../REVIEW-V10.md`. Unless a file says otherwise, it comes from the binaries in `sensor/bin` and `sensor/bin/aarch64` (`SHA256SUMS`): `yelloweyed` ref-0.6.0, `ye-kern` 0.4.0.

The exceptions: the kernel lab, `bench.md` and `exec-corpus-reference-sensor.md` ran with a `yelloweyed` of the same sources that still had the stamp Go adds in a git checkout. `build.sh` leaves the stamp out now (`-buildvcs=false`), so that a rebuild gives the same file. Five of the lab's kernels (CentOS 7, RHEL 8.10, Debian 12, Ubuntu 24.04 on both architectures) were run again with the final file, with the same result. `ye-kern` and the kernel programs are the same files throughout.

Sandbox: x86_64, 4 vCPUs, Ubuntu 24.04, kernel `6.18.44-fc-v5705`. That kernel is built for a virtual machine monitor, without kprobes, and refuses the two UDP programs. The sensor runs degraded there and says so; the tests that are about something else switch UDP events off. UDP flows and DNS queries were tested in the kernel lab.

| File | Produced by | Result |
|---|---|---|
| `kernel-lab.md` | `kernel-lab/run.py`, `kernel-lab/table.py` | 35 kernels from 3.10 to 7.3, 29 on x86_64 and 6 on arm64: no failure; 29 run every program, 6 the fallback |
| `telemetry-default.md` | `telemetry/run.sh` | 4,237 expectations from 51 activities, 0 fail |
| `telemetry-verify-entry.md` | `SENSOR_ARGS=--verify-entry telemetry/run.sh` | 0 fail |
| `telemetry-nonroot.md` | `SENSOR_USER=yelloweye telemetry/run.sh` | 0 fail |
| `stress.md` | `telemetry/stress.sh` | 27 of 27 |
| `syslog-outage.md` | `telemetry/outage.sh` | 53 of 53 |
| `receivers.md` | `telemetry/receivers.sh` | 50 of 50 with rsyslog 8.2312 |
| `health-queries.md` | `telemetry/health.sh` | 57 checks: 54 pass, 0 fail, 2 blind by design, 1 informational |
| `diagnostics.md` | `sensor-security/sensor-diagnostics.sh` | 68 of 68 |
| `sensor-hardening.md` | `sensor-security/sensor-hardening.sh` | 17 of 17 |
| `sensor-lifecycle.md` | `sensor-security/sensor-lifecycle.sh` | 5 of 5 |
| `sensor-systemd.md` | `sensor-security/sensor-systemd.sh`, systemd 255 in namespaces | 46 of 46 |
| `install-selftest.md` | `dev/install_selftest.sh` | 24 of 24 |
| `exec-corpus-reference-sensor.md` | `harness.sh` with `SENSOR_GLOB` | 30 of 30, against strace (2026-12-24) |
| `bench.md` | `bench/exit-cost.py v9=... v10=...` | the time of the system call program for one call, v9 against v10. Also the time a start takes, taken by hand. The daemon's figures are `go test -bench Pipeline` in `sensor/daemon` |
| `fault-injection.txt` | `sensor/tools/mutation_check.py`, `dev/diagnostics_mutations.py` for the cases named in it, `dev/health_mutations.py`, `dev/telemetry_mutations.py`, `dev/mutations_apply.py` | daemon 170 of 170; loader and diagnostics 12 of 12 tried, of 63; telemetry scorer 28 of 28 and its control; health queries 35 of 35; all 268 entries still apply |
| `kit-selftests.txt` | `go vet`, `go test`, `go test -race`, the fuzzers, `ye-kern --self-test`, `dev/syscall_tables.py`, `dev/bpf_floors.py`, `dev/btf_tracepoints.py`, `sentinel/tools/selftest_kit.py` | all pass |

## Not run for v10

- `sensor-security/run.sh`, `uring-check.sh` and the bpftrace observers of `harness.sh`: there is no bpftrace on this machine. They test designs and other observers, not the sensor.
- `receivers.sh` with syslog-ng: only rsyslog is installed. With the default format the messages are built and sent as in v9, where syslog-ng passed; the other formats were not tried with it.
- Most of the planted bugs for the loader (`dev/diagnostics_mutations.py`): each takes a build and a run of the diagnostics test, about a minute and a half. `fault-injection.txt` names the ones that were run.
- The telemetry test in its other configurations with programs forced out. The lab's kernels that lack programs stand in for them.
