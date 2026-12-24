# Results, kit v11 (2026-12-24)

What the tests printed for [`../../../REVIEW-V11.md`](../../../REVIEW-V11.md). It comes from the binaries in `sensor/bin` and `sensor/bin/aarch64` (`SHA256SUMS`): `yelloweyed` ref-0.7.0, `ye-kern` 0.5.0.

Sandbox: x86_64, 4 vCPUs, Ubuntu 24.04, kernel `6.18.44-fc-v5705`. That kernel is built for a virtual machine monitor, without kprobes, and refuses the two UDP programs and the one for audit messages. The sensor runs degraded there and says so; the tests that are about something else switch UDP events off. UDP flows, DNS queries and audit messages were tested in the kernel lab and the distribution lab.

| File | Produced by | Result |
|---|---|---|
| `distributions.md` | `distro-lab/run.py --ship`, `distro-lab/table.py` | @@DISTRO-RESULT@@ |
| `kernel-lab.md` | `kernel-lab/run.py`, `kernel-lab/table.py` | 35 kernels from 3.10 to 7.3, 29 on x86_64 and 6 on arm64, with auditing on and with auditing off: no failure; 29 run every program, 6 the fallback |
| `shipping.md` | `shipping/lab.py`, also with `--poison` and `--bare`; `shipping/guard.py`, also with `--faults` | 54 of 54 (15 destinations in 18 set-ups; Defender format and ECS with Vector 0.60.0, Defender format with 0.64.0), four of them in a second run; refused events 14 of 14, two of them in a second run; without `run.sh` events are lost, as they have to be; `guard.py` 14 of 14 |
| `agents.md` | `shipping/agents.py` | Fluent Bit, Filebeat, the OpenTelemetry Collector and rsyslog with the kit's files: every event arrives, in both forms |
| `consumers.md` | `shipping/consumers.py` | 11 of 11: the SQL for DuckDB over what the shipper wrote, and Athena's statement through a parser |
| `config-matrix.md` | `config-matrix/matrix.py --check --mistakes --live` | 9,486 configurations, 104 mistakes, 66 live runs in the sandbox and again on Ubuntu 24.04's own kernel, where every program runs: 0 wrong |
| `oneline.md` | `sensor-security/oneline.sh` | @@ONELINE@@ |
| `docker.md` | `telemetry/docker.py` | 12 of 12 |
| `docs-check.txt` | `dev/docs_check.py` | @@DOCS-CHECK@@ |
| `telemetry-default.md` | `telemetry/run.sh` | @@TEL@@ |
| `telemetry-verify-entry.md` | `SENSOR_ARGS=--verify-entry telemetry/run.sh` | 0 fail |
| `telemetry-nonroot.md` | `SENSOR_USER=yelloweye telemetry/run.sh` | 0 fail |
| `stress.md` | `telemetry/stress.sh` | @@STRESS@@ |
| `syslog-outage.md` | `telemetry/outage.sh` | @@OUTAGE@@ |
| `receivers.md` | `telemetry/receivers.sh` | @@RECEIVERS@@ |
| `health-queries.md` | `telemetry/health.sh` | @@HEALTH@@ |
| `diagnostics.md` | `sensor-security/sensor-diagnostics.sh` | @@DIAG@@ |
| `sensor-hardening.md` | `sensor-security/sensor-hardening.sh` | @@HARD@@ |
| `sensor-lifecycle.md` | `sensor-security/sensor-lifecycle.sh` | @@LIFE@@ |
| `sensor-systemd.md` | `sensor-security/sensor-systemd.sh`, systemd 255 in namespaces | @@SYSTEMD@@ |
| `install-selftest.md` | `dev/install_selftest.sh` | @@INSTALL@@ |
| `fault-injection.txt` | `sensor/tools/mutation_check.py`, `shipping/guard.py --faults`, `dev/mutations_apply.py`, and the control of the kernel lab | @@FAULTS@@ |
| `kit-selftests.txt` | `go vet`, `go test`, `go test -race`, the fuzzers, `ye-kern --self-test`, `dev/syscall_tables.py`, `dev/bpf_floors.py`, `sentinel/tools/selftest_kit.py` | all pass |

## Not run for v11

- `bench/`: the costs in the documents are v10's and older. The one new program runs when a program sends an audit message, which is a few times per logon.
- `harness.sh` (30 of 30 with v10): the hooks for programs are the same.
- Most of the planted bugs for the loader (`dev/diagnostics_mutations.py`), the telemetry scorer and the health queries (`dev/telemetry_mutations.py`, `dev/health_mutations.py`): v10 ran them; that all entries still apply was checked (`dev/mutations_apply.py`).
- `sensor-security/run.sh`, `uring-check.sh` and the bpftrace observers of `harness.sh`: there is no bpftrace on this machine. They test designs and other observers, not the sensor.
- `receivers.sh` with syslog-ng: only rsyslog is installed (v9 ran it).
- Anything against a vendor's cloud. [`shipping/README.md`](../../../shipping/README.md#what-was-tested-and-against-what) says what stood in for what.
