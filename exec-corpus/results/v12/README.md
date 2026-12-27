# Results, kit v12 (2026-12-25)

What the tests printed for [`../../../REVIEW-V12.md`](../../../REVIEW-V12.md). It comes from the binaries in `sensor/bin` and `sensor/bin/aarch64` (`SHA256SUMS`): `yelloweyed` ref-0.8.0, `ye-kern` 0.6.0. Three files are a few hours older, `volume.md`, `cost.md` and `auditd-compare.md`: the daemon of that build differs from this one only in that the redaction took a `;` right behind a secret in a script away with the secret.

Sandbox: x86_64, 4 vCPUs, Ubuntu 24.04, kernel `6.18.44-fc-v5705`. That kernel is built for a virtual machine monitor, without kprobes and without modules, and refuses the two UDP programs and the one for audit messages. The sensor runs degraded there and says so; the tests that are about something else switch UDP events off. UDP flows, DNS queries and audit messages were tested in the kernel lab and the distribution lab.

| File | Produced by | Result |
|---|---|---|
| `replacing-auditd.md` | `distro-lab/run.py --auditd` | 11 of 11 images, 575 checks, 0 wrong |
| `auditd-compare.md` | `auditd/compare.py` | 9 sets of rules, 146 rules, 70 acts each: 114 keys on both sides, 9 only auditd has, all with a reason that is known |
| `volume.md` | `bench/volume.py` | How much each profile writes about the same work, and auditd with the STIG rules |
| `cost.md` | `bench/sensorbench.py`, also with `--audit-rules`; the benchmarks of the daemon | What a system call, a start of a program and an event cost: with nothing, with auditd, with v11 and with v12 |
| `distributions.md` | `distro-lab/run.py --ship`, `distro-lab/table.py` | 23 of 23 images (21 releases, two of them also on arm64), 946 checks, 0 wrong |
| `kernel-lab.md` | `kernel-lab/run.py`, `kernel-lab/table.py` | 35 of 35 without a failure: 29 run every program, 6 the fallback |
| `shipping.md` | `shipping/lab.py`, also with `--poison`, `--backlog` and `--bare`; `shipping/guard.py`, also with `--faults` | 60 of 60: 15 destinations in 20 set-ups, in both formats, with two versions of Vector; every event arrived. 14 of 14: held up for the time that is set, then passed over with what shared a request with it, and the rest arrives. `guard.py`: 24 of 24, and 36 of 36 planted bugs caught |
| `agents.md` | `shipping/agents.py` | 4 of 4 agents in both formats: every event arrived |
| `siem-receivers.md` | `shipping/receivers.py`, two days later than the rest | 5 of 5 configurations for the receiving end, run by the program they are for: every event arrived as it was sent. The parser for Google SecOps only by a reading of Google's documentation |
| `consumers.md` | `shipping/consumers.py` | 11 of 11 |
| `config-matrix.md` | `config-matrix/matrix.py --check --mistakes --live` | 11,628 configurations checked, 125 mistakes tried, 67 live runs that cover every pair of 29 settings, here and on Ubuntu 24.04: 0 wrong |
| `oneline.md` | `sensor-security/oneline.sh` | 59 of 59 |
| `docker.md` | `telemetry/docker.py` | 12 of 12: seen from the host, and the sensor in a container on Debian and Alpine |
| `docs-check.txt` | `dev/docs_check.py` | 839 checks (472 links, 190 options, 93 shell blocks, 49 shipper settings, 15 configurations, 20 documents for leftovers): 0 wrong |
| `exec-corpus.md` | `harness.sh` with `SENSOR_GLOB` | 30 of 30, against strace and an eBPF observer at the same time |
| `telemetry-default.md` | `telemetry/run.sh` | 4,335 expectations, 0 fail |
| `telemetry-verify-entry.md` | `SENSOR_ARGS=--verify-entry telemetry/run.sh` | 4,335 expectations, 0 fail |
| `telemetry-nonroot.md` | `SENSOR_USER=yelloweye telemetry/run.sh` | 4,335 expectations, 0 fail |
| `stress.md` | `telemetry/stress.sh` | 27 of 27 |
| `syslog-outage.md` | `telemetry/outage.sh` | 53 checks: 53 pass, 0 fail |
| `receivers.md` | `telemetry/receivers.sh` | 97 checks: 97 pass, 0 fail; 11 rows of information, with rsyslog and syslog-ng |
| `health-queries.md` | `telemetry/health.sh` | 63 checks: 60 pass, 0 fail, 2 blind by design, 1 informational |
| `diagnostics.md` | `sensor-security/sensor-diagnostics.sh` | 68 of 68 |
| `sensor-hardening.md` | `sensor-security/sensor-hardening.sh` | 18 of 18 |
| `sensor-lifecycle.md` | `sensor-security/sensor-lifecycle.sh` | 5 checks: 5 pass, 0 fail |
| `sensor-systemd.md` | `sensor-security/sensor-systemd.sh`, systemd 255 in namespaces | 46 of 46 |
| `install-selftest.md` | `dev/install_selftest.sh` | 50 of 50 |
| `fault-injection.txt` | the tools that plant bugs, see the file | 283 of 283 caught (daemon), 63 of 63 (loader and diagnostics) |
| `kit-selftests.txt` | `go vet`, `go test`, `go test -race`, the fuzzers, `ye-kern --self-test`, the Sentinel side | all pass; No failure in 6.5 million executions |
| `program-floors.md` | `dev/bpf_floors.py` | every program calls only what the kernel it is promised on has |

## Not run for v12

- Anything against a vendor's cloud. [`shipping/README.md`](../../../shipping/README.md#what-was-tested-and-against-what) says what stood in for what.
- The Kusto emulator: it asks for the acceptance of a licence. The queries were run by the kit's own interpreter over the syntax tree of Microsoft's parser.
- One change to the kernel programs has no test that shows it at work: tracing by a program of the x32 ABI (no kernel here has it).
- The installer beside Defender for Endpoint, on Kubernetes, and on hardware.

