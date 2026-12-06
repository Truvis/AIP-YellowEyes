# Results, kit v4 (2026-11-22)

Sandbox: kernel 6.18.44, x86_64, 2 vCPUs, Ubuntu 24.04.5, reference sensor ref-0.2.0. Quoted in `REVIEW-V4.md`.

| File | Produced by | Result |
|---|---|---|
| `telemetry-default.md`, `.json` | `telemetry/run.sh` | 4,154 expectations, 0 fail |
| `telemetry-verify-entry.md`, `.json` | `SENSOR_ARGS=--verify-entry telemetry/run.sh` | 0 fail |
| `telemetry-nonroot.md` | `SENSOR_USER=cmdwatch telemetry/run.sh` | 0 fail |
| `telemetry-snapshot-lite.md` | `SENSOR_ARGS="--kern-args --snapshot-lite" telemetry/run.sh` | 0 fail |
| `stress.md` | `telemetry/stress.sh` | 20 of 20 |
| `health-queries.md` | `telemetry/health.sh` | 48 checks: 45 pass, 2 blind by design, 1 informational |
| `sensor-hardening.md` | `sensor-security/sensor-hardening.sh` | 15 of 15 |
| `fault-injection.txt` | `sensor/tools/mutation_check.py`, `dev/telemetry_mutations.py`, `dev/health_mutations.py` | 37 of 37, 22 of 22, 26 of 26 |
| `fuzz.txt` | `go test -fuzz`, four targets | 2,471,209 executions, 0 failures |
| `kit-selftests.txt` | `dev/selftest.sh`, `dev/security-selftest.sh`, `sentinel/tools/selftest_kit.py` | 37, 29 and 30 passed, 0 failed |
| `bench-sensor-run1.md`, `-run2.md` | `bench/sensorbench.py --rounds 3 --progstat` | two runs; the VM is noisy, compare the runs before quoting a number |
| `bench-syscall-tax-run1.md`, `-run2.md` | `bench/syscall-tax.py --passes 13` | two runs |

The race rows in the telemetry files (RACE LOST, KNOWN PHANTOM) differ between runs because they are races.

The telemetry, stress, health and hardening files come from the binaries shipped in `sensor/bin` (checksums in `sensor/bin/SHA256SUMS`). The two benchmark pairs were measured on an earlier build of the same source whose programs disassemble identically.
