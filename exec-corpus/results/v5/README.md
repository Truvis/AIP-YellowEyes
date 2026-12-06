# Results, kit v5 (2026-11-23)

Sandbox: kernel 6.18.44, x86_64, 2 vCPUs, Ubuntu 24.04.5, reference sensor ref-0.3.0 (cw-kern 0.2.0). Quoted in `REVIEW-V5.md`.

| File | Produced by | Result |
|---|---|---|
| `telemetry-default.md` | `telemetry/run.sh` | 4,168 expectations from 35 activities, 0 fail |
| `telemetry-verify-entry.md` | `SENSOR_ARGS=--verify-entry telemetry/run.sh` | 0 fail |
| `telemetry-nonroot.md` | `SENSOR_USER=cmdwatch telemetry/run.sh` | 0 fail |
| `telemetry-snapshot-lite.md` | `SENSOR_ARGS="--kern-args --snapshot-lite" telemetry/run.sh` | 0 fail |
| `stress.md` | `telemetry/stress.sh` | 27 of 27 |
| `swarm-rate-limited-query.txt` | the model of `sensor-rate-limited.kql` over the swarm run of `stress.sh` | 40 rows, one per process |
| `syslog-outage.md` | `telemetry/outage.sh` (new in v5) | 53 of 53, eleven scenarios |
| `outage-before-fixes.txt` | the same test against the v4 daemon, and the UDP scenario before its fix | what the fixes changed |
| `health-queries.md` | `telemetry/health.sh` | 48 checks: 45 pass, 2 blind by design, 1 informational |
| `sensor-hardening.md` | `sensor-security/sensor-hardening.sh` | 15 of 15 |
| `sensor-lifecycle.md` | `SEED=47 sensor-security/sensor-lifecycle.sh` (new in v5) | 5 of 5: 40 start and stop rounds, 60 s soak |
| `sensor-lifecycle-seed23.txt` | `SEED=23 sensor-security/sensor-lifecycle.sh` | 5 of 5, on an earlier build of this pass |
| `sensor-lifecycle-soak300.txt` | `SEED=11 ROUNDS=6 SOAK=300 sensor-security/sensor-lifecycle.sh` | 5 of 5, on an earlier build of this pass |
| `unplanned-soak.txt` | a sensor left running by mistake for 37 minutes while other tests ran | no loss, no growth, clean stop; earlier build of this pass |
| `exec-corpus-reference-sensor.md` | `harness.sh` with `SENSOR_GLOB` pointing at the reference sensor's files | 30 of 30 |
| `fault-injection.txt` | `sensor/tools/mutation_check.py`, `dev/telemetry_mutations.py`, `dev/health_mutations.py` | 52 of 52, 22 of 22, 26 of 26 |
| `fuzz.txt` | `go test -fuzz`, four targets, 45 s each | 2,646,558 executions, 0 failures |
| `sanitizers.txt` | race-detector build of the daemon and ASan + UBSan build of the loader through the acceptance, outage and stress tests; `gcc -fanalyzer`; `clang --analyze` | 0 reports, 0 findings |
| `bench-daemon.txt` | `go test -bench` in `sensor/daemon` | event path 1.23 to 1.31 µs per record, as in v4 |
| `kit-selftests.txt` | `dev/selftest.sh`, `dev/security-selftest.sh`, `sentinel/tools/selftest_kit.py` | 37, 29 and 30 passed, 0 failed |

The race rows in the telemetry files (RACE LOST, KNOWN PHANTOM) differ between runs because they are races.

Unless a file says otherwise in its first lines, it comes from the binaries shipped in `sensor/bin` (checksums in `sensor/bin/SHA256SUMS`). The benchmarks of the whole sensor were not rerun: they are in `../v4`, and the loader and kernel programs they measured are byte-identical in v5.
