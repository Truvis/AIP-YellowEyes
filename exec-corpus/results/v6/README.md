# Results, kit v6 (2026-11-23)

Sandbox: kernel 6.18.44, x86_64, 2 vCPUs, Ubuntu 24.04.5, no systemd, reference sensor ref-0.4.0 (cw-kern 0.3.0). Quoted in `REVIEW-V6.md`.

| File | Produced by | Result |
|---|---|---|
| `telemetry-default.md` | `telemetry/run.sh` | 4,168 expectations from 35 activities, 0 fail, 19 whole-run checks |
| `telemetry-verify-entry.md` | `SENSOR_ARGS=--verify-entry telemetry/run.sh` | 0 fail |
| `telemetry-nonroot.md` | `SENSOR_USER=cmdwatch telemetry/run.sh` | 0 fail |
| `telemetry-snapshot-lite.md` | `SENSOR_ARGS="--kern-args --snapshot-lite" telemetry/run.sh` | 0 fail |
| `telemetry-debug.md` | `SENSOR_ARGS=--debug telemetry/run.sh` (new in v6) | 0 fail; no secret marker in the sensor's own log at debug level |
| `telemetry-no-syscalls.md` | `SENSOR_ARGS="--kern-args --test-fail=cw_sys_exit" telemetry/run.sh` (new in v6) | 0 fail; 3,885 expectations declared missing by the sensor and absent |
| `telemetry-no-tcp.md` | the same with `cw_tcp_state` | 0 fail; 10 declared missing and absent; accepted connections still arrive |
| `telemetry-process-only.md` | the same with both | 0 fail; 3,895 declared missing and absent |
| `telemetry-no-enter.md` | `--verify-entry` with `cw_sys_enter` forced out | 0 fail; the sensor runs without entry verification and says so |
| `diagnostics.md` | `sensor-security/sensor-diagnostics.sh` (new in v6) | 50 of 50 |
| `stderr-before-fix.txt` | the v5 daemon with a closed and with a stalled stderr | ended by SIGPIPE; stopped before it started the loader |
| `signals-before-fix.txt` | the v5 binaries through the signal rows of the diagnostics test | USR1, USR2 and HUP end the loader |
| `kit-owner-before-fix.txt` | the first build of v6 through the rows added for finding 8 (a kit unpacked by a normal user) | 5 of 7 fail: doctor and installer refuse the kit, and the advice points in a circle |
| `fd-limits.txt` | the sensor started with 6 to 32 file descriptors | starts with 28, fails with 27, names the cause at every limit below |
| `install-selftest.md` | `dev/install_selftest.sh` (new in v6): `install.sh` in a private mount namespace with a stand-in `systemctl` | 17 of 17 |
| `core-audit.md` | `cw-kern --check-btf` against the BTF of 12 other kernels and a control | 0 unresolved lookups from 5.8 to 7.0; what would run on each |
| `stress.md` | `telemetry/stress.sh` | 27 of 27 |
| `syslog-outage.md` | `telemetry/outage.sh` | 53 checks: 53 pass, 0 fail |
| `health-queries.md` | `telemetry/health.sh`, now with a degraded sensor and one that cannot start | 52 checks: 49 pass, 0 fail, 2 blind by design, 1 informational |
| `sensor-hardening.md` | `sensor-security/sensor-hardening.sh` | 15 of 15 |
| `sensor-lifecycle.md` | `SEED=47 sensor-security/sensor-lifecycle.sh`, now with HUP to the loader and the diagnostic signals | 5 checks: 5 pass, 0 fail |
| `exec-corpus-reference-sensor.md` | `harness.sh` with `SENSOR_GLOB` pointing at the reference sensor's files | 30 of 30 |
| `fault-injection.txt` | `sensor/tools/mutation_check.py`, `dev/diagnostics_mutations.py`, `dev/health_mutations.py`, `dev/telemetry_mutations.py` | 94 of 94, 41 of 41, 31 of 31, 25 of 25 |
| `fuzz.txt` | `go test -fuzz`, 8 targets, 40 s each | 5,964,542 executions, 0 failures |
| `sanitizers.txt` | race-detector build of the daemon and ASan + UBSan build of the loader through the acceptance, outage, stress and diagnostics tests; `gcc -fanalyzer`; `clang --analyze` | 0 reports, 0 findings |
| `bench-daemon.txt` | `go test -bench` in `sensor/daemon` | 1.30 to 1.33 µs per record on the event path, 7 allocations (v5: 1.23 to 1.31 µs) |
| `kit-selftests.txt` | `dev/selftest.sh`, `dev/security-selftest.sh`, `sentinel/tools/selftest_kit.py`, `kqlcheck` | 37 passed, 0 failed; 29 passed, 0 failed; 30 passed, 0 failed; all KQL parses and type-checks against the kit schema |

The race rows in the telemetry files (RACE LOST, KNOWN PHANTOM) differ between runs because they are races.

Unless a file says otherwise in its first lines, it comes from the binaries shipped in `sensor/bin` (checksums in `sensor/bin/SHA256SUMS`). Everything here was run again after the last change to the daemon (finding 8), the fuzz run included. The benchmarks of the whole sensor were not rerun: they are in `../v4`, and the kernel programs they measured are byte-identical.
