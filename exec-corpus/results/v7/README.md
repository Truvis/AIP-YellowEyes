# Results, kit v7 (2026-11-24)

Sandbox: kernel 6.18.44, x86_64, 2 vCPUs, Ubuntu 24.04.5, no systemd as the service manager (the systemd test starts its own, 255), reference sensor ref-0.5.0 (cw-kern 0.3.2). Quoted in `REVIEW-V7.md`.

| File | Produced by | Result |
|---|---|---|
| `telemetry-default.md` | `telemetry/run.sh` | 4,168 expectations from 35 activities, 0 fail, 19 whole-run checks |
| `telemetry-verify-entry.md` | `SENSOR_ARGS=--verify-entry telemetry/run.sh` | 0 fail |
| `telemetry-nonroot.md` | `SENSOR_USER=cmdwatch telemetry/run.sh` | 0 fail |
| `telemetry-snapshot-lite.md` | `SENSOR_ARGS="--kern-args --snapshot-lite" telemetry/run.sh` | 0 fail |
| `telemetry-debug.md` | `SENSOR_ARGS=--debug telemetry/run.sh` | 0 fail |
| `telemetry-no-syscalls.md` | `SENSOR_ARGS="--kern-args --test-fail=cw_sys_exit" telemetry/run.sh` | 0 fail; 3,885 expectations declared missing by the sensor and absent |
| `telemetry-no-tcp.md` | the same with `cw_tcp_state` | 0 fail; 10 declared missing and absent |
| `telemetry-process-only.md` | the same with both | 0 fail; 3,895 declared missing and absent |
| `telemetry-no-enter.md` | `--verify-entry` with `cw_sys_enter` forced out | 0 fail |
| `diagnostics.md` | `sensor-security/sensor-diagnostics.sh`, now with a PID namespace of its own, system-call filters, tracepoint arguments | 68 of 68 |
| `sensor-systemd.md` | `sensor-security/sensor-systemd.sh` (new in v7): the unit and the installer under a systemd 255 the test starts in namespaces of its own | 46 of 46 |
| `sensor-systemd-queue-of-10.md` | the syslog rows of that test before its guest had the datagram queue of a real host | a burst lost 13,055 of 60,083 on the way to rsyslog; a quiet run lost 10 of 56 events once in about eight runs |
| `restart-rule-before-fix.md` | kit v6 as delivered under that systemd, the daemon frozen (finding 1) | aborted by the watchdog, exit status 2, not started again |
| `syscall-filter-before-fix.md` | the v6 binaries with faccessat2 answered by EPERM (finding 2) | exit 11, "the kernel has no BTF" |
| `pid-namespace-before-fix.md` | the v6 binaries in a PID namespace of their own (finding 3) | doctor and self-check fail; a host process gets a namespace process's name |
| `memory-before-fix.md` | the v6 binaries through the memory rows of the hardening test (finding 5) | memory readable by the sensor's account; core files with the secret |
| `receivers.md` | `telemetry/receivers.sh` (new in v7) with rsyslog 8.2312.0 | 50 pass, 0 fail, 6 rows of information |
| `receivers-syslog-ng.md` | the same with syslog-ng 4.3.1 | 45 pass, 0 fail, 6 rows of information |
| `receivers-syslog-ng-before-fix.md` | the same with the header kit v6 sends to network targets (finding 4) | 10 rows fail: every message filed under the program name `1` |
| `systemd-versions.md` | systemd's sources at eight release tags and two Ubuntu packages | what each release makes of the unit |
| `core-audit.md` | `cw-kern --check-btf` against the BTF of 44 Ubuntu kernel packages, two controls and the test VM | 44 ready (35 full snapshot, 9 short), 0 unresolved lookups |
| `tracepoints.md` | `dev/btf_tracepoints.py --table` over the same files | every kernel passes what the programs read |
| `program-floors.md` | `dev/bpf_floors.py --table`: the helpers each program calls and the kernel that needs | every program within the kernel it is promised for |
| `diagnostics-v6-binaries.md` | the v6 binaries through this kit's whole diagnostics test | 15 rows fail |
| `install-selftest.md` | `dev/install_selftest.sh`: `install.sh` in a private mount namespace with stand-ins | 21 of 21 |
| `stress.md` | `telemetry/stress.sh` | 27 of 27 |
| `syslog-outage.md` | `telemetry/outage.sh` | 53 checks: 53 pass, 0 fail |
| `health-queries.md` | `telemetry/health.sh`, now with a sensor in a PID namespace of its own and one whose log is broken | 57 checks: 54 pass, 0 fail, 2 blind by design, 1 informational |
| `sensor-hardening.md` | `sensor-security/sensor-hardening.sh`, now with the memory rows | 17 of 17 |
| `sensor-lifecycle.md` | `SEED=47 sensor-security/sensor-lifecycle.sh` | 5 checks: 5 pass, 0 fail |
| `exec-corpus-reference-sensor.md` | `harness.sh` with `SENSOR_GLOB` pointing at the reference sensor's files | 30 of 30 |
| `fault-injection.txt` | `sensor/tools/mutation_check.py`, `dev/diagnostics_mutations.py`, `dev/health_mutations.py`, `dev/telemetry_mutations.py` | 132 of 132, 63 of 63, 35 of 35, 25 of 25 |
| `fuzz.txt` | `go test -fuzz`, 8 targets, 40 s each | 3,480,601 executions, 0 failures |
| `sanitizers.txt` | race-detector build of the daemon and ASan + UBSan build of the loader through the acceptance, outage, stress and diagnostics tests; `gcc -fanalyzer`; `clang --analyze` | 0 reports, 0 findings |
| `bench-daemon.txt` | `go test -bench` in `sensor/daemon`, and v6's daemon back to back with this one | 1.44 to 1.55 µs per record on the event path, 7 allocations; back to back v6 1.63 to 1.70 µs, v7 1.49 to 1.59 µs |
| `kit-selftests.txt` | `dev/selftest.sh`, `dev/security-selftest.sh`, `sentinel/tools/selftest_kit.py`, `kqlcheck`, `dev/bpf_floors.py --self-test` | 37 passed, 0 failed; 30 passed, 0 failed; 30 passed, 0 failed; all KQL parses and type-checks against the kit schema; self-test: 5 of 5 checks passed |

The race rows in the telemetry files (RACE LOST, KNOWN PHANTOM) differ between runs because they are races.

Unless a file says otherwise in its first lines, it comes from the binaries shipped in `sensor/bin` (checksums in `sensor/bin/SHA256SUMS`). The files named "before-fix" and "v6-binaries" come from the binaries of kit v6, and the two with "queue-of-10" and "syslog-ng-before-fix" from earlier runs of this pass, as their first lines say. The benchmarks of the whole sensor were not rerun: they are in `../v4`, and the kernel programs they measured are byte-identical.
