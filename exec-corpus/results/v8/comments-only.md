# Kit v7 against kit v8, file by file

Produced by `python3 -I exec-corpus/dev/comments_only.py KIT-V7 KIT-V8 --markdown FILE` on the finished kit; exit status 0. `COMMENTING.md` says how each language is compared.

125 files differ in comments only. 11 differ as expected: the three binaries, their checksum list and build note and the header generated from the kernel programs, which a rebuild has to change, and five documents brought up to date. 37 are new: `COMMENTING.md`, `REVIEW-V8.md`, five tools in `exec-corpus/dev` and the 30 files of this directory. 161 are identical and not listed. No file was removed, and none is changed in any other way.

"Comment lines" counts whole lines that are comments; a comment behind code on the same line is not counted. In the 125 files together: 1,948 before, 5,254 after.

| File | Result | Method or reason | Comment lines before | after |
|---|---|---|---|---|
| `COMMENTING.md` | new |  |  | 7 |
| `DEPLOY-AND-TEST.md` | expected | document |  |  |
| `README.md` | expected | document |  |  |
| `REVIEW-V8.md` | new |  |  | 16 |
| `exec-corpus/README.md` | expected | document |  |  |
| `exec-corpus/argv.bt` | comments only | bpftrace | 4 | 7 |
| `exec-corpus/bench/bench.py` | comments only | Python | 2 | 48 |
| `exec-corpus/bench/bpf_count.bt` | comments only | bpftrace | 1 | 3 |
| `exec-corpus/bench/bpf_printf.bt` | comments only | bpftrace | 1 | 3 |
| `exec-corpus/bench/execstorm.c` | comments only | C | 4 | 11 |
| `exec-corpus/bench/loss-check.sh` | comments only | shell | 6 | 15 |
| `exec-corpus/bench/openstorm.c` | comments only | C | 2 | 3 |
| `exec-corpus/bench/progstat.c` | comments only | C | 4 | 8 |
| `exec-corpus/bench/sensorbench.py` | comments only | Python | 1 | 29 |
| `exec-corpus/bench/sysbench.c` | comments only | C | 10 | 17 |
| `exec-corpus/bench/syscall-tax.py` | comments only | Python | 1 | 13 |
| `exec-corpus/build.sh` | comments only | shell | 13 | 17 |
| `exec-corpus/dev/binaries_compare.py` | new |  |  | 176 |
| `exec-corpus/dev/bpf_floors.py` | comments only | Python | 6 | 31 |
| `exec-corpus/dev/bpfobj_compare.py` | new |  |  | 70 |
| `exec-corpus/dev/btf_tracepoints.py` | comments only | Python | 3 | 25 |
| `exec-corpus/dev/comments_only.py` | new |  |  | 139 |
| `exec-corpus/dev/comments_only_controls.py` | new |  |  | 33 |
| `exec-corpus/dev/diagnostics_mutations.py` | comments only | Python | 8 | 25 |
| `exec-corpus/dev/fixture_sensor.py` | comments only | Python | 4 | 16 |
| `exec-corpus/dev/fuzz_score.py` | comments only | Python | 2 | 19 |
| `exec-corpus/dev/health_mutations.py` | comments only | Python | 1 | 8 |
| `exec-corpus/dev/install_selftest.sh` | comments only | shell | 35 | 54 |
| `exec-corpus/dev/mutations_apply.py` | new |  |  | 11 |
| `exec-corpus/dev/security-selftest.sh` | comments only | shell | 17 | 26 |
| `exec-corpus/dev/selftest.sh` | comments only | shell | 18 | 35 |
| `exec-corpus/dev/telemetry_mutations.py` | comments only | Python | 1 | 16 |
| `exec-corpus/harness.sh` | comments only | shell | 38 | 53 |
| `exec-corpus/lib/xcbase.sh` | comments only | shell | 32 | 41 |
| `exec-corpus/results/v8/README.md` | new |  |  | 5 |
| `exec-corpus/results/v8/bench-smoke.txt` | new |  |  | 3 |
| `exec-corpus/results/v8/binaries-control.txt` | new |  |  |  |
| `exec-corpus/results/v8/binaries-selftest.txt` | new |  |  |  |
| `exec-corpus/results/v8/binaries-v7-v8.txt` | new |  |  |  |
| `exec-corpus/results/v8/build.txt` | new |  |  |  |
| `exec-corpus/results/v8/comments-only-controls.txt` | new |  |  |  |
| `exec-corpus/results/v8/comments-only.md` | new |  |  |  |
| `exec-corpus/results/v8/diagnostics.md` | new |  |  | 1 |
| `exec-corpus/results/v8/empty-hostname.txt` | new |  |  | 5 |
| `exec-corpus/results/v8/exec-corpus-reference-sensor.md` | new |  |  |  |
| `exec-corpus/results/v8/fault-injection.txt` | new |  |  |  |
| `exec-corpus/results/v8/health-queries.md` | new |  |  | 1 |
| `exec-corpus/results/v8/install-selftest.md` | new |  |  | 1 |
| `exec-corpus/results/v8/kernel-builds.txt` | new |  |  |  |
| `exec-corpus/results/v8/kit-selftests.txt` | new |  |  |  |
| `exec-corpus/results/v8/program-floors.md` | new |  |  |  |
| `exec-corpus/results/v8/receivers.md` | new |  |  | 1 |
| `exec-corpus/results/v8/securebits.txt` | new |  |  | 4 |
| `exec-corpus/results/v8/sensor-hardening.md` | new |  |  | 1 |
| `exec-corpus/results/v8/sensor-lifecycle.md` | new |  |  | 1 |
| `exec-corpus/results/v8/sensor-security-run.txt` | new |  |  | 4 |
| `exec-corpus/results/v8/sensor-systemd.md` | new |  |  | 1 |
| `exec-corpus/results/v8/socketcall-accept.txt` | new |  |  | 8 |
| `exec-corpus/results/v8/stress.md` | new |  |  | 1 |
| `exec-corpus/results/v8/syslog-outage.md` | new |  |  | 1 |
| `exec-corpus/results/v8/telemetry-default.md` | new |  |  | 10 |
| `exec-corpus/results/v8/telemetry-nonroot.md` | new |  |  | 10 |
| `exec-corpus/results/v8/telemetry-verify-entry.md` | new |  |  | 10 |
| `exec-corpus/results/v8/uring-check.txt` | new |  |  |  |
| `exec-corpus/score.py` | comments only | Python | 5 | 34 |
| `exec-corpus/sensor-security/argv_spoof.bt` | comments only | bpftrace | 1 | 8 |
| `exec-corpus/sensor-security/argv_spoof.c` | comments only | C | 6 | 15 |
| `exec-corpus/sensor-security/bpf_caps.c` | comments only | C | 7 | 19 |
| `exec-corpus/sensor-security/cmdwatch-naive.service` | comments only | unit | 1 | 3 |
| `exec-corpus/sensor-security/cmdwatch.service` | comments only | unit | 18 | 27 |
| `exec-corpus/sensor-security/lifecycle_score.py` | comments only | Python | 3 | 31 |
| `exec-corpus/sensor-security/maptamper.c` | comments only | C | 9 | 20 |
| `exec-corpus/sensor-security/nosys.c` | comments only | C | 11 | 22 |
| `exec-corpus/sensor-security/phantom.bt` | comments only | bpftrace | 4 | 9 |
| `exec-corpus/sensor-security/phantom_open.c` | comments only | C | 7 | 15 |
| `exec-corpus/sensor-security/run.sh` | comments only | shell | 12 | 59 |
| `exec-corpus/sensor-security/sensor-diagnostics.sh` | comments only | shell | 93 | 166 |
| `exec-corpus/sensor-security/sensor-hardening.sh` | comments only | shell | 45 | 118 |
| `exec-corpus/sensor-security/sensor-lifecycle.sh` | comments only | shell | 17 | 48 |
| `exec-corpus/sensor-security/sensor-systemd.sh` | comments only | shell | 102 | 211 |
| `exec-corpus/sensor-security/stderr_fault.py` | comments only | Python | 1 | 11 |
| `exec-corpus/src/fan_watch.c` | comments only | C | 4 | 7 |
| `exec-corpus/src/goexec/main.go` | comments only | Go | 3 | 5 |
| `exec-corpus/src/launcher.c` | comments only | C | 13 | 22 |
| `exec-corpus/src/launcher_static.c` | comments only | C | 6 | 8 |
| `exec-corpus/src/uring_ops.c` | comments only | C | 7 | 11 |
| `exec-corpus/telemetry/acts.c` | comments only | C | 37 | 121 |
| `exec-corpus/telemetry/benign.sh` | comments only | shell | 11 | 27 |
| `exec-corpus/telemetry/health.sh` | comments only | shell | 24 | 87 |
| `exec-corpus/telemetry/health_score.py` | comments only | Python | 14 | 141 |
| `exec-corpus/telemetry/outage.sh` | comments only | shell | 16 | 38 |
| `exec-corpus/telemetry/outage_score.py` | comments only | Python | 7 | 32 |
| `exec-corpus/telemetry/receivers.sh` | comments only | shell | 36 | 88 |
| `exec-corpus/telemetry/receivers_score.py` | comments only | Python | 6 | 40 |
| `exec-corpus/telemetry/recv_lines.py` | comments only | Python | 3 | 7 |
| `exec-corpus/telemetry/recv_load.py` | comments only | Python | 3 | 14 |
| `exec-corpus/telemetry/run.sh` | comments only | shell | 20 | 73 |
| `exec-corpus/telemetry/score_telemetry.py` | comments only | Python | 10 | 110 |
| `exec-corpus/telemetry/stress.sh` | comments only | shell | 21 | 46 |
| `exec-corpus/telemetry/stress_score.py` | comments only | Python | 2 | 30 |
| `exec-corpus/telemetry/syslog_fault.py` | comments only | Python | 3 | 25 |
| `exec-corpus/telemetry/syslog_recv.py` | comments only | Python | 1 | 8 |
| `exec-corpus/tests.sh` | comments only | shell | 7 | 13 |
| `exec-corpus/uring-check.sh` | comments only | shell | 7 | 15 |
| `exec-corpus/uring.bt` | comments only | bpftrace | 3 | 7 |
| `exec-corpus/xc.bt` | comments only | bpftrace | 5 | 10 |
| `sensor/README.md` | expected | document |  |  |
| `sensor/TROUBLESHOOTING.md` | expected | document |  |  |
| `sensor/bin/BUILDINFO` | expected | built from the sources: line numbers are part of the Go binary and of the BPF object |  |  |
| `sensor/bin/SHA256SUMS` | expected | built from the sources: line numbers are part of the Go binary and of the BPF object |  |  |
| `sensor/bin/cmdwatch.bpf.o` | expected | built from the sources: line numbers are part of the Go binary and of the BPF object |  |  |
| `sensor/bin/cmdwatchd` | expected | built from the sources: line numbers are part of the Go binary and of the BPF object |  |  |
| `sensor/bin/cw-kern` | expected | built from the sources: line numbers are part of the Go binary and of the BPF object |  |  |
| `sensor/bpf/cmdwatch.bpf.c` | comments only | C | 101 | 374 |
| `sensor/bpf/cw_abi.h` | comments only | C | 20 | 98 |
| `sensor/bpf/cw_types.h` | comments only | C | 6 | 48 |
| `sensor/build.sh` | comments only | shell | 12 | 36 |
| `sensor/cmdwatchd-as-root.conf` | comments only | unit | 15 | 21 |
| `sensor/cmdwatchd.service` | comments only | unit | 66 | 95 |
| `sensor/daemon/abi_gen.go` | comments only | Go | 1 | 1 |
| `sensor/daemon/bench_test.go` | comments only | Go | 5 | 15 |
| `sensor/daemon/build_test.go` | comments only | Go | 7 | 33 |
| `sensor/daemon/diag.go` | comments only | Go | 39 | 45 |
| `sensor/daemon/diag_test.go` | comments only | Go | 26 | 38 |
| `sensor/daemon/doctor.go` | comments only | Go | 56 | 113 |
| `sensor/daemon/doctor_test.go` | comments only | Go | 23 | 37 |
| `sensor/daemon/frames.go` | comments only | Go | 13 | 55 |
| `sensor/daemon/fuzz_test.go` | comments only | Go | 17 | 22 |
| `sensor/daemon/health.go` | comments only | Go | 43 | 80 |
| `sensor/daemon/host.go` | comments only | Go | 20 | 45 |
| `sensor/daemon/jsonenc.go` | comments only | Go | 19 | 46 |
| `sensor/daemon/kern_test.go` | comments only | Go | 8 | 15 |
| `sensor/daemon/log.go` | comments only | Go | 22 | 49 |
| `sensor/daemon/main.go` | comments only | Go | 56 | 128 |
| `sensor/daemon/notify.go` | comments only | Go | 6 | 14 |
| `sensor/daemon/output.go` | comments only | Go | 81 | 129 |
| `sensor/daemon/output_test.go` | comments only | Go | 29 | 39 |
| `sensor/daemon/pidns_test.go` | comments only | Go | 35 | 61 |
| `sensor/daemon/proc.go` | comments only | Go | 31 | 60 |
| `sensor/daemon/race_off.go` | comments only | Go | 1 | 2 |
| `sensor/daemon/redact.go` | comments only | Go | 5 | 28 |
| `sensor/daemon/sensor.go` | comments only | Go | 41 | 145 |
| `sensor/daemon/sensor_test.go` | comments only | Go | 20 | 102 |
| `sensor/install.sh` | comments only | shell | 33 | 74 |
| `sensor/kern/cmdwatch_bpf.h` | expected | generated by tools/embed.py from the BPF object | 1 | 1 |
| `sensor/kern/cw-kern.c` | comments only | C | 114 | 476 |
| `sensor/tools/embed.py` | comments only | Python | 1 | 5 |
| `sensor/tools/gen_abi.py` | comments only | Python | 2 | 9 |
| `sensor/tools/mutation_check.py` | comments only | Python | 9 | 24 |
| `sentinel/functions/LinuxDeviceFileEvents.kql` | comments only | KQL | 1 | 11 |
| `sentinel/functions/LinuxDeviceNetworkEvents.kql` | comments only | KQL | 1 | 7 |
| `sentinel/functions/LinuxDeviceProcessEvents.kql` | comments only | KQL | 1 | 7 |
| `sentinel/functions/LinuxDeviceTimeline.kql` | comments only | KQL | 3 | 10 |
| `sentinel/queries/defender-union.kql` | comments only | KQL | 2 | 4 |
| `sentinel/queries/reportid-gaps-locate.kql` | comments only | KQL | 2 | 5 |
| `sentinel/queries/reportid-gaps.kql` | comments only | KQL | 9 | 14 |
| `sentinel/queries/sensor-health.kql` | comments only | KQL | 9 | 14 |
| `sentinel/queries/sensor-integrity.kql` | comments only | KQL | 14 | 21 |
| `sentinel/queries/sensor-loss.kql` | comments only | KQL | 7 | 9 |
| `sentinel/queries/sensor-rate-limited.kql` | comments only | KQL | 3 | 4 |
| `sentinel/queries/sensor-silence.kql` | comments only | KQL | 17 | 20 |
| `sentinel/queries/smoke-test.kql` | comments only | KQL | 1 | 3 |
| `sentinel/tools/check_bodies.py` | comments only | Python | 3 | 19 |
| `sentinel/tools/deploy.py` | comments only | Python | 1 | 14 |
| `sentinel/tools/fuzz_validate_events.py` | comments only | Python | 1 | 14 |
| `sentinel/tools/gen_events.py` | comments only | Python | 2 | 14 |
| `sentinel/tools/gen_syslog_parser.py` | comments only | Python | 1 | 11 |
| `sentinel/tools/kqlcheck/kqlcheck.js` | comments only | JS | 21 | 34 |
| `sentinel/tools/query_model.py` | comments only | Python | 18 | 42 |
| `sentinel/tools/redaction.py` | comments only | Python | 11 | 36 |
| `sentinel/tools/selftest_kit.py` | comments only | Python | 8 | 22 |
| `sentinel/tools/validate_events.py` | comments only | Python | 3 | 22 |
| `sentinel/tools/volume_estimate.py` | comments only | Python | 1 | 11 |
