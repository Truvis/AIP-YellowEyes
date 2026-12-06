# Results, kit v8 (2026-11-24)

Kit v8 is kit v7 with comments. The files here are of three kinds: the proof that nothing but comments changed, the tests run again on the rebuilt binaries, and the evidence for what `REVIEW-V8.md` found while the code was read.

Sandbox: x86_64, 2 vCPUs, Ubuntu 24.04.5, no systemd as the service manager (the systemd test starts its own, 255), reference sensor ref-0.5.0 (cw-kern 0.3.2), binaries as in `sensor/bin/SHA256SUMS`. The sandbox restarted once during the work and came back with another build of the same kernel version. A file's first lines or its own header say which it ran on: `6.18.44-fc-v819`, the kernel of every v7 result, or `6.18.44-fc-v880`. `kernel-builds.txt` compares the two.

## Nothing but comments

| File | Produced by | Result |
|---|---|---|
| `comments-only.md` | `dev/comments_only.py KIT-V7 KIT-V8 --markdown` | 125 files differ in comments only; 11 differ as expected (6 by the rebuild, 5 documents brought up to date); 37 are new; 161 are identical; exit status 0 |
| `comments-only-controls.txt` | `dev/comments_only_controls.py` on kit v7 and on kit v8 | 48 controls behave on both: 17 comment changes accepted, 31 other changes flagged |
| `binaries-v7-v8.txt` | `dev/binaries_compare.py KIT-V7 KIT-V8` | the three binaries differ from v7's in line information only |
| `binaries-selftest.txt` | `dev/bpfobj_compare.py --self-test`, `dev/binaries_compare.py --self-test` | 10 of 10 and 12 of 12 cases behave: 8 kinds of damage to the object and 10 to the daemon are each reported by the check that is there for it; the undamaged files and a line number that moved are accepted |
| `binaries-control.txt` | `dev/binaries_compare.py` against a build of the v8 sources with one constant changed in the loader and one in the daemon | both changes reported, exit status 1 |
| `build.txt` | `sensor/build.sh` in a copy of the finished kit at another path | the three files of `sensor/bin`, byte for byte |

## The tests, run again

| File | Produced by | Result |
|---|---|---|
| `telemetry-default.md` | `telemetry/run.sh` | 4,168 expectations from 35 activities, 0 fail, 19 whole-run checks |
| `telemetry-verify-entry.md` | `SENSOR_ARGS=--verify-entry telemetry/run.sh` | 0 fail |
| `telemetry-nonroot.md` | `SENSOR_USER=cmdwatch telemetry/run.sh` | 0 fail |
| `health-queries.md` | `telemetry/health.sh` | 57 checks: 54 pass, 0 fail, 2 blind by design, 1 informational |
| `syslog-outage.md` | `telemetry/outage.sh` | 53 checks: 53 pass, 0 fail |
| `stress.md` | `telemetry/stress.sh` | 27 of 27 |
| `receivers.md` | `telemetry/receivers.sh` with rsyslog 8.2312.0 | 48 pass, 0 fail, 7 rows of information. v7 had 50 and 6: over UDP one of the two specially shaped events did not arrive this time, and the scorer then gives one row of information in place of their two checks |
| `diagnostics.md` | `sensor-security/sensor-diagnostics.sh` | 68 of 68 |
| `sensor-hardening.md` | `sensor-security/sensor-hardening.sh` | 17 of 17 |
| `sensor-lifecycle.md` | `SEED=47 sensor-security/sensor-lifecycle.sh` | 5 checks: 5 pass, 0 fail |
| `sensor-systemd.md` | `sensor-security/sensor-systemd.sh` | 46 of 46 under systemd 255 |
| `install-selftest.md` | `dev/install_selftest.sh` | 21 of 21 |
| `exec-corpus-reference-sensor.md` | `harness.sh` with `SENSOR_GLOB` pointing at the reference sensor's files | 30 of 30 |
| `fault-injection.txt` | `dev/mutations_apply.py`, `sensor/tools/mutation_check.py`, `dev/diagnostics_mutations.py` (a sample), `dev/health_mutations.py`, `dev/telemetry_mutations.py` | 230 of 230 entries still find their text; 132 of 132 (daemon); 13 of 13 (loader and diagnostics, a sample of the 63); 35 of 35; 25 of 25. Line for line as in v7 |
| `kit-selftests.txt` | `go vet` and `go test` in `sensor/daemon`, `cw-kern --self-test`, `dev/selftest.sh`, `dev/security-selftest.sh`, `sentinel/tools/selftest_kit.py`, `kqlcheck`, `gen_syslog_parser.py --check`, `dev/bpf_floors.py --self-test`, `dev/btf_tracepoints.py`, the two hypothesis fuzzers of the scorers | `go vet` clean and 71 unit tests pass; 86 of 86; 37 passed; 30 passed; 30 passed; all KQL parses and type-checks; the generated parser matches; 5 of 5; the programs, the loader and the tool agree; both fuzzers pass |
| `program-floors.md` | `dev/bpf_floors.py --table` | every program within the kernel it is promised for; the file is byte-identical to v7's |
| `sensor-security-run.txt` | `sensor-security/run.sh` | the four parts ran |
| `uring-check.txt` | `uring-check.sh` | ran; the syscall-entry hook misses the two io_uring operations, as documented |
| `bench-smoke.txt` | the four benchmarks with a small load | each ran from start to end. Not a measurement |
| `kernel-builds.txt` | `uname`, `dev/btf_tracepoints.py`, `cw-kern --check-btf`, and eight of the tests above once more on the second kernel build | the same tracepoint arguments and the same 424 resolved lookups on both builds; telemetry acceptance in three configurations, loss accounting, health queries, diagnostics, hardening and the installer self-test pass on the second build as on the first |

Compared row by row with the v7 files of the same name, the check and result columns of these files are the same, with two exceptions: the rows of `receivers.md` named above, and the counts of the outcomes that a race decides in the telemetry files (RACE LOST, KNOWN PHANTOM, PRESENT, ABSENT), which differ between any two runs.

## Evidence for the findings of REVIEW-V8.md

| File | What it shows | Section |
|---|---|---|
| `empty-hostname.txt` | on a host whose name is the empty string the shipped daemon writes every event with ReportId 0; without a machine id it ends with a panic at its first heartbeat; and a unit test shows the event number landing in `ProcessId` | 4.1 |
| `socketcall-accept.txt` | of four ways to accept a connection, the two through `socketcall` (32-bit entry) give no `InboundConnectionAccepted` | 4.2 |
| `securebits.txt` | the word `noroot-locked` sets the lock and not the flag: a root process keeps its capabilities across an exec | 4.3 |

These three ran on kernel `6.18.44-fc-v880`. Each file has the commands and the helper's source, so it can be repeated.

## Not run again for v8

The code under test is the same token for token and the binaries are the same in everything that executes, so these stand as they are in `../v7`: the telemetry acceptance test in its six other configurations; the receivers test with syslog-ng (not installed in the sandbox at the moment); native Go fuzzing; the race-detector and sanitizer builds and the static analyzers; the daemon benchmark; `cw-kern --check-btf` against the 44 kernel packages; the historical "before-fix" files. Of the 63 planted bugs for the loader and the diagnostics test, 13 were run again.

Unless a file says otherwise in its first lines, it comes from the binaries shipped in `sensor/bin`.
