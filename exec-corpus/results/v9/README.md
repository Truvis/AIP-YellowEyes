# Results, kit v9 (2026-12-05)

Kit v9 is kit v8 under another name: Yelloweye, with the daemon `yelloweyed` and the loader `ye-kern`. The files here are of two kinds: the proof that the kit is the rename of v8 and nothing else, and the tests run again on the renamed build. `../../../REVIEW-V9.md` is the report they belong to.

Sandbox: x86_64, 2 vCPUs, Ubuntu 24.04.5, kernel `6.18.44-fc-v1252` (another build of the kernel version v7 and v8 ran on), no systemd as the service manager (the systemd test starts its own, 255), the kit at `/opt/yelloweye`, reference sensor ref-0.5.0 (ye-kern 0.3.2), binaries as in `sensor/bin/SHA256SUMS`. A file's first lines or its heading say what it is. Times in the files are UTC: the runs were made between 23:15 on 5 December and 00:50 on 6 December, which is the evening of 5 December where the work was done.

The folders `../v2` to `../v8` are not touched by the rename. They are what the tests printed when the programs were called `cmdwatchd` and `cw-kern`, and they say so.

## The rename and nothing else

| File | Produced by | Result |
|---|---|---|
| `rename-check.md` | `dev/rename_kit.py check KIT-V8 KIT-V9 --expected rename-expected.txt --markdown` | 323 files are byte for byte what the table makes of their v8 file; 9 differ, 61 are new, 4 were built again, and an old name stands in 8, each with its reason; exit status 0 |
| `rename-expected.txt` | written by hand | the files that are allowed to differ from the plain rename, to be new, or to name an old name, each with its reason: the list the check above was given |
| `rename-selftest.txt` | `dev/rename_kit.py --self-test`, `dev/bpfobj_renamed.py --self-test` | 33 of 33 and 5 of 5 controls behave: a changed line, an old name put back, a rename that went too far, an edited result file, a missing file and a new file without a reason are each reported, and so are a changed symbol, instruction, type name and line number in the object |
| `kernel-programs-v8-v9.txt` | `dev/bpfobj_renamed.py`, `dev/bpfobj_compare.py` for comparison, and the names the kernel lists while each sensor runs | the kernel programs are v8's with the names of the table exchanged: the same instructions byte for byte, the same maps, function table and CO-RE relocations, the same line and column in every record of the line table. The kernel lists 6 programs and 10 maps for either sensor, `ye_*` where they were `cw_*` |
| `build.txt` | `sensor/build.sh` seven times, in the kit and in copies of it at other paths, the last with an empty Go build cache; and once on the v8 sources | the three files of `sensor/bin`, byte for byte, every time; the v8 sources still give v8's three files, so the toolchain has not moved |

## The tests, run again

| File | Produced by | Result |
|---|---|---|
| `telemetry-default.md` | `telemetry/run.sh` | 4,168 expectations from 35 activities, 0 fail, 19 whole-run checks |
| `telemetry-verify-entry.md` | `SENSOR_ARGS=--verify-entry telemetry/run.sh` | 0 fail |
| `telemetry-nonroot.md` | `SENSOR_USER=yelloweye telemetry/run.sh` | 0 fail |
| `health-queries.md` | `telemetry/health.sh` | 57 checks: 54 pass, 0 fail, 2 blind by design, 1 informational |
| `syslog-outage.md` | `telemetry/outage.sh` | 53 checks: 53 pass, 0 fail |
| `stress.md` | `telemetry/stress.sh` | 27 of 27 |
| `receivers.md` | `telemetry/receivers.sh` with rsyslog 8.2312.0 | 50 pass, 0 fail, 6 rows of information, as in v7 |
| `receivers-syslog-ng.md` | `telemetry/receivers.sh` with syslog-ng 4.3.1 | 47 pass, 0 fail, 5 rows of information. v7 had 45 and 6: over UDP both specially shaped events arrived this time and were judged |
| `diagnostics.md` | `sensor-security/sensor-diagnostics.sh` | 68 of 68 |
| `sensor-hardening.md` | `sensor-security/sensor-hardening.sh` | 17 of 17 |
| `sensor-lifecycle.md` | `SEED=47 sensor-security/sensor-lifecycle.sh` | 5 checks: 5 pass, 0 fail |
| `sensor-systemd.md` | `sensor-security/sensor-systemd.sh` | 46 of 46 under systemd 255 |
| `install-selftest-before.md` | `dev/install_selftest.sh` as the plain rename left it | 16 of 21: five rows compare a directory listing with a fixed text, and `ye-kern` sorts before `yelloweyed` where `cmdwatchd` sorted before `cw-kern`. The installer did the right thing in all five; the detail column shows it |
| `install-selftest.md` | `dev/install_selftest.sh` with the five texts in the new order | 21 of 21 |
| `exec-corpus-reference-sensor.md` | `harness.sh` with `SENSOR_GLOB` pointing at the reference sensor's files | 30 of 30 |
| `fault-injection.txt` | `dev/mutations_apply.py`, `sensor/tools/mutation_check.py`, `dev/diagnostics_mutations.py` (the sample of 13), `dev/health_mutations.py`, `dev/telemetry_mutations.py` | 230 of 230 entries still find their text; 132 of 132 (daemon); 13 of 13 (loader and diagnostics); 35 of 35; 25 of 25. One of the 132 was reported through a unit test that has nothing to do with it and that failed in that one run; the file has the bug run again by itself, and that test repeated |
| `kit-selftests.txt` | `go vet` and `go test` in `sensor/daemon`, `ye-kern --self-test`, `yelloweyed --doctor`, `dev/selftest.sh`, `dev/security-selftest.sh`, `sentinel/tools/selftest_kit.py`, `kqlcheck`, `gen_syslog_parser.py --check`, `dev/bpf_floors.py --self-test`, `dev/btf_tracepoints.py`, `ye-kern --check-btf`, the two hypothesis fuzzers of the scorers, and the self-tests of the three checks of v8 | `go vet` clean and 71 unit tests pass; 86 of 86; ready; 37 passed; 30 passed; 30 passed; all KQL parses and type-checks; the generated parser matches; 5 of 5; the programs, the loader and the tool agree; 424 of 424 lookups resolve; both fuzzers pass; 10 of 10, 12 of 12 and 48 of 48 |
| `program-floors.md` | `dev/bpf_floors.py --table` | every program within the kernel it is promised for; the file is v8's with the programs' names exchanged |
| `sensor-security-run.txt` | `sensor-security/run.sh`, and part 3 of the v8 kit's `run.sh` as a control | the four parts ran. One observer prints its counts one by one on this machine; the v8 kit does the same here, so it is not the rename |
| `uring-check.txt` | `uring-check.sh` | ran; the syscall-entry hook misses the two io_uring operations, as documented |
| `bench-smoke.txt` | the four benchmarks with a small load | each ran from start to end. Not a measurement |

Compared row by row with the v8 files of the same name (with v7's for syslog-ng), the checks and their verdicts are the same once the names are exchanged. What differs is what differs between any two runs: in the telemetry files the counts of the outcomes that a race decides (RACE LOST, KNOWN PHANTOM, PHANTOM CLOSED, PRESENT, ABSENT, and PASS with them) and the totals of events by type in the run window; one situation of the health test that is named with a count of its run; the two specially shaped events over UDP in the receivers files, which arrived this time and were judged where v8 has a row of information; and the observers beside the sensor in `exec-corpus-reference-sensor.md`, more of which were installed this time.

Each of `sensor-systemd.md` and `install-selftest.md` is the second of two runs that passed alike. The first ran while `sensor/bin/SHA256SUMS` still held the checksums of v8; the installer prints one of two lines depending on that file and does nothing else with it, and no row quotes the line. The files here are from the runs with the checksum file as shipped.

## Not run again for v9

- The telemetry acceptance test in its six other configurations, the other 50 of the 63 planted bugs for the loader, native Go fuzzing, the race-detector and sanitizer builds, the static analyzers, the daemon benchmark, and `ye-kern --check-btf` against the 44 kernel packages: `../../../REVIEW-V9.md`, section 3, gives the reason for each. `../v7` has the last full run.
- The three files of evidence for the findings of `REVIEW-V8.md` (`../v8/empty-hostname.txt`, `socketcall-accept.txt`, `securebits.txt`): the statements they are about did not change.

Unless a file says otherwise in its first lines, it comes from the binaries shipped in `sensor/bin`.
