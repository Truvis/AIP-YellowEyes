# Yelloweye v9: The Rename

TachTech Detection Engineering · Review · 5 December 2026

Scope: the whole kit. The brief was "the full rebranded application": the kit, which had been the Linux Sensor Kit with a sensor called `cmdwatchd`, was to carry its new name, Yelloweye, everywhere. Nothing else was to change, and nothing else did: the sensor is `yelloweyed` ref-0.5.0 with `ye-kern` 0.3.2, wire ABI 2, the same statements as in v8.

Tags: [VERIFIED: source], [INFERENCE: basis], [ASSUMPTION: basis], [SPECULATION]. "Sandbox" as a source means a file in `exec-corpus/results/v9/`.

## Bottom line

1. **Every name changed: 3,079 places in 96 files, and 12 files have another name.** The table is in section 1. The Sentinel table, the four Defender-shaped functions, the event fields, the wire format and the version strings kept theirs.
2. **Nothing else changed, and that is shown, not asserted.** The rename is one table of nine rules, applied by a tool to every file the same way (`exec-corpus/dev/rename_kit.py`). The same tool then holds the finished kit against the table: every file is byte for byte what the table makes of its v8 file, except the files listed with their reasons in section 2.1.
3. **The kernel programs are v8's with other names, instruction for instruction.** 59,008 bytes of instructions in 10 sections are identical; so are the maps, the function table and the 431 CO-RE relocations. What v4 measured in the kernel and what v7 compared with 44 kernel packages still describes them (section 2.2).
4. **The tests were run again on the renamed build and passed as in v8, with one exception that was a real consequence of the rename.** Five rows of the installer's self-test failed: `ye-kern` sorts before `yelloweyed` in a directory listing, where `cmdwatchd` had sorted before `cw-kern`, and the test compared a listing with a fixed text. The expectation was corrected; the installer was right all along (section 3).
5. **A host that ran a v8 sensor and a workspace deployed from v8 both need a step by hand.** The account, the paths, the unit and the syslog tag are new, so the data collection rule reads another folder and the syslog parser looks for another tag. The rule keeps its name, so deploying v9 with the defaults replaces the rule of v8, and hosts that still run a v8 sensor go quiet (section 4).
6. **The runs turned up two things that are not the rename's, and neither is fixed here.** A unit test of the daemon's syslog output fails about once in two thousand runs, and it failed once in passing during the fault-injection run. One bpftrace observer of the test kit prints its counts one by one on this build of the kernel; the v8 kit does the same on this machine (section 3).
7. **The 17 findings of `REVIEW-V8.md` are open as before.** The rename fixes none of them. Read section 4 of that file before a deployment.

## 1. What changed

| Was | Is | Where |
|---|---|---|
| `cmdwatchd` | `yelloweyed` | the daemon, its unit `yelloweyed.service`, the drop-in `yelloweyed-as-root.conf`, its messages |
| `cmdwatch` | `yelloweye` | the account, the group `yelloweye-logreaders`, `/var/log/yelloweye`, `/usr/local/lib/yelloweye`, the kernel programs `yelloweye.bpf.c` and `yelloweye.bpf.o`, the Go module `yelloweye.local/sensor`, the syslog tag, the name of the object libbpf is given |
| `cw-kern` | `ye-kern` | the loader and its source `kern/ye-kern.c` |
| `cw_`, `CW_` | `ye_`, `YE_` | every identifier of the record format and of the kernel programs: `ye_abi.h`, `ye_types.h`, the maps (`ye_events`), the programs (`ye_sys_exit`), the constants (`YE_K_EXEC`) |
| `cw-` and seven test names | `ye-` | the test programs and temporary names: `ye-acts`, `/var/tmp/ye-telemetry.XXXXXX`, `yetest`, `yensd` |
| `linux-sensor-kit/`, "Linux Sensor Kit" | `yelloweye/`, "Yelloweye" | the folder and the headings |

Kept, on purpose:

- **`LinuxSensorEvents_CL`, `LinuxDeviceProcessEvents` and the other three functions, every column and every `ActionType`.** None of them had the old name in it, and queries and detections are written against them. A query written for v8 runs on v9 data unchanged.
- **The version strings**, `ref-0.5.0` and `0.3.2`. They stand for what the programs do, and that is the same. Kit v8 followed the same rule when it changed comments only. On a host the name in front of the version tells the two apart, in `--version` and in the sensor's own log: `cmdwatchd ref-0.5.0` is v7 or v8, `yelloweyed ref-0.5.0` is v9. An event does not tell: the column `SensorVersion` holds `ref-0.5.0` from both [VERIFIED: `sensor/daemon/sensor.go`, the one line that writes `SensorVersion`]. If a workspace has to separate hosts on v8 from hosts on v9 by that column, the string wants a change, and that is a change to the code, which this version did not make.
- **`exec-corpus/results/v2` to `v8`**, byte for byte. They are what the tests printed when the programs had their old names, and a result file that was edited afterwards proves nothing. The reviews V4 to V8 quote them; the text of those reviews uses the new names now, so that every command and every source line they point to exists in this kit, while the quoted files say `cmdwatchd`. The names of archives that exist (`linux-sensor-kit-v8.tar.gz`) were kept as well.
- **`sentinel/tools/specs/`**: Microsoft's API descriptions, not this kit's text.

All replacements are of equal length except one: `cmdwatch` has eight letters and `yelloweye` nine. That matters in two places and was looked at in both. The kernel cuts the name of a process at 15 characters: `yelloweyed` has 10. And the loader, the only C program, has exactly one string that got longer, the object name it gives to libbpf, which goes into a field of 16 bytes [VERIFIED: `sensor/kern/ye-kern.c`, the one line with `.object_name`; every other place the name stands in that file is a comment or the `#include`]. The object has no global data, so libbpf derives no map name from that name [VERIFIED: the object's section list has no `.rodata`, `.data` or `.bss`].

Besides the rename:

- `sensor/bin/`: built from the renamed sources. New checksums, same version strings; `BUILDINFO` says how the files relate to v8's.
- `sensor/kern/yelloweye_bpf.h`: regenerated by the build, as always. `sensor/daemon/abi_gen.go` and `redact_rules.json` were regenerated too and came out as the plain rename of v8's.
- `exec-corpus/dev/install_selftest.sh`: five expectations of a directory listing (section 3).
- New: this file, `branding/`, `exec-corpus/results/v9/`, and two tools in `exec-corpus/dev/`: `rename_kit.py` and `bpfobj_renamed.py`.
- Six documents brought up to date by hand: `README.md` (a front page with the logo), `DEPLOY-AND-TEST.md`, `sensor/README.md`, `sensor/TROUBLESHOOTING.md` and `exec-corpus/README.md` (status, file lists, how to unpack), and `.gitattributes` (a comment).

## 2. How "the rename and nothing else" was checked

### 2.1 The source

`rename_kit.py apply OLD NEW` writes the renamed copy and touches nothing by hand. `rename_kit.py check OLD NEW` computes, for every file of v8, what the table makes of it, and compares that with the file in the finished kit. Its report for v8 against this kit is `results/v9/rename-check.md`; the list of files that are allowed to differ, each with its reason, is `results/v9/rename-expected.txt` [VERIFIED: sandbox].

- 323 files are byte for byte the rename of their v8 file. That includes every source file of the sensor, every script and tool of the test corpus but one, every query and function, and the five reviews.
- 9 files differ from the plain rename: the six documents and the test named in section 1, and `sensor/bin/SHA256SUMS` and `BUILDINFO`.
- 4 files were built again (the three programs and the generated header).
- An old name still stands in 8 files outside the kept folders, each on the list: this review, the front page and `branding/NAME.md`, which say what the kit used to be called; `rename_kit.py` and `bpfobj_renamed.py`, which have to spell the old names to replace them; and `sensor/bin/BUILDINFO`, `sensor/README.md` and `exec-corpus/README.md`, which say how this version relates to the last.
- 61 files are new: this review, the two tools, the 31 files of `branding/` and the 27 of `results/v9/`.

The check has to be able to fail. `rename_kit.py --self-test` renames a small kit made up for the purpose and then damages copies of it: a changed line of code, an old name put back, a rename that went too far (`cwd` turned into `yed`), an edited result file, a missing file, a new file without a reason, an old name inside a program. Each is reported; words that must survive (`AT_FDCWD`, `cwd`, `CWE-362`, an archive name) do; 33 of 33 controls behave [VERIFIED: sandbox, `rename-selftest.txt`].

Before the table was written, v8 was searched for three things that would have made a plain table wrong, and none was found [VERIFIED: searches over the v8 tree, 2026-12-05]: the new names already in use (no `yelloweye`, no word starting with `ye_`, `YE_` or `ye-`); other spellings of the old names (capitals, or the bracket form `[c]mdwatchd` that scripts use to keep `pgrep` from finding itself); and old names put together from pieces at run time. One thing was found and is in the table: a unit test writes the loader's name straight after a line break (`"\ncw-kern: DEGRADED"`), where a rule that asks for the start of a word would have missed it. `cwd` occurs 28 times and `AT_FDCWD` 26 times in v8, and as often in the same files of v9.

### 2.2 The kernel programs

`bpfobj_renamed.py` takes the names out of v8's `cmdwatch.bpf.o`, puts them through the same table, and requires the result to be `yelloweye.bpf.o` [VERIFIED: sandbox, `kernel-programs-v8-v9.txt`]:

- 26 sections without names are identical byte for byte: 112,612 bytes, of them 59,008 bytes of instructions in 10 sections, plus the maps, the license and every relocation section;
- 341 symbols stand in the same order with the same address, size and kind; 31 have another name, each the old name renamed;
- 191 types stand in the same order; 35 carry another name;
- the function table (21 functions) and the 431 CO-RE relocations are identical;
- the line table has the same instruction, line and column in each of its 2,688 records; the file is `./bpf/yelloweye.bpf.c`, and 679 records quote a source line with another name in it.

Its self-test changes one letter of a symbol, one bit of an instruction, one letter of a type name and one line number, and each is reported, 5 of 5. The loader's own check of the programs against this kernel's type information resolves 424 of 424 lookups, the number v8 had.

### 2.3 The loader and the daemon

`ye-kern` and `yelloweyed` cannot be held against v8's files this way: every message and path in them carries a name, and the daemon's are a letter longer. For these two the evidence is the source (2.1) and the tests (3). The build repeats: seven builds, in the kit and in copies of it at other paths, the last with an empty Go build cache, gave the same three files, and the v8 sources, built the same day with the same toolchain, still gave v8's three files, so the toolchain has not moved [VERIFIED: sandbox, `build.txt`]. No old name is left in any of the three as a string [VERIFIED: `strings` over the files].

## 3. What was run again, and what was not

Everything below ran on the binaries in `sensor/bin` in the sandbox: kernel 6.18.44 (build `fc-v1252`, another build of the version every earlier result was made on), x86_64, 2 vCPUs, Ubuntu 24.04.5, the kit at `/opt/yelloweye`, systemd 255 started by the test, rsyslog 8.2312.0, syslog-ng 4.3.1. The files are in `exec-corpus/results/v9/`; its README names the command behind each.

| Test | v8 | v9 |
|---|---|---|
| Daemon unit tests (`go vet`, `go test`) | 71 pass | 71 pass |
| Loader decisions (`ye-kern --self-test`) | 86 of 86 | 86 of 86 |
| Telemetry acceptance: default, `--verify-entry`, as the account `yelloweye` | 4,168 expectations, 0 fail, 19 whole-run checks, in each | the same, in each of the three |
| Health queries | 57 checks: 54 pass, 2 blind by design, 1 informational | the same |
| Syslog outages | 53 of 53 | 53 of 53 |
| Loss accounting under pressure | 27 of 27 | 27 of 27 |
| Receivers, rsyslog | 48 pass, 7 rows of information | 50 pass, 6 rows of information, as in v7 |
| Receivers, syslog-ng | not run (v7: 45 pass, 6 rows of information) | 47 pass, 5 rows of information |
| Diagnostics | 68 of 68 | 68 of 68 |
| Hardening | 17 of 17 | 17 of 17 |
| Lifecycle (`SEED=47`) | 5 of 5 | 5 of 5 |
| The unit and the installer under systemd 255 | 46 of 46 | 46 of 46, twice |
| Installer self-test | 21 of 21 | 16 of 21, then 21 of 21 with the expectation corrected (below) |
| Exec corpus with the reference sensor | 30 of 30 | 30 of 30 |
| Harness self-tests (`dev/selftest.sh`, `dev/security-selftest.sh`) | 37 passed, 30 passed | 37 passed, 30 passed |
| `selftest_kit.py`, `kqlcheck`, the syslog parser check | 30 passed; all KQL parses and type-checks; matches | the same |
| `bpf_floors.py` and its self-test, `btf_tracepoints.py`, `ye-kern --check-btf` on this kernel | within the promise; 5 of 5; agree; 424 of 424 | the same |
| The two hypothesis fuzzers of the scorers | pass | pass |
| The checks of v8 (`bpfobj_compare.py`, `binaries_compare.py`, `comments_only_controls.py`), their self-tests | 10 of 10, 12 of 12, 48 of 48 | the same, as renamed, on the renamed binaries |
| Fault injection: do the planted bugs still find their text | 230 of 230 | 230 of 230 |
| Fault injection: telemetry scorer, health queries | 25 of 25, 35 of 35 | 25 of 25, 35 of 35 |
| Fault injection: daemon (unit tests as the oracle) | 132 of 132 | 132 of 132 (one of them is the subject of a note below) |
| Fault injection: loader and diagnostics, the sample of 13 | 13 of 13 | 13 of 13 |
| `uring-check.sh`, `sensor-security/run.sh`, the four benchmarks with a small load | ran | ran; not measurements |

The two receivers rows differ from v8 and v7 by chance and as designed: over UDP both of the two specially shaped events arrived this time, at both receivers, so the scorer judged them where it had given a row of information. Compared row by row with the v8 files of the same name (with v7's for syslog-ng), the checks and their verdicts are otherwise the same once the names are exchanged. What differs is what differs between any two runs: in the telemetry files the counts that a race decides and the totals of events by type, one situation of the health test that is named with a count of its run, and which observers beside the sensor were installed for the exec corpus.

**The one failure.** `dev/install_selftest.sh` lists what the installer left in the staged directories and compares the listing with a fixed text. In v8 that text was `cmdwatchd cw-kern cmdwatchd.service`, the order `ls` gives. The table turned it into `yelloweyed ye-kern yelloweyed.service`, and `ls` now gives `ye-kern yelloweyed`, because a hyphen sorts before a letter. Five rows compare such a listing and all five failed, 16 of 21 [VERIFIED: sandbox, `install-selftest-before.md`]. The installer had installed the right files with the right owners in every one of them; the rows say so in their detail column. The five texts were put in the new order and the test passes, 21 of 21 [VERIFIED: sandbox, `install-selftest.md`]. This is the only place where the kit differs from the plain rename in something that executes, and the only kind of fault the searches of section 2.1 could not have found: nothing was misspelled. It was found because the tests ran.

**Two things the runs showed that are not the rename's.** Neither is fixed here: v9 changes names and nothing else.

- *A unit test of the daemon failed once.* In the run of the 132 planted bugs, the bug "the heartbeat does not say which PID namespace" is reported as caught through `TestSyslogSinkUDPRefusal`, a test of the syslog output that the bug does not touch. The tool prints the first test that failed, so that test failed in that one of 133 runs of the unit tests. Run by itself the bug is caught by the test written for it, `TestHeartbeatSaysWhereItRuns` [VERIFIED: sandbox, `fault-injection.txt`]. Repeated on the unchanged code, the syslog test passed 40 times of 40 by itself and 120 of 120 with four busy loops on the two CPUs. In a longer repeat it failed in run 2,007: of 40 datagrams sent to a closed port, 11 were counted as lost. The test asks for at least 20; 2,004 of those runs counted 39, and two others 33 and 26. The kernel had sent an error message for every refused datagram and held none back (its ICMP counters show no message dropped by a rate limit), so in the rare runs the answers reached the sending socket late and several sends shared one [INFERENCE: the counters, and the test's own comment, which describes that effect and takes half as a floor]. The floor does not always hold. Two consequences. The unit tests can fail without a cause in the code: this test did about once in two thousand runs here, and once among the 133 runs of the whole set. And `mutation_check.py` counts any failing test as a catch, so a test that fails by itself can make a planted bug look caught: the 132 lines were compared with those of v8, and this is the only one that names another test.
- *An observer prints its counts one by one.* Part 3 of `sensor-security/run.sh` has a bpftrace script count the `BPF_PROG_LOAD` calls by user, program and result. Its 22 events came out as 22 lines with the count 1 where v8's file has five lines; added up they are v8's five counts. The script is byte for byte v8's. The v8 kit, run on this machine as a control, prints the same 22 lines [VERIFIED: sandbox, `sensor-security-run.txt`]. So it comes with the machine, which runs another build of the kernel than v8's results were made on, and not with the rename [INFERENCE: the control; the cause inside bpftrace 0.20.2 or the kernel was not looked for]. No verdict of any test depends on that output.

**Not run again**, with the reason for each:

- The telemetry acceptance test in the six other configurations of v7 (snapshot-lite, debug, programs forced out), and the other 50 of the 63 planted bugs for the loader: as in v8, a matter of time. The configurations differ in which kernel programs load, and section 2.2 shows those to be v8's.
- Native Go fuzzing, the race-detector and sanitizer builds, the static analyzers, the daemon benchmark. The one string of the C program that got longer is accounted for in section 1; the daemon is in a memory-safe language.
- `ye-kern --check-btf` against the 44 kernel packages of v7: the relocations are identical (section 2.2), so the answers are.
- The three files of evidence for the findings of `REVIEW-V8.md` (an empty host name, `socketcall`, `SecureBits`). The statements they are about did not change, so the findings stand; they were not shown again on the renamed build.

## 4. What a host or a workspace set up from v8 has to change

Nothing here applies to a first installation. It applies where kit v8 or earlier was installed or deployed.

**On a host.** v9's installer and tests know only the new names.

- Remove the old sensor with the installer of the kit it came from (`sudo ./install.sh --uninstall` in the v8 kit), or do by hand what that does [VERIFIED: `sensor/install.sh` of kit v8, the uninstall branch]: `sudo systemctl disable --now cmdwatchd.service`; remove `/etc/systemd/system/cmdwatchd.service`, the drop-in `/etc/systemd/system/cmdwatchd.service.d/10-as-root.conf` with its folder if it is there, and `/usr/local/lib/cmdwatch` with the two programs in it; then `sudo systemctl daemon-reload`. Then install v9. The installer of v9 cannot do this for you: its `--uninstall` knows only the new names.
- The old log folder `/var/log/cmdwatch`, the account `cmdwatch` and the group `cmdwatch-logreaders` stay behind after either way, as they did in v8. Remove them once the old logs are no longer needed. v9 writes to `/var/log/yelloweye` as the account `yelloweye`, and a reader of the logs has to be in `yelloweye-logreaders`.
- **Do not run both.** Nothing stops a v8 sensor and a v9 sensor from running side by side, and each would report every event. The tests of v9 refuse to start next to a running `yelloweyed` or `ye-kern`; they no longer see a running `cmdwatchd` [VERIFIED: `exec-corpus/lib/xcbase.sh`, `xc_other_sensor`].
- Whatever on the host names the sensor has to name the new one. A syslog rule that selected the sensor's messages by their tag: the tag is `yelloweye`. An allow list in another security product: the processes are `yelloweyed` and `ye-kern` in `/usr/local/lib/yelloweye`. A list of expected BPF programs: the kernel lists the sensor's programs and maps as `ye_exec`, `ye_sys_exit`, `ye_events` and so on, where it listed `cw_exec`, `cw_sys_exit` and `cw_events` for a v8 sensor [VERIFIED: sandbox, `kernel-programs-v8-v9.txt`, the last part: both sensors were run and the kernel was asked].

**In Sentinel.**

- The data collection rule reads `/var/log/yelloweye/events-*.json`, and its data source is called `yelloweyeDefenderProfile`. Deploy it again with v9's `sentinel/tools/deploy.py`; a rule deployed from v8 keeps reading the old folder, which a v9 sensor does not write to.
- **The rule's own name did not change.** `deploy.py` writes the rule as `dcr-linux-sensor` unless told otherwise, in v8 and in v9 [VERIFIED: `sentinel/tools/deploy.py`, `--dcr-name`, and the `PUT` it renders]. Deploying v9 with the defaults therefore replaces the rule v8 deployed, and every host associated with it is told to read the new folder. A host that still runs a v8 sensor writes to the old one and stops being collected; nothing says so but its silence, which `sensor-silence.kql` shows once its threshold has passed [INFERENCE: one rule under one name; the associations point at the rule, not at its contents]. Where a fleet changes over host by host, deploy v9's rule under a second name (`--dcr-name`) and move each host's association when its sensor is replaced. Both rules write to the same table.
- `LinuxSensorEventsSyslog`, the parser for the syslog transport, selects `ProcessName == "yelloweye"`. Deploy it again. Events that arrived through syslog from a v8 sensor carry the tag `cmdwatch` and are not returned by the new function; where they still matter, keep v8's function under another name beside it.
- The table, the four `LinuxDevice*` functions and the queries in `sentinel/queries` are unchanged, text and all. Nothing has to be deployed again for them.
- A query, an analytic rule, a watchlist or an exclusion of your own that names the sensor's processes or folders (`cmdwatchd`, `cw-kern`, `/usr/local/lib/cmdwatch`, `/var/log/cmdwatch`) has to name the new ones too, for as long as hosts of both kinds report. The kit's own queries name none of them: the one name in its KQL is the tag in the syslog parser [VERIFIED: a search of `sentinel/functions` and `sentinel/queries` for the names].

Not tested: any of this section against a real host with v8 installed or a real workspace. It follows from the sources of the two kits [INFERENCE: `sensor/install.sh`, `sentinel/dcr.template.json` and `sentinel/functions/LinuxSensorEventsSyslog.kql` in v8 and v9].

## 5. "Your sensor" and "the reference sensor"

The documents of v8 used the bare word `cmdwatch` in two senses. It was the name of things on a host: the account, the syslog tag, the folders. And it was the name of the sensor this kit was written for, the production sensor, as distinct from the reference sensor `cmdwatchd` that the kit carries: "the acceptance test for cmdwatch", "once cmdwatch writes the Defender profile", "`systemctl stop cmdwatch` (`cmdwatchd` for the reference sensor)".

The table does not tell the two senses apart, and it was not asked to. Both are `yelloweye` now, so those sentences read "the acceptance test for yelloweye" and "`systemctl stop yelloweye` (`yelloweyed` for the reference sensor)". The distinction they draw is the one v8 drew. Whether the production sensor is to carry the name Yelloweye as well, or is a separate program that keeps its own, is the owner's decision; if it keeps its own, these passages want that name back: the heading and steps 4 and 6 of phase 4 in `DEPLOY-AND-TEST.md`, the first paragraph of `sensor/README.md` and of `exec-corpus/README.md`, and three passages of `SECURITY-AND-PERFORMANCE.md` (the design rules after the TOCTOU test, the sentence on `BpfProgramLoaded`, and the heading of 3.3) [ASSUMPTION: the application that was renamed includes the production sensor these documents speak of].

## 6. Open from earlier versions

Everything `REVIEW-V8.md` lists in its sections 4 and 6, unchanged. The three that matter before a deployment: an empty host name gives every event `ReportId` 0, and with no machine id the daemon ends with a panic at its first heartbeat (4.1); a connection accepted through `socketcall` from the 32-bit entry gives no `InboundConnectionAccepted` (4.2); `SecureBits=noroot-locked` in the unit locks a bit it never sets (4.3).

New from this version's runs and open as well: `TestSyslogSinkUDPRefusal` asks that at least half of the datagrams sent to a closed port be counted as lost, and about once in two thousand runs fewer are (section 3). The test's floor wants another look, and so does the way `mutation_check.py` takes any failing test for a catch.

Still not decided, and not this review's to decide: a `LICENSE` for the repository.

## 7. What is not verified

- Any kernel but 6.18.44, any distribution but Ubuntu 24.04, RHEL, SELinux, a container runtime, Azure: as in v8.
- Section 4, on a real host and a real workspace.
- That no document anywhere outside this kit still tells someone to type an old name: only the files of the kit were searched.
- How GitHub draws the front page. The logo is placed with the `<picture>` pattern of GitHub's documentation [VERIFIED: https://docs.github.com/en/get-started/writing-on-github/getting-started-with-writing-and-formatting-on-github/quickstart-for-writing-on-github], with file names relative to the page as GitHub's blog shows the pattern [VERIFIED: https://github.blog/developer-skills/github/how-to-make-your-images-in-markdown-on-github-adjust-for-dark-mode-and-light-mode/]. Nothing was pushed to GitHub from the sandbox, so the page was not seen there. `branding/README.md` says what was and was not checked for the logo files themselves.

## 8. Self-review

- **Assumptions.** The naming scheme was not given: `yelloweyed` for the daemon, `ye` for the short prefix, and keeping `LinuxSensorEvents_CL` are this review's choices [ASSUMPTION]. They are one table; another choice is another run of `rename_kit.py apply` and of the tests.
- **Where this is most likely to be wrong.** A name outside the files: in a habit, a dashboard, an alert rule that filters on the daemon's name or on a path. The kit cannot see those. Second, a sort order or a length that only some other configuration exercises; one such case was found by the tests that ran (section 3), and the tests that did not run could hold another.
- **Evidence.** The result files of v9 were written by the renamed programs at `/opt/yelloweye`. Earlier result files were not touched, which `rename-check.md` shows file by file.
- **Framework.** This is a change-control step in NIST SP 800-61's preparation phase, not an incident action: it changes what an analyst greps for. The table and the functions that detections read did not change name, so a rule has to be edited for the rename only if it names the sensor's own processes, folders or syslog tag.
