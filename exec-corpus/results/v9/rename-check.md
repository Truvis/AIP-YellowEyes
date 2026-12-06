# Is yelloweye the rename of linux-sensor-kit?

323 files are the renamed file of the old kit, byte for byte (kept folders included, where the rename changes nothing).

## Differ from the plain rename: 9

- `.gitattributes`: two comment lines that spoke of the v8 archive as the current release
- `DEPLOY-AND-TEST.md`: a line on v9 under "What was proven", and rows for REVIEW-V9.md, results/v9 and branding in the list of files
- `README.md`: the front page was written again: the logo, what the kit is, the status of v9. It says what the kit and its sensor were called before
- `exec-corpus/README.md`: rows for the two new tools and for results/v9; a sentence that earlier results carry the old names
- `exec-corpus/dev/install_selftest.sh`: five expectations of a directory listing: ye-kern sorts before yelloweyed, where cmdwatchd sorted before cw-kern (REVIEW-V9.md, section 3)
- `sensor/README.md`: two passages on v9, each of which names the two programs by their old names; the two unpack commands name the v9 archive
- `sensor/TROUBLESHOOTING.md`: the unpack command names the v9 archive
- `sensor/bin/BUILDINFO`: describes this build and says how its three files relate to those of v8, by their old names
- `sensor/bin/SHA256SUMS`: the checksums of this build

## New files: 61

- `REVIEW-V9.md`: new: the report on the rename. Its table has the old names beside the new ones
- `branding/BUILDINFO.txt`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/NAME.md`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/README.md`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/SHA256SUMS`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/favicon.ico`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/logo-dark.svg`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/logo-light.svg`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/mark-mono.svg`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/mark.svg`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/name-check/regcheck.sh`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/name-check/registries-2026-12-05.txt`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/name-check/ubuntu-names-2026-12-05.txt`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/png/avatar-512.png`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/png/icon-128.png`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/png/icon-16.png`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/png/icon-256.png`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/png/icon-32.png`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/png/icon-48.png`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/png/icon-64.png`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/png/logo-dark.png`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/png/logo-light.png`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/png/sources/avatar-512.svg`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/png/sources/preview.svg`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/preview.png`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/results/check_logo.txt`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/results/second-engine.txt`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/results/self-test.txt`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/social-preview.png`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/social-preview.svg`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/tools/check_logo.py`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `branding/tools/make_logo.py`: new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `exec-corpus/dev/bpfobj_renamed.py`: new: the same question for the built kernel programs. Its usage text names the old object file
- `exec-corpus/dev/rename_kit.py`: new: the table of the rename and this check. It has to spell the old names to replace them
- `exec-corpus/results/v9/README.md`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/bench-smoke.txt`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/build.txt`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/diagnostics.md`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/exec-corpus-reference-sensor.md`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/fault-injection.txt`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/health-queries.md`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/install-selftest-before.md`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/install-selftest.md`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/kernel-programs-v8-v9.txt`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/kit-selftests.txt`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/program-floors.md`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/receivers-syslog-ng.md`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/receivers.md`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/rename-check.md`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/rename-expected.txt`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/rename-selftest.txt`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/sensor-hardening.md`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/sensor-lifecycle.md`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/sensor-security-run.txt`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/sensor-systemd.md`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/stress.md`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/syslog-outage.md`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/telemetry-default.md`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/telemetry-nonroot.md`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/telemetry-verify-entry.md`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list
- `exec-corpus/results/v9/uring-check.txt`: new: the results of v9. Some of them quote old names: the comparison of the kernel programs with those of v8, the control build of the v8 sources, the self-tests of the two checks, and this list

## Built again: 4

- `sensor/bin/yelloweye.bpf.o`
- `sensor/bin/yelloweyed`
- `sensor/bin/ye-kern`
- `sensor/kern/yelloweye_bpf.h`

## An old name still stands in: 8

- `README.md` (4 places, first in line 13): the front page was written again: the logo, what the kit is, the status of v9. It says what the kit and its sensor were called before
- `REVIEW-V9.md` (42 places, first in line 5): new: the report on the rename. Its table has the old names beside the new ones
- `branding/NAME.md` (7 places, first in line 8): new: the name, the logo and the tools that draw and check it. NAME.md lists the names that were considered, the old one among them
- `exec-corpus/README.md` (2 places, first in line 114): rows for the two new tools and for results/v9; a sentence that earlier results carry the old names
- `exec-corpus/dev/bpfobj_renamed.py` (1 place, first in line 21): new: the same question for the built kernel programs. Its usage text names the old object file
- `exec-corpus/dev/rename_kit.py` (50 places, first in line 8): new: the table of the rename and this check. It has to spell the old names to replace them
- `sensor/README.md` (4 places, first in line 5): two passages on v9, each of which names the two programs by their old names; the two unpack commands name the v9 archive
- `sensor/bin/BUILDINFO` (4 places, first in line 8): describes this build and says how its three files relate to those of v8, by their old names

## Missing: the rename would have produced them: 0


## On the expected list for no reason (they are the plain rename): 0


Result: the rename, plus the files listed above with their reasons
