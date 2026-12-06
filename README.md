<picture>
  <source media="(prefers-color-scheme: dark)" srcset="branding/logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="branding/logo-light.svg">
  <img alt="yelloweye" src="branding/logo-light.svg" width="480">
</picture>

# Yelloweye

A Linux telemetry sensor that watches and does nothing else. Kernel programs record process, file, network and kernel events; a daemon writes them as Defender-shaped JSON Lines to files and, optionally, to syslog; Microsoft Sentinel collects them into one table. It logs only; it never blocks anything. This repository is the kit around that sensor: the reference sensor itself, the Sentinel side, and the tests that say what a sensor on a given kernel sees and what it misses.

Companion to *Linux Telemetry Sensor: snoopy, the Alternatives, and a Defender-Style Design for Sentinel*.

Up to kit v8 this was the "Linux Sensor Kit" and its sensor was called `cmdwatchd`. Kit v9 is v8 under the new name and nothing else: `REVIEW-V9.md` has the table of names and the proof, and `branding/` has the logo and how the name was picked.

- `DEPLOY-AND-TEST.md`: the runbook. Start here.
- `REVIEW-V9.md`: kit v9: the rename, the proof that nothing else changed, the tests run again, and what a host or a workspace set up from v8 has to change.
- `REVIEW-V8.md`: kit v8: comments in every source file, the proof that nothing else changed, and what reading every line turned up: 17 findings, none fixed yet. Read its section 4 before you deploy.
- `COMMENTING.md`: what a comment in this kit says, where there are none on purpose, and how to check that a change touched comments only.
- `REVIEW-V7.md`: kit v7: the unit under a real systemd, older systemd, containers, real syslog receivers, 46 kernels' type information, a threat model. It also reports a regression of v6.
- `REVIEW-V6.md`: kit v6: a further bug and security check, fallbacks for kernels that cannot run everything, debug logging and troubleshooting.
- `sensor/TROUBLESHOOTING.md`: when the sensor does not start or events are missing. `sudo sensor/bin/yelloweyed --doctor` is the first step.
- `REVIEW-V5.md`: the bug and security pass of kit v5: what was found and fixed, what was checked and held, what stays open.
- `REVIEW-V4.md`: performance, security and telemetry review of the reference sensor, with every measurement.
- `sensor/`: the reference sensor (kernel programs, loader, daemon, systemd unit, tests).
- `exec-corpus/`: exec-visibility corpus and host-safe harness for lab hosts, the telemetry acceptance test, loss accounting, syslog outage, health query, hardening, lifecycle and diagnostics tests, the unit under a real systemd, and the syslog output through rsyslog and syslog-ng.
- `sentinel/`: table, DCR, Defender-shaped functions, the syslog parser, health queries and the tools that render, validate and deploy them.
- `branding/`: the name, the logo files, and the tools that draw and check them.

The reviews V4 to V8 were written while the kit had its old name. Their text now uses the new names, so that every command and every file they point to exists in this repository; the result files they quote, in `exec-corpus/results/v2` to `v8`, are kept as the tests wrote them and still say `cmdwatchd` and `cw-kern`.

Quick offline check (any OS with Python 3; use `py -3` on Windows):

```bash
python3 -m pip install --user jsonschema
python3 sentinel/tools/selftest_kit.py
```

Status 2026-12-05 (kit v9). Kit v9 is kit v8 under the name Yelloweye and nothing else. One table of nine rules renamed 3,079 places in 96 files; a check holds every file against that table and passes, apart from a short list of files with a reason each (`exec-corpus/results/v9/rename-check.md`). The kernel programs are v8's instruction for instruction. The tests were run again on the renamed build and passed as in v8 once one expectation of the installer's self-test had been corrected: it compares a directory listing with a fixed text, and the new names sort in another order. The version strings are those of v8 (`ref-0.5.0`, loader `0.3.2`), and so are the Sentinel table, the functions and every column. A host that ran an earlier sensor and a workspace deployed from an earlier kit each need a step by hand, and deploying the rule of v9 under its default name replaces the rule of v8, after which hosts that still run a v8 sensor are no longer collected (`REVIEW-V9.md`, section 4). The 17 findings of `REVIEW-V8.md` are open as before.

Status 2026-11-24 (kit v8). Kit v8 is kit v7 with comments: 125 source files, no change to any code. The binaries were rebuilt and differ from v7's in line numbers only; the tests were run again on them and passed as before (`REVIEW-V8.md`, section 3, has the table and says what was not rerun). Three defects found while reading are open and verified: an empty host name (every event gets `ReportId` 0, or the sensor does not start), a connection accepted through `socketcall` (no event), and a `SecureBits` line in the unit that sets nothing (`REVIEW-V8.md`, section 4).

As of kit v7: reference sensor ref-0.5.0 with loader 0.3.2: telemetry acceptance 4,168 expectations with 0 failures in nine configurations (four of them with kernel programs forced out), diagnostics 68/68, under a real systemd 255 46/46, through rsyslog and syslog-ng 95/95, loss accounting 27/27, syslog outages 53/53, health queries 57 checks: 54 pass, 0 fail, 2 blind by design, 1 informational, hardening 17/17, lifecycle 5/5, unit tests 71/71, planted bugs caught 132/132 (daemon) and 63/63 (loader and diagnostics), fuzzing clean, no race-detector or sanitizer report. The programs fit the type information of 44 Ubuntu kernel packages from 5.11 to 7.0; one kernel ran them (6.18, x86_64). Kit v6 had a regression (a crashed or hung sensor was not restarted) and could not start under systemd 246 and older: use v7. Nothing has run on RHEL, with SELinux, in a container runtime or in Azure. Findings, limits and what was not tested: `REVIEW-V9.md`, `REVIEW-V8.md`, `REVIEW-V7.md`, then `REVIEW-V6.md`, `REVIEW-V5.md` and `REVIEW-V4.md`.

There is no `LICENSE` file yet: which licence the repository carries is its owner's decision. `sensor/README.md` has a note on the licences of the libraries that `ye-kern` carries ("Licensing note").
