# The unit under older systemd releases

What a systemd older than the test VM's 255 makes of `sensor/cmdwatchd.service`, read from systemd's own sources at each release tag
(`https://raw.githubusercontent.com/systemd/systemd/<tag>/...`: `src/core/load-fragment-gperf.gperf.*` for the settings a release knows,
`src/shared/seccomp-util.c` for what `@system-service` contains, `src/basic/cap-list.c` and `src/basic/missing_capability.h` for capabilities),
and from the systemd packages of Ubuntu 20.04 and 22.04 for what was actually built. Run on 2026-11-23.

The system calls are the 60 the sensor made under `strace` in the hardening test (both programs, start to stop, files and syslog).
A call outside the filter gets the error the unit names in `SystemCallErrorNumber=`.

| systemd | Found on | Settings of the unit it does not know (ignored, with a line in the log) | The sensor's system calls outside `@system-service bpf` | CAP_BPF and CAP_PERFMON by name | By number (38, 39) |
|---|---|---|---|---|---|
| 239 | RHEL 8 and its rebuilds | `ProtectKernelLogs`, `ProtectClock`, `ProtectHostname`, `ProtectProc`, `RestrictSUIDSGID` | `faccessat2`, `pidfd_open`, `pidfd_send_signal`, `rseq` | only if the kernel headers it was built with had them | only numbers of capabilities it has a name for |
| 245 | Ubuntu 20.04 | `ProtectProc` | `faccessat2` | only if the kernel headers it was built with had them | only numbers of capabilities it has a name for |
| 246 | - | not checked | `faccessat2` | yes: it defines them itself | any number below 64 |
| 247 | Debian 11 | none | none | yes: it defines them itself | any number below 64 |
| 249 | Ubuntu 22.04 | none | none | yes: it defines them itself | any number below 64 |
| 250 | - | none | none | yes: it defines them itself | any number below 64 |
| 252 | RHEL 9, Debian 12, Amazon Linux 2023 | none | none | yes: it defines them itself | any number below 64 |
| 255 | Ubuntu 24.04 (the test VM) | none | none | yes: it defines them itself | any number up to the limit |

What the packages contain (the capability names in `libsystemd-shared-*.so`, which is the table the unit parser uses):

| Package | Knows `cap_bpf` and `cap_perfmon` | The newest capability it has a name for |
|---|---|---|
| Ubuntu 20.04, systemd 245.4-4ubuntu3.24 | **no** | `cap_audit_read` |
| Ubuntu 22.04, systemd 249.11-0ubuntu3.23 | yes | `cap_checkpoint_restore` |

The "found on" column is from memory, except for the two Ubuntu packages, which were read.

## What follows

1. **systemd 245 and older cannot give an account the two capabilities.** The names are unknown unless the build's kernel headers had them (Ubuntu 20.04's do not), and
   `capability_from_name()` of 239 and 245 refuses a number above the last name in its table, so the drop-in with `38 39` that `TROUBLESHOOTING.md` of kit v6 suggested does not work there.
   `install.sh` now detects this and installs `cmdwatchd-as-root.conf`: the service starts as root with CAP_SYS_ADMIN as its only capability and both programs give it up after loading.
   Tested under systemd 255 by forcing it (`install.sh --as-root`, `sensor-systemd.md`); the detection is tested against stand-ins (`install-selftest.md`). No systemd older than 255 ran here.
2. **Before 247, `@system-service` has no `faccessat2`.** With `SystemCallErrorNumber=EPERM`, as the unit had it until kit v6, the C library inside `cw-kern` reported the kernel's
   type information as inaccessible and the sensor ended with exit code 11, "the kernel has no BTF". Staged on the test VM by taking the call out of the filter
   (`sensor-systemd.md`, the rows on older systemd) and without systemd by answering the call with EPERM (`diagnostics.md`, the rows on system-call filters; `syscall-filter-before-fix.md` has the v6 binaries through the same rows).
   The unit now answers ENOSYS and `cw-kern` falls back on EPERM by itself.
3. **239 also lacks `pidfd_open`, `pidfd_send_signal` and `rseq`.** The Go runtime and the C library do without them; staged the same way.
4. **Unknown settings are ignored**, each with a line in the log. On 245 that is `ProtectProc=`, which the unit sets to its default anyway. On 239 four hardening settings are lost.
5. Not checked: 246 and 250 are in no distribution release looked at; whether RHEL 8's 239 was rebuilt with kernel headers that have the two capabilities (the installer looks at the library and decides).

