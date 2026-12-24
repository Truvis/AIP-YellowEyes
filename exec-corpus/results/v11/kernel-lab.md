# The sensor on 35 distribution kernels, kit v11 (2026-12-24)

Made with `exec-corpus/kernel-lab/`: each kernel is the distribution's own package, booted in QEMU (emulated, one processor) with an initramfs of busybox, the sensor of `sensor/bin` (`SHA256SUMS`) and the activities of `telemetry/acts.c`. The events are scored outside by `telemetry/score_telemetry.py`, the scorer of the acceptance test. `../../kernel-lab/run.py` says what this proves and what it does not: no distribution user space runs.

How to read the columns:

- **What runs**: "older variant" are the system call programs for kernels without task storage for tracepoints (before 5.11, RHEL 8); "fallback" is `--fallback`, the proc connector, which reports processes, credentials and logons only and so has fewer expectations.
- **`--check-btf`**: what the loader says about a copy of this kernel's type information, without the kernel. "none": the kernel has no such information; "cannot_run": it has, and lacks something else, here the ring buffer.
- **Startup snapshot**: "lite" is without command lines, which the daemon then reads from `/proc`.
- **Recursion misses**: runs of a program the kernel skipped. "not told": before 5.19 the kernel does not answer that question to a process that has given up its capabilities, as the loader has. "at most": see `RecursionMissesAtMost` in `sensor/README.md`; every one of these events was made up for by the second copy or the acceptance test would have failed.
- The kernels called rhel are Red Hat's sources as AlmaLinux and Rocky Linux build them (the last column says which); centos7 is CentOS's build.

The table is the run with the kernel's auditing switched on (`audit=1`). Every kernel ran a second time without that, as Debian and Ubuntu start, with the same result: 35 of 35 without a failure. There the messages of PAM and the account tools have to arrive all the same where the sensor's own program reads them (`ye_audit`), and to be reported as missing where it cannot run. The five kernels of the fallback that need it most (`centos7`, `ubuntu2004-5.8`, `ubuntu2004-5.4`, `suse153-5.3`, `debian10-4.19`) then ran four more times each, without a failure in 20 runs: that rung reads `/proc` in a race with short-lived programs, and an earlier build lost it in 2 of 24 runs.

As a control, `debian12-6.1` ran with a build whose program does not ask for the right to send audit messages: `logon_noright` failed in all four of its expectations.

| Kernel | Release | Architecture | What runs | `--check-btf` | Startup snapshot | Expectations met | Failed | Self-check | Records dropped | Recursion misses | Package |
|---|---|---|---|---|---|---|---|---|---|---|---|
| amzn2-5.10 | 5.10.276-277.1164.amzn2 | x86_64 | all programs, older variant | ready | lite | 3,933 | 0 | file:ok | 0 | not told | `kernel` 5.10.276-277.1164.amzn2 (cdn.amazonlinux.com) |
| amzn2023-6.1 | 6.1.193-244.422.amzn2023 | x86_64 | all programs, current variant | ready | full | 3,935 | 0 | file:ok | 0 | 0 | `kernel` 6.1.193-244.422.amzn2023 (cdn.amazonlinux.com) |
| arch-latest | 7.3.10.arch1-1 | x86_64 | all programs, current variant | ready | full | 3,928 | 0 | file:ok | 0 | at most 7464 | `linux` 7.3.10.arch1-1 (geo.mirror.pkgbuild.com) |
| centos7-3.10 | 3.10.0-1160.119.1.el7 | x86_64 | fallback | none | from /proc | 302 | 0 | not_run | 0 | 0 | `kernel` 3.10.0-1160.119.1.el7 (vault.centos.org) |
| debian10-4.19 | 4.19.249-2 | x86_64 | fallback | none | from /proc | 303 | 0 | not_run | 0 | 0 | `linux-image-4.19.0-21-amd64-unsigned` 4.19.249-2 (archive.debian.org) |
| debian11-5.10 | 5.10.223-1 | x86_64 | all programs, older variant | ready | lite | 3,933 | 0 | file:ok | 0 | not told | `linux-image-5.10.0-32-amd64-unsigned` 5.10.223-1 (deb.debian.org) |
| debian12-6.1 | 6.1.176-1 | x86_64 | all programs, current variant | ready | full | 3,935 | 0 | file:ok | 0 | 0 | `linux-image-6.1.0-50-amd64-unsigned` 6.1.176-1 (deb.debian.org) |
| debian13-6.12 | 6.12.117-1 | x86_64 | all programs, current variant | ready | full | 3,935 | 0 | file:ok | 0 | 0 | `linux-image-6.12.117+deb13-amd64-unsigned` 6.12.117-1 (deb.debian.org) |
| fedora-latest | 6.17.1-300.fc43 | x86_64 | all programs, current variant | ready | full | 3,936 | 0 | file:ok | 0 | 0 | `kernel-core` 6.17.1-300.fc43 (dl.fedoraproject.org) |
| fedora44 | 6.19.10-300.fc44 | x86_64 | all programs, current variant | ready | full | 3,936 | 0 | file:ok | 0 | 0 | `kernel-core` 6.19.10-300.fc44 (dl.fedoraproject.org) |
| oracle8-uek6 | 5.4.17-2136.362.6.el8uek | x86_64 | fallback | cannot_run | from /proc | 307 | 0 | not_run | 0 | 0 | `kernel-uek` 5.4.17-2136.362.6.el8uek (yum.oracle.com) |
| oracle9-uek7 | 5.15.0-327.226.5.el9uek | x86_64 | all programs, current variant | ready | lite | 3,935 | 0 | file:ok | 0 | 0 | `kernel-uek-core` 5.15.0-327.226.5.el9uek (yum.oracle.com) |
| rhel10-6.12 | 6.12.0-264.29.1.el10_3 | x86_64 | all programs, current variant | ready | full | 3,932 | 0 | file:ok | 0 | 0 | `kernel-core` 6.12.0-264.29.1.el10_3 (dl.rockylinux.org) |
| rhel8-4.18 | 4.18.0-553.201.1.el8_10 | x86_64 | all programs, older variant | ready | lite | 3,932 | 0 | file:ok | 0 | not told | `kernel-core` 4.18.0-553.201.1.el8_10 (repo.almalinux.org) |
| rhel84-4.18 | 4.18.0-305.25.1.el8_4 | x86_64 | all programs, older variant | ready | lite | 3,929 | 0 | file:ok | 0 | not told | `kernel-core` 4.18.0-305.25.1.el8_4 (repo.almalinux.org) |
| rhel86-4.18 | 4.18.0-372.32.1.el8_6 | x86_64 | all programs, older variant | ready | lite | 3,931 | 0 | file:ok | 0 | not told | `kernel-core` 4.18.0-372.32.1.el8_6 (repo.almalinux.org) |
| rhel9-5.14 | 5.14.0-741.38.1.el9_9 | x86_64 | all programs, current variant | ready | full | 3,932 | 0 | file:ok | 0 | 0 | `kernel-core` 5.14.0-741.38.1.el9_9 (dl.rockylinux.org) |
| rhel90-5.14 | 5.14.0-70.30.1.el9_0 | x86_64 | all programs, current variant | ready | lite | 3,932 | 0 | file:ok | 0 | not told | `kernel-core` 5.14.0-70.30.1.el9_0 (repo.almalinux.org) |
| suse153-5.3 | 5.3.18-57.3 | x86_64 | fallback | none | from /proc | 300 | 0 | not_run | 0 | 0 | `kernel-default` 5.3.18-57.3 (download.opensuse.org) |
| suse154-5.14 | 5.14.21-150400.22.1 | x86_64 | all programs, current variant | ready | lite | 3,934 | 0 | file:ok | 0 | not told | `kernel-default` 5.14.21-150400.22.1 (download.opensuse.org) |
| suse156-6.4 | 6.4.0-150600.21.3 | x86_64 | all programs, current variant | ready | full | 3,934 | 0 | file:ok | 0 | 0 | `kernel-default` 6.4.0-150600.21.3 (download.opensuse.org) |
| ubuntu2004-5.11 | 5.11.0-46.51~20.04.1 | x86_64 | all programs, older variant | ready | lite | 3,935 | 0 | file:ok | 0 | 0 | `linux-image-unsigned-5.11.0-46-generic` 5.11.0-46.51~20.04.1 (archive.ubuntu.com) |
| ubuntu2004-5.4 | 5.4.0-216.236 | x86_64 | fallback | cannot_run | from /proc | 305 | 0 | not_run | 0 | 0 | `linux-image-unsigned-5.4.0-216-generic` 5.4.0-216.236 (archive.ubuntu.com) |
| ubuntu2004-5.8 | 5.8.0-63.71~20.04.1 | x86_64 | fallback | none | from /proc | 304 | 0 | not_run | 0 | 0 | `linux-image-unsigned-5.8.0-63-generic` 5.8.0-63.71~20.04.1 (archive.ubuntu.com) |
| ubuntu2204-5.15 | 5.15.0-217.227 | x86_64 | all programs, current variant | ready | lite | 3,935 | 0 | file:ok | 0 | not told | `linux-image-unsigned-5.15.0-217-generic` 5.15.0-217.227 (archive.ubuntu.com) |
| ubuntu2204-azure | 6.8.0-1078.87~22.04.1 | x86_64 | all programs, current variant | ready | full | 3,935 | 0 | file:ok | 0 | 0 | `linux-image-unsigned-6.8.0-1078-azure` 6.8.0-1078.87~22.04.1 (archive.ubuntu.com) |
| ubuntu2404-6.8 | 6.8.0-163.163 | x86_64 | all programs, current variant | ready | full | 3,935 | 0 | file:ok | 0 | 0 | `linux-image-unsigned-6.8.0-163-generic` 6.8.0-163.163 (archive.ubuntu.com) |
| ubuntu2404-hwe | 6.17.0-42.42 | x86_64 | all programs, current variant | ready | full | 3,936 | 0 | file:ok | 0 | 0 | `linux-image-unsigned-6.17.0-42-generic` 6.17.0-42.42 (archive.ubuntu.com) |
| ubuntu2604-7.0 | 7.0.0-14.14 | x86_64 | all programs, current variant | ready | full | 3,936 | 0 | file:ok | 0 | at most 0 | `linux-image-unsigned-7.0.0-14-generic` 7.0.0-14.14 (archive.ubuntu.com) |
| arm-debian11 | 5.10.223-1 | aarch64 | all programs, older variant | ready | lite | 3,923 | 0 | file:ok | 0 | not told | `linux-image-5.10.0-32-arm64-unsigned` 5.10.223-1 (deb.debian.org) |
| arm-debian12 | 6.1.176-1 | aarch64 | all programs, current variant | ready | full | 3,925 | 0 | file:ok | 0 | 0 | `linux-image-6.1.0-50-arm64-unsigned` 6.1.176-1 (deb.debian.org) |
| arm-rhel9 | 5.14.0-741.38.1.el9_9 | aarch64 | all programs, current variant | ready | full | 3,924 | 0 | file:ok | 0 | 0 | `kernel-core` 5.14.0-741.38.1.el9_9 (dl.rockylinux.org) |
| arm-ubuntu2204 | 5.15.0-217.227 | aarch64 | all programs, current variant | ready | lite | 3,924 | 0 | file:ok | 0 | not told | `linux-image-unsigned-5.15.0-217-generic` 5.15.0-217.227 (ports.ubuntu.com) |
| arm-ubuntu2404 | 6.8.0-163.163 | aarch64 | all programs, current variant | ready | full | 3,924 | 0 | file:ok | 0 | 0 | `linux-image-unsigned-6.8.0-163-generic` 6.8.0-163.163 (ports.ubuntu.com) |
| arm-ubuntu2604 | 7.0.0-14.14 | aarch64 | all programs, current variant | ready | full | 3,925 | 0 | file:ok | 0 | at most 0 | `linux-image-unsigned-7.0.0-14-generic` 7.0.0-14.14 (ports.ubuntu.com) |

35 kernels, 35 without a failure.
