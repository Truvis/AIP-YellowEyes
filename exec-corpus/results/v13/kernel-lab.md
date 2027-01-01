# The sensor on 35 distribution kernels, kit v13 (2027-01-01)

Made with `exec-corpus/kernel-lab/`, as [the table of v12](../v12/kernel-lab.md), which also says how to read the columns. The sensor is the one of `sensor/bin` (`SHA256SUMS`): `yelloweyed` ref-0.9.0, `ye-kern` 0.7.0. One run, with the kernel's auditing left as it comes, and with `io_uring_disabled=0`, because the kernel of RHEL 9 has io_uring switched off as it comes.

"Expectations met" is lower than in v12 and differs from run to run: two activities (`file_fdswap`, `file_toctou_str`) try thousands of races on purpose, and count as met only what the process did not win. Won and lost together are always the same number. Nothing failed.

## File operations through io_uring

The activities `file_uring` (each operation), `file_uring_ways` (without a word about success, in a worker thread, in a chain, with direct descriptors, through a thread that polls, with the name overwritten right after), `file_uring_denied` (refused ones) and `file_uring_many` (1,200 operations, as many at a time as the kernel starts threads for).

| | Kernels |
|---|---|
| Reported, every operation, none lost | 16: amzn2023-6.1, debian12-6.1, debian13-6.12, rhel9-5.14, rhel10-6.12, suse156-6.4, ubuntu2204-azure (6.8), ubuntu2404-6.8, ubuntu2404-hwe (6.17), ubuntu2604-7.0, fedora-latest (43, 6.17), fedora44 (6.19), arch-latest (7.3), and on arm64 rhel9, ubuntu2404 and ubuntu2604 |
| Not reported: the kernel has no functions of their own for them | 8: amzn2-5.10, debian11-5.10, oracle9-uek7 (5.15), suse154-5.14, ubuntu2004-5.11, ubuntu2204-5.15, and on arm64 debian11 and ubuntu2204 |
| Not reported: programs cannot be attached to functions (arm64 before 6.4) | 1: debian12 on arm64 |
| No io_uring in the kernel | 4: rhel84-4.18, rhel86-4.18, rhel8-4.18, rhel90-5.14 |
| Fallback: processes, credentials and logons only | 6 |

On a fully preemptible kernel (`preempt=full` at boot, four processors) nothing was lost either with 6.17 and 6.12, and 63 of the 1,200 operations of `file_uring_many` with Debian 12's 6.1, all of them counted in `IoUringLost`.

## All kernels

| Kernel | Release | Architecture | What runs | `--check-btf` | Startup snapshot | Expectations met | Failed | Self-check | Records dropped | Recursion misses | Package |
|---|---|---|---|---|---|---|---|---|---|---|---|
| amzn2-5.10 | 5.10.276-277.1164.amzn2 | x86_64 | all programs, older variant | ready | lite | 2,890 | 0 | file:ok | 0 | not told | `kernel` 5.10.276-277.1164.amzn2 (cdn.amazonlinux.com) |
| amzn2023-6.1 | 6.1.193-244.422.amzn2023 | x86_64 | all programs, current variant | ready | full | 2,737 | 0 | file:ok | 0 | 0 | `kernel` 6.1.193-244.422.amzn2023 (cdn.amazonlinux.com) |
| arch-latest | 7.3.11.arch1-2 | x86_64 | all programs, current variant | ready | full | 2,948 | 0 | file:ok | 0 | at most 11 | `linux` 7.3.11.arch1-2 (geo.mirror.pkgbuild.com) |
| centos7-3.10 | 3.10.0-1160.119.1.el7 | x86_64 | fallback | none | from /proc | 329 | 0 | not_run | 0 | 0 | `kernel` 3.10.0-1160.119.1.el7 (vault.centos.org) |
| debian10-4.19 | 4.19.249-2 | x86_64 | fallback | none | from /proc | 328 | 0 | not_run | 0 | 0 | `linux-image-4.19.0-21-amd64-unsigned` 4.19.249-2 (archive.debian.org) |
| debian11-5.10 | 5.10.223-1 | x86_64 | all programs, older variant | ready | lite | 2,638 | 0 | file:ok | 0 | not told | `linux-image-5.10.0-32-amd64-unsigned` 5.10.223-1 (deb.debian.org) |
| debian12-6.1 | 6.1.176-1 | x86_64 | all programs, current variant | ready | full | 2,780 | 0 | file:ok | 0 | 0 | `linux-image-6.1.0-50-amd64-unsigned` 6.1.176-1 (deb.debian.org) |
| debian13-6.12 | 6.12.117-1 | x86_64 | degraded | ready | full | 2,779 | 0 | file:ok | 0 | 0 | `linux-image-6.12.117+deb13-amd64-unsigned` 6.12.117-1 (deb.debian.org) |
| fedora-latest | 6.17.1-300.fc43 | x86_64 | all programs, current variant | ready | full | 2,654 | 0 | file:ok | 0 | 0 | `kernel-core` 6.17.1-300.fc43 (dl.fedoraproject.org) |
| fedora44 | 6.19.10-300.fc44 | x86_64 | all programs, current variant | ready | full | 3,091 | 0 | file:ok | 0 | 0 | `kernel-core` 6.19.10-300.fc44 (dl.fedoraproject.org) |
| oracle8-uek6 | 5.4.17-2136.362.6.el8uek | x86_64 | fallback | cannot_run | from /proc | 335 | 0 | not_run | 0 | 0 | `kernel-uek` 5.4.17-2136.362.6.el8uek (yum.oracle.com) |
| oracle9-uek7 | 5.15.0-327.226.5.el9uek | x86_64 | all programs, current variant | ready | lite | 2,790 | 0 | file:ok | 0 | 0 | `kernel-uek-core` 5.15.0-327.226.5.el9uek (yum.oracle.com) |
| rhel10-6.12 | 6.12.0-264.29.1.el10_3 | x86_64 | all programs, current variant | ready | full | 2,723 | 0 | file:ok | 0 | 0 | `kernel-core` 6.12.0-264.29.1.el10_3 (dl.rockylinux.org) |
| rhel8-4.18 | 4.18.0-553.201.1.el8_10 | x86_64 | all programs, older variant | ready | lite | 2,520 | 0 | file:ok | 0 | not told | `kernel-core` 4.18.0-553.201.1.el8_10 (repo.almalinux.org) |
| rhel84-4.18 | 4.18.0-305.25.1.el8_4 | x86_64 | all programs, older variant | ready | lite | 2,787 | 0 | file:ok | 0 | not told | `kernel-core` 4.18.0-305.25.1.el8_4 (repo.almalinux.org) |
| rhel86-4.18 | 4.18.0-372.32.1.el8_6 | x86_64 | all programs, older variant | ready | lite | 2,638 | 0 | file:ok | 0 | not told | `kernel-core` 4.18.0-372.32.1.el8_6 (repo.almalinux.org) |
| rhel9-5.14 | 5.14.0-741.38.1.el9_9 | x86_64 | degraded | ready | full | 2,858 | 0 | file:ok | 0 | 0 | `kernel-core` 5.14.0-741.38.1.el9_9 (dl.rockylinux.org) |
| rhel90-5.14 | 5.14.0-70.30.1.el9_0 | x86_64 | all programs, current variant | ready | lite | 2,889 | 0 | file:ok | 0 | not told | `kernel-core` 5.14.0-70.30.1.el9_0 (repo.almalinux.org) |
| suse153-5.3 | 5.3.18-57.3 | x86_64 | fallback | none | from /proc | 328 | 0 | not_run | 0 | 0 | `kernel-default` 5.3.18-57.3 (download.opensuse.org) |
| suse154-5.14 | 5.14.21-150400.22.1 | x86_64 | all programs, current variant | ready | lite | 2,529 | 0 | file:ok | 0 | not told | `kernel-default` 5.14.21-150400.22.1 (download.opensuse.org) |
| suse156-6.4 | 6.4.0-150600.21.3 | x86_64 | all programs, current variant | ready | full | 2,958 | 0 | file:ok | 0 | 0 | `kernel-default` 6.4.0-150600.21.3 (download.opensuse.org) |
| ubuntu2004-5.11 | 5.11.0-46.51~20.04.1 | x86_64 | all programs, older variant | ready | lite | 2,739 | 0 | file:ok | 0 | 0 | `linux-image-unsigned-5.11.0-46-generic` 5.11.0-46.51~20.04.1 (archive.ubuntu.com) |
| ubuntu2004-5.4 | 5.4.0-216.236 | x86_64 | fallback | cannot_run | from /proc | 329 | 0 | not_run | 0 | 0 | `linux-image-unsigned-5.4.0-216-generic` 5.4.0-216.236 (archive.ubuntu.com) |
| ubuntu2004-5.8 | 5.8.0-63.71~20.04.1 | x86_64 | fallback | none | from /proc | 323 | 0 | not_run | 0 | 0 | `linux-image-unsigned-5.8.0-63-generic` 5.8.0-63.71~20.04.1 (archive.ubuntu.com) |
| ubuntu2204-5.15 | 5.15.0-217.227 | x86_64 | all programs, current variant | ready | lite | 2,911 | 0 | file:ok | 0 | not told | `linux-image-unsigned-5.15.0-217-generic` 5.15.0-217.227 (archive.ubuntu.com) |
| ubuntu2204-azure | 6.8.0-1078.87~22.04.1 | x86_64 | all programs, current variant | ready | full | 2,938 | 0 | file:ok | 0 | 0 | `linux-image-unsigned-6.8.0-1078-azure` 6.8.0-1078.87~22.04.1 (archive.ubuntu.com) |
| ubuntu2404-6.8 | 6.8.0-163.163 | x86_64 | all programs, current variant | ready | full | 2,657 | 0 | file:ok | 0 | 0 | `linux-image-unsigned-6.8.0-163-generic` 6.8.0-163.163 (archive.ubuntu.com) |
| ubuntu2404-hwe | 6.17.0-42.42 | x86_64 | all programs, current variant | ready | full | 2,508 | 0 | file:ok | 0 | 0 | `linux-image-unsigned-6.17.0-42-generic` 6.17.0-42.42 (archive.ubuntu.com) |
| ubuntu2604-7.0 | 7.0.0-14.14 | x86_64 | all programs, current variant | ready | full | 2,702 | 0 | file:ok | 0 | at most 0 | `linux-image-unsigned-7.0.0-14-generic` 7.0.0-14.14 (archive.ubuntu.com) |
| arm-debian11 | 5.10.223-1 | aarch64 | all programs, older variant | ready | lite | 2,517 | 0 | file:ok | 0 | not told | `linux-image-5.10.0-32-arm64-unsigned` 5.10.223-1 (deb.debian.org) |
| arm-debian12 | 6.1.176-1 | aarch64 | all programs, current variant | ready | full | 2,559 | 0 | file:ok | 0 | 0 | `linux-image-6.1.0-50-arm64-unsigned` 6.1.176-1 (deb.debian.org) |
| arm-rhel9 | 5.14.0-741.38.1.el9_9 | aarch64 | degraded | ready | full | 2,654 | 0 | file:ok | 0 | 0 | `kernel-core` 5.14.0-741.38.1.el9_9 (dl.rockylinux.org) |
| arm-ubuntu2204 | 5.15.0-217.227 | aarch64 | all programs, current variant | ready | lite | 2,565 | 0 | file:ok | 0 | not told | `linux-image-unsigned-5.15.0-217-generic` 5.15.0-217.227 (ports.ubuntu.com) |
| arm-ubuntu2404 | 6.8.0-163.163 | aarch64 | all programs, current variant | ready | full | 2,694 | 0 | file:ok | 0 | 0 | `linux-image-unsigned-6.8.0-163-generic` 6.8.0-163.163 (ports.ubuntu.com) |
| arm-ubuntu2604 | 7.0.0-14.14 | aarch64 | all programs, current variant | ready | full | 2,766 | 0 | file:ok | 0 | at most 0 | `linux-image-unsigned-7.0.0-14-generic` 7.0.0-14.14 (ports.ubuntu.com) |

35 kernels, 35 without a failure.
