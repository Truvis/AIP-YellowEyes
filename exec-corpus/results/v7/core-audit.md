# The programs against the type information of other kernels

`cw-kern --check-btf FILE --verify-entry` (0.3.2) for each file: libbpf's own relocation of every program against that kernel's BTF, the comparison of tracepoint arguments, and the loader's feature rules. Nothing was loaded into any of these kernels and none of them ran. The files are `/sys/kernel/btf/vmlinux` as packed in Ubuntu's kernel image packages (archive.ubuntu.com), two files from the BTFHub archive as controls, and the test VM's own. "Tracepoint arguments" is the verdict of `dev/btf_tracepoints.py`, an independent reader of the same data.

| Kernel BTF | Relocations checked | Unresolved | Tracepoint arguments | Task storage (5.11) | copy_from_user_task (5.18) | Module loads | Modules that would run | Programs missing | Snapshot | Result | Exit |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Oracle UEK 5.4.17 (BTFHub archive; control: too old) | 234 | 12 | absent | no | no | no | process | cw_exec,cw_fork,cw_exit,cw_sys_exit,cw_sys_enter,cw_tcp_state,cw_kmod | unavailable | cannot_run | 12 |
| Ubuntu 5.8.0-63 generic (BTFHub archive; the kernel itself has none) | 370 | 0 | as read | no | no | yes | process,network,kernel | cw_sys_exit,cw_sys_enter | lite | degraded | 3 |
| Ubuntu 5.11.0-46 generic (package 5.11.0-46.51~20.04.1, focal) | 386 | 0 | as read | yes | no | yes | process,file,network,kernel | none | lite | ready | 0 |
| Ubuntu 5.13.0-52 generic (package 5.13.0-52.59~20.04.1, focal) | 386 | 0 | as read | yes | no | yes | process,file,network,kernel | none | lite | ready | 0 |
| Ubuntu 5.15.0-25 generic (package 5.15.0-25.25, jammy) | 386 | 0 | as read | yes | no | yes | process,file,network,kernel | none | lite | ready | 0 |
| Ubuntu 5.15.0-199 lowlatency (package 5.15.0-199.209, jammy) | 386 | 0 | as read | yes | no | yes | process,file,network,kernel | none | lite | ready | 0 |
| Ubuntu 5.15.0-1113 kvm (package 5.15.0-1113.118, jammy) | 386 | 0 | as read | yes | no | yes | process,file,network,kernel | none | lite | ready | 0 |
| Ubuntu 5.15.0-1118 oracle (package 5.15.0-1118.124, jammy) | 386 | 0 | as read | yes | no | yes | process,file,network,kernel | none | lite | ready | 0 |
| Ubuntu 5.15.0-1121 aws (package 5.15.0-1121.128, jammy) | 386 | 0 | as read | yes | no | yes | process,file,network,kernel | none | lite | ready | 0 |
| Ubuntu 5.15.0-1122 gcp (package 5.15.0-1122.132, jammy) | 386 | 0 | as read | yes | no | yes | process,file,network,kernel | none | lite | ready | 0 |
| Ubuntu 5.15.0-1126 azure (package 5.15.0-1126.135, jammy) | 386 | 0 | as read | yes | no | yes | process,file,network,kernel | none | lite | ready | 0 |
| Ubuntu 5.19.0-50 generic (package 5.19.0-50.50, jammy) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 5.19.0-1027 azure (package 5.19.0-1027.30~22.04.2, jammy) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 5.19.0-1029 aws (package 5.19.0-1029.30~22.04.1, jammy) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 5.19.0-1030 gcp (package 5.19.0-1030.32~22.04.1, jammy) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.2.0-39 generic (package 6.2.0-39.40~22.04.1, jammy) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.2.0-1018 aws (package 6.2.0-1018.18~22.04.1, jammy) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.2.0-1019 azure (package 6.2.0-1019.19~22.04.1, jammy) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.2.0-1021 gcp (package 6.2.0-1021.23~22.04.1, jammy) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.5.0-45 generic (package 6.5.0-45.45~22.04.1, jammy) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.5.0-1024 aws (package 6.5.0-1024.24~22.04.1, jammy) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.5.0-1025 azure (package 6.5.0-1025.26~22.04.1, jammy) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.5.0-1025 gcp (package 6.5.0-1025.27~22.04.1, jammy) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.8.0-31 generic (package 6.8.0-31.31, noble) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.8.0-149 lowlatency (package 6.8.0-149.149.1~22.04.1, jammy) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.8.0-1068 oracle (package 6.8.0-1068.72, noble) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.8.0-1070 aws (package 6.8.0-1070.76~22.04.1, jammy) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.8.0-1073 azure (package 6.8.0-1073.82, noble) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.8.0-1074 gcp (package 6.8.0-1074.82, noble) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.11.0-29 generic (package 6.11.0-29.29~24.04.1, noble) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.11.0-1014 aws (package 6.11.0-1014.15~24.04.1, noble) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.11.0-1017 gcp (package 6.11.0-1017.17~24.04.1, noble) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.11.0-1018 azure (package 6.11.0-1018.18~24.04.1, noble) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.14.0-37 generic (package 6.14.0-37.37~24.04.1, noble) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.14.0-1017 azure (package 6.14.0-1017.17~24.04.1, noble) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.14.0-1018 aws (package 6.14.0-1018.18~24.04.1, noble) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.14.0-1021 gcp (package 6.14.0-1021.22~24.04.1, noble) | 431 | 0 | as read | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.17.0-42 generic (package 6.17.0-42.42) | 431 | 0 | as read (exit: one more after it) | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.17.0-1020 aws (package 6.17.0-1020.20~24.04.1, noble) | 431 | 0 | as read (exit: one more after it) | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.17.0-1022 azure (package 6.17.0-1022.22) | 431 | 0 | as read (exit: one more after it) | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.17.0-1022 gcp (package 6.17.0-1022.25) | 431 | 0 | as read (exit: one more after it) | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Test VM 6.18.44 (its own /sys/kernel/btf/vmlinux) | 424 | 0 | as read (exit: one more after it) | yes | yes | no | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 7.0.0-14 generic (package 7.0.0-14.14) | 431 | 0 | as read (exit: one more after it) | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 7.0.0-44 generic (package 7.0.0-44.44) | 431 | 0 | as read (exit: one more after it) | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 7.0.0-1018 aws (package 7.0.0-1018.19~24.04.1, noble) | 431 | 0 | as read (exit: one more after it) | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 7.0.0-1018 gcp (package 7.0.0-1018.20~24.04.1, noble) | 431 | 0 | as read (exit: one more after it) | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 7.0.0-1020 azure (package 7.0.0-1020.21~24.04.2, noble) | 431 | 0 | as read (exit: one more after it) | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |


Summary: 36 ready/full, 9 ready/lite, 1 degraded/lite, 1 cannot_run/unavailable (result/snapshot).

Not in this table, because the package hosts tried for them cannot be reached from the sandbox (Debian's, AlmaLinux's, Amazon's, the kernel.org mirrors): RHEL and its rebuilds, Amazon Linux, Debian, Arch, CachyOS. One command on a host of each kind gives its row: `sudo ./sensor/bin/cw-kern --check-btf /sys/kernel/btf/vmlinux`.
