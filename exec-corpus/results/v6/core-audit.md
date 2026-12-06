# Which kernels the programs fit: relocation audit

Sensor: cw-kern 0.3.0, kernel programs `cmdwatch.bpf.o` (unchanged since kit v4). Run on 2026-11-23 on the test VM.

## What was done

The kernel programs are compiled once and adjusted at load time to the kernel they meet (CO-RE): every field offset and type they use is looked up in that kernel's type information (BTF). A kernel whose layout lacks one of those fields cannot run them. This audit lets libbpf do that lookup against the BTF of kernels other than the one the tests run on, with the kit's own tool:

```
cw-kern --check-btf FILE --json --verify-entry
```

It reads the features a kernel offers from its BTF (helpers are listed there as functions, tracepoints as `btf_trace_*` types), decides from them which programs can run (the same rules the loader applies at start; `cw-kern --self-test` checks them), relocates those programs against the file and reports every lookup that does not resolve. The programs are then offered to the running kernel only so that libbpf goes through its relocation step; nothing is attached, and what the running kernel says about programs laid out for another kernel is ignored.

A second pass with a scratch tool (not in the kit) relocated all nine programs against every file, whether or not that kernel could run them: 431 lookups each, 0 unresolved on all twelve kernels from 5.8 to 7.0, 23 unresolved on the 5.4 control.

## The BTF files

Not shipped with the kit (third-party data, about 5 to 7 MB each). Sources:

- Ubuntu kernel image packages from `archive.ubuntu.com`: `linux-image-unsigned-<version>-generic_<version>_amd64.deb` for 5.15.0-25.25, 5.19.0-50.50, 6.2.0-39.40~22.04.1, 6.5.0-45.45~22.04.1, 6.8.0-31.31, 6.11.0-29.29~24.04.1, 6.14.0-37.37~24.04.1, 6.17.0-42.42, 7.0.0-14.14 and 7.0.0-44.44. The `.BTF` section was cut out of the kernel image in each.
- BTFHub archive (`github.com/aquasecurity/btfhub-archive`): `5.8.0-63-generic.btf` (Ubuntu) and `5.4.17-2102.201.3.el8uek.x86_64.btf` (Oracle UEK, as a control that must fail).
- The test VM's own `/sys/kernel/btf/vmlinux` (6.18.44).

Mirrors for RHEL, AlmaLinux, Debian, SUSE, Amazon Linux and Arch were not reachable from the test VM, so none of their kernels is in this table.

## Result

| Kernel BTF | Relocations checked | Unresolved | Ring buffer (5.8) | Task storage (5.11) | copy_from_user_task (5.18) | Module loads | Modules that would run | Programs missing | Snapshot | Result | Exit |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Oracle UEK 5.4.17 (BTFHub archive; control: too old) | 234 | 12 | no | no | no | no | none | cw_exec,cw_fork,cw_exit,cw_sys_exit,cw_sys_enter,cw_tcp_state,cw_kmod | - | cannot_run | 12 |
| Ubuntu 5.8.0-63 (BTFHub archive) | 370 | 0 | yes | no | no | yes | process,network,kernel | cw_sys_exit,cw_sys_enter | lite | degraded | 3 |
| Ubuntu 5.15.0-25 (kernel image package) | 386 | 0 | yes | yes | no | yes | process,file,network,kernel | none | lite | ready | 0 |
| Ubuntu 5.19.0-50 (kernel image package) | 431 | 0 | yes | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.2.0-39 (kernel image package) | 431 | 0 | yes | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.5.0-45 (kernel image package) | 431 | 0 | yes | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.8.0-31 (kernel image package) | 431 | 0 | yes | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.11.0-29 (kernel image package) | 431 | 0 | yes | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.14.0-37 (kernel image package) | 431 | 0 | yes | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 6.17.0-42 (kernel image package) | 431 | 0 | yes | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| 6.18.44 (the test VM, /sys/kernel/btf/vmlinux) | 424 | 0 | yes | yes | yes | no | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 7.0.0-14 (kernel image package) | 431 | 0 | yes | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |
| Ubuntu 7.0.0-44 (kernel image package) | 431 | 0 | yes | yes | yes | yes | process,file,network,kernel | none | full | ready | 0 |

"Relocations checked" is lower where fewer programs can run: on 5.8 the two syscall programs are left out (no task storage for tracing programs before 5.11) and so is the full snapshot, on 5.15 only the full snapshot (no `bpf_copy_from_user_task` before 5.18), and the test VM's kernel has no module support, which leaves out the module-load program. `--verify-entry` was passed so that the entry-marking program is part of the check.

To repeat this for a kernel of your own, see `sensor/TROUBLESHOOTING.md`, section 5: it takes a copy of `/sys/kernel/btf/vmlinux` from one host.

## What this does and does not show

It shows that on these kernels every field and type the programs read exists, so the loader will get as far as the verifier. It does not show that the verifier accepts them there, or that the events arrive: only the 6.18 kernel of the test VM ran the programs. The verifier differs between versions, and Ubuntu kernels carry their own patches. The first start on each new kernel line should be `cmdwatchd --doctor`, whose live test answers the question this audit cannot.
