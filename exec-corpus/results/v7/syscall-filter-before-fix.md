Finding 2. The v6 binaries through the rows of sensor-security/sensor-diagnostics.sh in which a system-call filter answers for the kernel.
With EPERM as the answer, as the unit had it until kit v6 and as it applies to faccessat2 under systemd 246 and older, v6 fails. With ENOSYS, which the unit
names now, v6 runs as well: that row is the control. The final build passes all three (diagnostics.md).

| Check | Result | Detail |
|---|---|---|
| cw-kern --check with faccessat2 answered by EPERM: it finds the kernel's BTF all the same | FAIL | exit 11; kernel BTF             MISSING  /sys/kernel/btf/vmlinux; hint: /sys/kernel/btf/vmlinux is missing: the kernel must be built wit |
| the sensor with faccessat2, pidfd_open, pidfd_send_signal, rseq answered by EPERM: it starts with everything, sees its own events and stops in order | FAIL | did not start, exit 11: cmdwatchd: cw-kern could not start (exit 11): cannot run on this kernel: the kernel has no BTF cmdwatchd: the sensor did not start. '/opt/kitcheck-v6b/linux-sensor-kit/sensor/bin/cmdwatchd --doctor' c |
| the sensor with faccessat2, pidfd_open, pidfd_send_signal, rseq answered by ENOSYS: it starts with everything, sees its own events and stops in order | PASS | self-checks passed 1 failed 0; modules missing: ''; exit 0, last heartbeat: stop |
