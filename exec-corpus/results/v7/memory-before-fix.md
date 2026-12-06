Finding 5. The v6 binaries (cmdwatchd ref-0.4.0, cw-kern 0.3.0) through the two rows of sensor-security/sensor-hardening.sh that were added for it.
The same rows on the final build are in sensor-hardening.md, where both pass.

| Check | Result | Detail |
|---|---|---|
| a process of the sensor's own account cannot read the memory of either program, where command lines are before secrets are removed | FAIL | as cmdwatch: cmdwatchd: READ 39432 KiB, the marker 14 time(s);cw-kern: READ 1616 KiB, the marker 4 time(s); /proc/PID/mem belongs to: cmdwatch cmdwatch; the marker in the event file: 0 time(s), 5 command lines with the value removed |
| a crash leaves no core file, although core files were allowed and asked for: the loader ended by SIGSEGV, the daemon by SIGABRT | FAIL | loader ended, the sensor's exit status 1; daemon ended, the sensor's exit status 134;  core files: core after the loader (1700 KiB, the marker 4 time(s)) core after the daemon (39592 KiB, the marker 16 time(s))  (kernel.core_pattern 'core') |
