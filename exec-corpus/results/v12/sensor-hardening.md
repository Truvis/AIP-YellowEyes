# Sensor hardening checks

| Check | Result | Detail |
|---|---|---|
| started as root: yelloweyed holds no capability | PASS | uid 0, CapEff 0000000000000000, CapPrm 0000000000000000, CapInh 0000000000000000, CapAmb 0000000000000000, NoNewPrivs 1 |
| started as root: ye-kern holds no capability | PASS | uid 0, CapEff 0000000000000000, CapPrm 0000000000000000, CapInh 0000000000000000, CapAmb 0000000000000000, NoNewPrivs 1 |
| root cannot update or write-map the sensor's maps | PASS | 12 maps refused both; accepted: 0. The ring buffer cannot be frozen: see the next check |
| records taken from the ring by another process are reported | PASS | the other process took 464 records; the sensor reported Unaccounted=464 |
| started as yelloweye with CAP_BPF, CAP_PERFMON and CAP_AUDIT_READ: yelloweyed holds no capability | PASS | uid 996, CapEff 0000000000000000, CapPrm 0000000000000000, CapInh 0000000000000000, CapAmb 0000000000000000, NoNewPrivs 1 |
| started as yelloweye with CAP_BPF, CAP_PERFMON and CAP_AUDIT_READ: ye-kern holds no capability | PASS | uid 996, CapEff 0000000000000000, CapPrm 0000000000000000, CapInh 0000000000000000, CapAmb 0000000000000000, NoNewPrivs 1 |
| and it sees events (self-check) | PASS | SelfCheck=file:ok, Uid=996 |
| a process of the sensor's own account cannot read the memory of either program, where command lines are before secrets are removed | PASS | as yelloweye: yelloweyed: refused (Permission denied);ye-kern: refused (Permission denied); /proc/PID/mem belongs to: root root; the marker in the event file: 0 time(s), 5 command lines with the value removed |
| a crash leaves no core file, although core files were allowed and asked for: the loader ended by SIGSEGV, the daemon by SIGABRT | PASS | loader ended, the sensor's exit status 1; daemon ended, the sensor's exit status 134;  core files: none (kernel.core_pattern 'core') |
| CAP_BPF alone does not load the programs | PASS |  |
| CAP_PERFMON alone does not load the programs | PASS |  |
| ye-kern killed: the daemon reports it and exits non-zero | PASS | exit status 1, last heartbeat Reason=kern_exit |
| daemon killed: ye-kern exits and nothing stays loaded | PASS | ye-kern gone: PASS; ye_ maps still in the kernel: 0 |
| a symlink planted as the events file is not followed | PASS | target file size 0 bytes; the other output kept working (6 events on stdout) |
| full disk: every lost event is counted, and writing resumes | PASS | 0 KiB were left free; 821 events in the file + 760 counted lost = 1581; highest ReportId 1581; torn lines 1; all 50 events after space returned are there: yes; stderr said why 1 time(s) |
| nearly full disk, which is not filled any further: every lost event is counted, and writing resumes | PASS | 436 KiB were left free; 343 events in the file + 1239 counted lost = 1582; highest ReportId 1582; torn lines 0; all 50 events after space returned are there: yes; stderr said why 2 time(s) |
| every syscall the sensor makes is allowed by the unit's SystemCallFilter | PASS | 65 distinct syscalls used; filter '@system-service bpf perf_event_open
~@aio @keyring'; outside the filter: none |
| systemd-analyze security rates the unit | PASS | Overall exposure level for yelloweyed.service: 1.6 OK :-) |

Failures: 0
