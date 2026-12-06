# Sensor hardening checks

| Check | Result | Detail |
|---|---|---|
| started as root: cmdwatchd holds no capability | PASS | uid 0, CapEff 0000000000000000, CapPrm 0000000000000000, CapInh 0000000000000000, CapAmb 0000000000000000, NoNewPrivs 1 |
| started as root: cw-kern holds no capability | PASS | uid 0, CapEff 0000000000000000, CapPrm 0000000000000000, CapInh 0000000000000000, CapAmb 0000000000000000, NoNewPrivs 1 |
| root cannot update or write-map the sensor's maps | PASS | 9 maps refused both; accepted: 0. The ring buffer cannot be frozen: see the next check |
| records taken from the ring by another process are reported | PASS | the other process took 421 records; the sensor reported Unaccounted=421 |
| started as cmdwatch with CAP_BPF + CAP_PERFMON: cmdwatchd holds no capability | PASS | uid 994, CapEff 0000000000000000, CapPrm 0000000000000000, CapInh 0000000000000000, CapAmb 0000000000000000, NoNewPrivs 1 |
| started as cmdwatch with CAP_BPF + CAP_PERFMON: cw-kern holds no capability | PASS | uid 994, CapEff 0000000000000000, CapPrm 0000000000000000, CapInh 0000000000000000, CapAmb 0000000000000000, NoNewPrivs 1 |
| and it sees events (self-check) | PASS | SelfCheck=file:ok, Uid=994 |
| CAP_BPF alone does not load the programs | PASS |  |
| CAP_PERFMON alone does not load the programs | PASS |  |
| cw-kern killed: the daemon reports it and exits non-zero | PASS | exit status 1, last heartbeat Reason=kern_exit |
| daemon killed: cw-kern exits and nothing stays loaded | PASS | cw-kern gone: PASS; cw_ maps still in the kernel: 0 |
| a symlink planted as the events file is not followed | PASS | target file size 0 bytes; the other output kept working (7 events on stdout) |
| full disk: every lost event is counted, and writing resumes | PASS | 201 events in the file + 1380 counted lost = 1581; highest ReportId 1581; torn lines 1; all 50 events after space returned are there: yes; stderr said 'no space left' 1 time(s) |
| every syscall the sensor makes is allowed by the unit's SystemCallFilter | PASS | 60 distinct syscalls used; filter '@system-service bpf'; outside the filter: none |
| systemd-analyze security rates the unit | PASS | Overall exposure level for cmdwatchd.service: 0.9 SAFE :-} |

Failures: 0
