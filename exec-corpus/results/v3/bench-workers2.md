
Exec storm: fork + execv of /usr/bin/true, 10000 execs per run in 2 parallel loop(s), 3 runs per row (median rate; mean CPU). 2 CPUs, kernel 6.18.44-fc-v726.

Extra in-kernel time is the children's sys time per exec minus the no-observer row: the cost every process pays on the exec path. Observer CPU is the observer's own processes. System busy includes both.

| Observer | Execs/s | vs none | Extra in-kernel time per exec | Observer CPU per 1k execs | System busy per 1k execs | Captured of N | Lost (reported) |
|---|---|---|---|---|---|---|---|
| no observer | 2,153 | 1.00x |  | 0 ms | 885 ms | n/a | n/a |
| auditd, execve rule, backlog_limit 64 | 1,729 | 0.80x | +24 us | 102 ms | 1074 ms | 10000, 10000, 10000 | 0, 0, 0 |
| auditd, execve rule, backlog_limit 8192 | 1,807 | 0.84x | +22 us | 102 ms | 1052 ms | 10000, 10000, 10000 | 0, 0, 0 |
| eBPF printf per exec (bpftrace, perf buffer) | 2,014 | 0.94x | +13 us | 23 ms | 966 ms | 10000, 10000, 10000 | 0, 0, 0 |
| eBPF in-kernel count only (bpftrace map) | 2,182 | 1.01x | -7 us | 0 ms | 869 ms | 10000, 10000, 10000 | 0, 0, 0 |
| snoopy via /etc/ld.so.preload | 1,737 | 0.81x | +61 us | 0 ms | 1111 ms | 10000, 10000, 10000 | n/a |
| fixture sensor (bpftrace -> python -> JSONL) | 1,724 | 0.80x | +24 us | 158 ms | 1121 ms | 10000, 10000, 10000 | n/a |

(results in /var/lib/exec-corpus/bench)
