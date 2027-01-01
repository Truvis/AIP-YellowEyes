# Loss accounting under pressure

| Run | Check | Result | Detail |
|---|---|---|---|
| ratelimit | FileCreated: written + lost = done | PASS | 1060 written + 48940 rate limited + 0 ring full = 50000; the process did 50000 |
| ratelimit | FileDeleted: written + lost = done | PASS | 1049 written + 48951 rate limited + 0 ring full = 50000; the process did 50000 |
| ratelimit | ReportId has no gap | PASS | 2129 events |
| ratelimit | nothing unaccounted, no decode or output errors | PASS | Unaccounted 0, DecodeErrors 0, OutputErrors 0 |
| ratelimit | the process that hit the limit is named | PASS | 1 rate_limit_started event(s) for pid 26734 (ye-acts) |
| ratelimit | the limit let the burst through and then held | PASS | 2110 file events written (burst 2000, then 500 per second; creates and deletes share one budget per process) |
| ratelimit | no ring-full loss at default settings | PASS |  |
| stalled | FileCreated: written + lost = done | PASS | 2802 written + 0 rate limited + 17198 ring full = 20000; the process did 20000 |
| stalled | FileDeleted: written + lost = done | PASS | 2802 written + 0 rate limited + 17198 ring full = 20000; the process did 20000 |
| stalled | ReportId has no gap | PASS | 5832 events |
| stalled | nothing unaccounted, no decode or output errors | PASS | Unaccounted 0, DecodeErrors 0, OutputErrors 0 |
| stalled | file events were dropped (the ring did fill) | PASS | ring high water 833696 of 1048576 bytes |
| stalled | no process event lost while the ring was full of file events | PASS | 100 ProcessCreated and 100 ProcessExited of 100 programs run; non-file records dropped: none |
| noreserve | FileCreated: written + lost = done | PASS | 3590 written + 0 rate limited + 16410 ring full = 20000; the process did 20000 |
| noreserve | FileDeleted: written + lost = done | PASS | 3589 written + 0 rate limited + 16411 ring full = 20000; the process did 20000 |
| noreserve | ReportId has no gap | PASS | 7208 events |
| noreserve | nothing unaccounted, no decode or output errors | PASS | Unaccounted 0, DecodeErrors 0, OutputErrors 0 |
| noreserve | file events were dropped (the ring did fill) | PASS | ring high water 1048568 of 1048576 bytes |
| noreserve | without the reserve, process events are lost too | PASS | 0 ProcessCreated of 100 programs run; dropped by kind: {'ProcessCreated': 101, 'ProcessExited': 101, 'Fork': 101, 'FileCreated': 16410, 'FileDeleted': 16411, 'FileModified': 1, 'SystemChange': 1} |
| noreserve | and that loss is counted as well | PASS | 0 written + 101 counted lost = 101; 100 programs run plus the load generator itself |
| swarm | FileCreated: written + lost = done | PASS | 2040 written + 9960 rate limited + 0 ring full = 12000; 40 processes did 12000 |
| swarm | FileDeleted: written + lost = done | PASS | 2001 written + 9999 rate limited + 0 ring full = 12000; 40 processes did 12000 |
| swarm | ReportId has no gap | PASS | 4148 events |
| swarm | nothing unaccounted, no decode or output errors | PASS | Unaccounted 0, DecodeErrors 0, OutputErrors 0 |
| swarm | every process of the swarm has its exit event | PASS | 40 ProcessExited of 40 processes |
| swarm | each process that hit the limit is named | PASS | 40 of 40 processes named in rate_limit_started |
| swarm | the limit is per process: a swarm gets one burst each | PASS | 4041 file events written by 40 processes, 101 each (burst 100, then 20 per second): 40 times what one process gets. Known and by design; --rate and --burst bound a process, not a user |

