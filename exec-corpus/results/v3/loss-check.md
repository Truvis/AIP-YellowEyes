| Hook shape | Opens/s during run | Events delivered | Lost (bpftrace reports) |
|---|---|---|---|
| no observer | 1506902 | n/a | n/a |
| printf per event, default perf buffer (64 pages/CPU) | 411743 | 1941090 of 2000000 | 58910 |
| printf per event, perf buffer 1024 pages/CPU | 316270 | 2000000 of 2000000 | 0 |
| in-kernel count, nothing sent per event | 1238871 | 2000002 of 2000000 | 0 |
