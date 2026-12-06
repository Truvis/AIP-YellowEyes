# Syscall tax (syscall-tax)

Kernel 6.18.44-fc-v726, 2 CPUs, 13 interleaved passes of 3,000,000 calls, pinned to one CPU. `null` is getpid(); `read` is a 1-byte read of /dev/zero.

| Workload | Configuration | min ns/call | median | max | added (min vs min) | added (median of per-pass differences, with quartiles) |
|---|---|---|---|---|---|---|
| null | no sensor | 112.5 | 117.1 | 120.9 | +0.0 ns | +0.0 ns (+0.0 to +0.0) |
| null | process only | 97.6 | 116.8 | 138.3 | -14.9 ns | -1.9 ns (-4.4 to +5.6) |
| null | all modules | 106.1 | 138.7 | 146.9 | -6.4 ns | +18.3 ns (+13.2 to +24.1) |
| null | all modules + --verify-entry | 115.8 | 151.5 | 173.5 | +3.3 ns | +35.1 ns (+26.2 to +40.3) |
| read | no sensor | 115.4 | 151.3 | 187.5 | +0.0 ns | +0.0 ns (+0.0 to +0.0) |
| read | process only | 131.0 | 151.8 | 169.7 | +15.6 ns | -1.3 ns (-12.9 to +4.7) |
| read | all modules | 127.8 | 163.3 | 173.0 | +12.4 ns | +9.7 ns (-1.2 to +13.5) |
| read | all modules + --verify-entry | 147.0 | 172.7 | 195.1 | +31.6 ns | +13.4 ns (+7.2 to +26.2) |
