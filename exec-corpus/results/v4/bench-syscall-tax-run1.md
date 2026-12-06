# Syscall tax (syscall-tax)

Kernel 6.18.44-fc-v726, 2 CPUs, 13 interleaved passes of 3,000,000 calls, pinned to one CPU. `null` is getpid(); `read` is a 1-byte read of /dev/zero.

| Workload | Configuration | min ns/call | median | max | added (min vs min) | added (median of per-pass differences, with quartiles) |
|---|---|---|---|---|---|---|
| null | no sensor | 99.9 | 109.8 | 112.6 | +0.0 ns | +0.0 ns (+0.0 to +0.0) |
| null | process only | 87.2 | 109.9 | 128.4 | -12.7 ns | -0.6 ns (-4.4 to +3.5) |
| null | all modules | 105.0 | 122.3 | 138.1 | +5.1 ns | +13.2 ns (+1.7 to +17.7) |
| null | all modules + --verify-entry | 112.5 | 136.3 | 144.0 | +12.6 ns | +25.8 ns (+19.5 to +32.8) |
| read | no sensor | 124.3 | 141.7 | 155.8 | +0.0 ns | +0.0 ns (+0.0 to +0.0) |
| read | process only | 115.4 | 140.2 | 152.7 | -8.9 ns | -1.8 ns (-15.8 to +0.7) |
| read | all modules | 125.7 | 148.1 | 160.6 | +1.4 ns | +10.1 ns (-4.5 to +13.6) |
| read | all modules + --verify-entry | 134.7 | 164.1 | 176.2 | +10.4 ns | +22.1 ns (+13.0 to +27.5) |
