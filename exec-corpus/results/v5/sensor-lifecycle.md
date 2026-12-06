# Sensor lifecycle

**5 checks: 5 pass, 0 fail.**

| Part | Check | Result | Detail |
|---|---|---|---|
| chaos | 40 rounds: nothing left behind, output sound, goodbye written | PASS | seed 47; ways: {'hup': 2, 'int': 5, 'kill-daemon': 7, 'kill-kern': 8, 'pause-term': 4, 'term': 5, 'term-kern': 9}; 38 rounds got as far as the start heartbeat, 2 were ended before it |
| soak | open descriptors do not grow | PASS | cmdwatchd 9 to 9, cw-kern 26 to 26 over 25 samples |
| soak | memory does not grow under steady load | PASS | cmdwatchd RSS 5.6 MB early, 6.8 MB late, 7.1 MB after the load; cw-kern 28.7 MB early, 28.7 MB late |
| soak | the process cache shrinks again when the load stops | PASS | CacheSize 72 at start, 342 at most, 89 at the end; evictions 0 |
| soak | nothing lost, every self-check passed | PASS | 6895 events; KernelDropped 0, Unaccounted 0, DecodeErrors 0, OutputErrors 0, self-checks passed 20, failed 0, rate limited 0 |
