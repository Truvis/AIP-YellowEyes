# Sensor lifecycle

**5 checks: 5 pass, 0 fail.**

| Part | Check | Result | Detail |
|---|---|---|---|
| chaos | 40 rounds: nothing left behind, output sound, goodbye written | PASS | seed 14017; ways: {'hup': 4, 'hup-kern': 5, 'int': 5, 'kill-daemon': 10, 'kill-kern': 3, 'pause-term': 5, 'term': 6, 'term-kern': 1, 'usr-term': 1}; 35 rounds got as far as the start heartbeat, 5 were ended before it |
| soak | open descriptors do not grow | PASS | yelloweyed 10 to 10, ye-kern 31 to 31 over 25 samples |
| soak | memory does not grow under steady load | PASS | yelloweyed RSS 8.4 MB early, 9.6 MB late, 9.6 MB after the load; ye-kern 19.0 MB early, 19.0 MB late |
| soak | the process cache shrinks again when the load stops | PASS | CacheSize 101 at start, 370 at most, 122 at the end; evictions 0 |
| soak | nothing lost, every self-check passed | PASS | 7153 events; KernelDropped 0, Unaccounted 0, DecodeErrors 0, OutputErrors 0, self-checks passed 20, failed 0, rate limited 0 |
