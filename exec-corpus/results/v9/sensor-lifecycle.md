# Sensor lifecycle

**5 checks: 5 pass, 0 fail.**

| Part | Check | Result | Detail |
|---|---|---|---|
| chaos | 40 rounds: nothing left behind, output sound, goodbye written | PASS | seed 47; ways: {'hup': 2, 'hup-kern': 4, 'int': 8, 'kill-daemon': 5, 'kill-kern': 2, 'pause-term': 5, 'term': 4, 'term-kern': 7, 'usr-term': 3}; 37 rounds got as far as the start heartbeat, 3 were ended before it |
| soak | open descriptors do not grow | PASS | yelloweyed 10 to 10, ye-kern 26 to 26 over 25 samples |
| soak | memory does not grow under steady load | PASS | yelloweyed RSS 6.0 MB early, 7.2 MB late, 7.5 MB after the load; ye-kern 17.9 MB early, 17.9 MB late |
| soak | the process cache shrinks again when the load stops | PASS | CacheSize 81 at start, 352 at most, 97 at the end; evictions 0 |
| soak | nothing lost, every self-check passed | PASS | 6839 events; KernelDropped 0, Unaccounted 0, DecodeErrors 0, OutputErrors 0, self-checks passed 20, failed 0, rate limited 0 |
