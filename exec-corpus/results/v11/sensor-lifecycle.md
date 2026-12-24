PASS chaos: 40 rounds: nothing left behind, output sound, goodbye written: seed 32406; ways: {'hup': 2, 'hup-kern': 4, 'int': 4, 'kill-daemon': 6, 'pause-term': 5, 'term': 7, 'term-kern': 7, 'usr-term': 5}; 30 rounds got as far as the start heartbeat, 10 were ended before it
PASS soak: open descriptors do not grow: yelloweyed 10 to 10, ye-kern 30 to 30 over 25 samples
PASS soak: memory does not grow under steady load: yelloweyed RSS 8.5 MB early, 9.7 MB late, 9.7 MB after the load; ye-kern 19.0 MB early, 19.0 MB late
PASS soak: the process cache shrinks again when the load stops: CacheSize 103 at start, 381 at most, 121 at the end; evictions 0
PASS soak: nothing lost, every self-check passed: 6540 events; KernelDropped 0, Unaccounted 0, DecodeErrors 0, OutputErrors 0, self-checks passed 20, failed 0, rate limited 0

5 checks: 5 pass, 0 fail
