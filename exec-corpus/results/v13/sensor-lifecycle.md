PASS chaos: 40 rounds: nothing left behind, output sound, goodbye written: seed 30556; ways: {'hup': 3, 'hup-kern': 3, 'int': 3, 'kill-daemon': 8, 'kill-kern': 9, 'pause-term': 5, 'term': 3, 'term-kern': 2, 'usr-term': 4}; 38 rounds got as far as the start heartbeat, 2 were ended before it
PASS soak: open descriptors do not grow: yelloweyed 10 to 10, ye-kern 31 to 31 over 25 samples
PASS soak: memory does not grow under steady load: yelloweyed RSS 12.8 MB early, 17.5 MB late, 19.1 MB after the load; ye-kern 20.5 MB early, 20.5 MB late
PASS soak: the process cache shrinks again when the load stops: CacheSize 110 at start, 378 at most, 129 at the end; evictions 0
PASS soak: nothing lost, every self-check passed: 8722 events; KernelDropped 0, Unaccounted 0, DecodeErrors 0, OutputErrors 0, self-checks passed 20, failed 0, rate limited 0

5 checks: 5 pass, 0 fail
