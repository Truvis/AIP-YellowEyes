PASS chaos: 40 rounds: nothing left behind, output sound, goodbye written: seed 26097; ways: {'hup': 8, 'hup-kern': 3, 'int': 4, 'kill-daemon': 3, 'kill-kern': 9, 'pause-term': 4, 'term': 2, 'term-kern': 4, 'usr-term': 3}; 35 rounds got as far as the start heartbeat, 5 were ended before it
PASS soak: open descriptors do not grow: yelloweyed 10 to 10, ye-kern 31 to 31 over 25 samples
PASS soak: memory does not grow under steady load: yelloweyed RSS 13.3 MB early, 18.2 MB late, 20.2 MB after the load; ye-kern 19.9 MB early, 19.9 MB late
PASS soak: the process cache shrinks again when the load stops: CacheSize 110 at start, 380 at most, 127 at the end; evictions 0
PASS soak: nothing lost, every self-check passed: 8298 events; KernelDropped 0, Unaccounted 0, DecodeErrors 0, OutputErrors 0, self-checks passed 20, failed 0, rate limited 0

5 checks: 5 pass, 0 fail
