PASS chaos: 40 rounds: nothing left behind, output sound, goodbye written: seed 3903; ways: {'hup': 2, 'hup-kern': 6, 'int': 3, 'kill-daemon': 5, 'kill-kern': 7, 'pause-term': 6, 'term': 4, 'term-kern': 3, 'usr-term': 4}; 34 rounds got as far as the start heartbeat, 6 were ended before it
PASS soak: open descriptors do not grow: yelloweyed 10 to 10, ye-kern 31 to 31 over 25 samples
PASS soak: memory does not grow under steady load: yelloweyed RSS 13.4 MB early, 18.0 MB late, 20.3 MB after the load; ye-kern 20.5 MB early, 20.5 MB late
PASS soak: the process cache shrinks again when the load stops: CacheSize 108 at start, 376 at most, 127 at the end; evictions 0
PASS soak: nothing lost, every self-check passed: 8999 events; KernelDropped 0, Unaccounted 0, DecodeErrors 0, OutputErrors 0, self-checks passed 20, failed 0, rate limited 0
PASS verify-entry: ten stops under a steady flow of calls: none is taken for faked: 10 of 10 rounds with events; false reports at the stop: 0; at the start, about calls already under way: 0

6 checks: 6 pass, 0 fail
