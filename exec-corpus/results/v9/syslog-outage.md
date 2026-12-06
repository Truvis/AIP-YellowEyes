# Syslog outages

What a misbehaving syslog receiver costs. The files must stay complete in every case.

**53 checks: 53 pass, 0 fail.**

| Scenario | Check | Result | Detail |
|---|---|---|---|
| ok | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (receives everything) |
| ok | files complete | PASS | 1914 events, ReportId 1 to 1914; nothing dropped before the output |
| ok | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| ok | syslog loss accounted for | PASS | 1914 of 1914 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| ok | delivery came back | PASS | newest ReportId received 1914 of 1914 |
| stall | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (stops reading for 6 s; default queue) |
| stall | files complete | PASS | 1856 events, ReportId 1 to 1856; nothing dropped before the output |
| stall | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| stall | syslog loss accounted for | PASS | 1856 of 1856 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| stall | delivery came back | PASS | newest ReportId received 1856 of 1856 |
| stall-smallq | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (stops reading for 6 s; queue of 256 messages) |
| stall-smallq | files complete | PASS | 1890 events, ReportId 1 to 1890; nothing dropped before the output |
| stall-smallq | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| stall-smallq | syslog loss accounted for | PASS | 1438 of 1890 received, 452 missing; the sensor counted 452 lost at exit (452 by its last heartbeat) |
| stall-smallq | delivery came back | PASS | newest ReportId received 1890 of 1890 |
| restart | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (socket gone for 3 s) |
| restart | files complete | PASS | 1931 events, ReportId 1 to 1931; nothing dropped before the output |
| restart | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| restart | syslog loss accounted for | PASS | 1587 of 1931 received, 344 missing; the sensor counted 344 lost at exit (344 by its last heartbeat); up to 600 more can die with the receiver |
| restart | delivery came back | PASS | newest ReportId received 1931 of 1931 |
| late | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (does not exist until 4 s after the sensor started) |
| late | files complete | PASS | 1885 events, ReportId 1 to 1885; nothing dropped before the output |
| late | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| late | syslog loss accounted for | PASS | 1145 of 1885 received, 740 missing; the sensor counted 740 lost at exit (740 by its last heartbeat) |
| late | delivery came back | PASS | newest ReportId received 1885 of 1885 |
| tcp-stall | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (TCP, stops reading for 6 s; queue of 256) |
| tcp-stall | files complete | PASS | 1902 events, ReportId 1 to 1902; nothing dropped before the output |
| tcp-stall | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-stall | syslog loss accounted for | PASS | 1902 of 1902 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| tcp-stall | delivery came back | PASS | newest ReportId received 1902 of 1902 |
| tcp-restart | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (TCP, gone for 3 s) |
| tcp-restart | files complete | PASS | 2055 events, ReportId 1 to 2055; nothing dropped before the output |
| tcp-restart | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-restart | syslog loss accounted for | PASS | 1684 of 2055 received, 371 missing; the sensor counted 370 lost at exit (370 by its last heartbeat); up to 4096 more can die with the receiver |
| tcp-restart | delivery came back | PASS | newest ReportId received 2055 of 2055 |
| tcp-deaf | the sensor starts | PASS | started: yes, 1.2 s to the first heartbeat (TCP port whose connects hang) |
| tcp-deaf | files complete | PASS | 1915 events, ReportId 1 to 1915; nothing dropped before the output |
| tcp-deaf | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-deaf | syslog loss accounted for | PASS | 0 of 1915 received, 1915 missing; the sensor counted 1915 lost at exit (1795 by its last heartbeat) |
| tcp-blackhole | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (TCP target that refuses) |
| tcp-blackhole | files complete | PASS | 1957 events, ReportId 1 to 1957; nothing dropped before the output |
| tcp-blackhole | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-blackhole | syslog loss accounted for | PASS | 0 of 1957 received, 1957 missing; the sensor counted 1957 lost at exit (1956 by its last heartbeat) |
| udp-ok | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (UDP, receives everything) |
| udp-ok | files complete | PASS | 1874 events, ReportId 1 to 1874; nothing dropped before the output |
| udp-ok | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| udp-ok | syslog loss accounted for | PASS | 1874 of 1874 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| udp-ok | delivery came back | PASS | newest ReportId received 1874 of 1874 |
| udp-restart | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (UDP, port closed for 3 s) |
| udp-restart | files complete | PASS | 1862 events, ReportId 1 to 1862; nothing dropped before the output |
| udp-restart | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| udp-restart | syslog loss never overstated (UDP: the sender cannot know it) | PASS | 1520 of 1862 received, 342 missing; the sensor counted 342 lost at exit (342 by its last heartbeat) |
| udp-restart | delivery came back | PASS | newest ReportId received 1862 of 1862 |
