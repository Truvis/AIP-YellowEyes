# Syslog outages

What a misbehaving syslog receiver costs. The files must stay complete in every case.

**53 checks: 53 pass, 0 fail.**

| Scenario | Check | Result | Detail |
|---|---|---|---|
| ok | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (receives everything) |
| ok | files complete | PASS | 1856 events, ReportId 1 to 1856; nothing dropped before the output |
| ok | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| ok | syslog loss accounted for | PASS | 1856 of 1856 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| ok | delivery came back | PASS | newest ReportId received 1856 of 1856 |
| stall | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (stops reading for 6 s; default queue) |
| stall | files complete | PASS | 1888 events, ReportId 1 to 1888; nothing dropped before the output |
| stall | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| stall | syslog loss accounted for | PASS | 1888 of 1888 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| stall | delivery came back | PASS | newest ReportId received 1888 of 1888 |
| stall-smallq | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (stops reading for 6 s; queue of 256 messages) |
| stall-smallq | files complete | PASS | 1867 events, ReportId 1 to 1867; nothing dropped before the output |
| stall-smallq | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| stall-smallq | syslog loss accounted for | PASS | 1439 of 1867 received, 428 missing; the sensor counted 428 lost at exit (428 by its last heartbeat) |
| stall-smallq | delivery came back | PASS | newest ReportId received 1867 of 1867 |
| restart | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (socket gone for 3 s) |
| restart | files complete | PASS | 1909 events, ReportId 1 to 1909; nothing dropped before the output |
| restart | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| restart | syslog loss accounted for | PASS | 1531 of 1909 received, 378 missing; the sensor counted 378 lost at exit (378 by its last heartbeat); up to 600 more can die with the receiver |
| restart | delivery came back | PASS | newest ReportId received 1909 of 1909 |
| late | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (does not exist until 4 s after the sensor started) |
| late | files complete | PASS | 1874 events, ReportId 1 to 1874; nothing dropped before the output |
| late | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| late | syslog loss accounted for | PASS | 1151 of 1874 received, 723 missing; the sensor counted 723 lost at exit (723 by its last heartbeat) |
| late | delivery came back | PASS | newest ReportId received 1874 of 1874 |
| tcp-stall | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (TCP, stops reading for 6 s; queue of 256) |
| tcp-stall | files complete | PASS | 1860 events, ReportId 1 to 1860; nothing dropped before the output |
| tcp-stall | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-stall | syslog loss accounted for | PASS | 1860 of 1860 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| tcp-stall | delivery came back | PASS | newest ReportId received 1860 of 1860 |
| tcp-restart | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (TCP, gone for 3 s) |
| tcp-restart | files complete | PASS | 1869 events, ReportId 1 to 1869; nothing dropped before the output |
| tcp-restart | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-restart | syslog loss accounted for | PASS | 1508 of 1869 received, 361 missing; the sensor counted 360 lost at exit (360 by its last heartbeat); up to 4096 more can die with the receiver |
| tcp-restart | delivery came back | PASS | newest ReportId received 1869 of 1869 |
| tcp-deaf | the sensor starts | PASS | started: yes, 1.2 s to the first heartbeat (TCP port whose connects hang) |
| tcp-deaf | files complete | PASS | 1869 events, ReportId 1 to 1869; nothing dropped before the output |
| tcp-deaf | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-deaf | syslog loss accounted for | PASS | 0 of 1869 received, 1869 missing; the sensor counted 1869 lost at exit (1749 by its last heartbeat) |
| tcp-blackhole | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (TCP target that refuses) |
| tcp-blackhole | files complete | PASS | 1885 events, ReportId 1 to 1885; nothing dropped before the output |
| tcp-blackhole | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-blackhole | syslog loss accounted for | PASS | 0 of 1885 received, 1885 missing; the sensor counted 1885 lost at exit (1884 by its last heartbeat) |
| udp-ok | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (UDP, receives everything) |
| udp-ok | files complete | PASS | 1857 events, ReportId 1 to 1857; nothing dropped before the output |
| udp-ok | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| udp-ok | syslog loss accounted for | PASS | 1857 of 1857 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| udp-ok | delivery came back | PASS | newest ReportId received 1857 of 1857 |
| udp-restart | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (UDP, port closed for 3 s) |
| udp-restart | files complete | PASS | 1864 events, ReportId 1 to 1864; nothing dropped before the output |
| udp-restart | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| udp-restart | syslog loss never overstated (UDP: the sender cannot know it) | PASS | 1507 of 1864 received, 357 missing; the sensor counted 357 lost at exit (357 by its last heartbeat) |
| udp-restart | delivery came back | PASS | newest ReportId received 1864 of 1864 |
