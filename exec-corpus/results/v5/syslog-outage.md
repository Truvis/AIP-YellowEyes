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
| stall | files complete | PASS | 1858 events, ReportId 1 to 1858; nothing dropped before the output |
| stall | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| stall | syslog loss accounted for | PASS | 1858 of 1858 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| stall | delivery came back | PASS | newest ReportId received 1858 of 1858 |
| stall-smallq | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (stops reading for 6 s; queue of 256 messages) |
| stall-smallq | files complete | PASS | 1861 events, ReportId 1 to 1861; nothing dropped before the output |
| stall-smallq | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| stall-smallq | syslog loss accounted for | PASS | 1441 of 1861 received, 420 missing; the sensor counted 420 lost at exit (420 by its last heartbeat) |
| stall-smallq | delivery came back | PASS | newest ReportId received 1861 of 1861 |
| restart | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (socket gone for 3 s) |
| restart | files complete | PASS | 1864 events, ReportId 1 to 1864; nothing dropped before the output |
| restart | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| restart | syslog loss accounted for | PASS | 1507 of 1864 received, 357 missing; the sensor counted 346 lost at exit (346 by its last heartbeat); up to 600 more can die with the receiver |
| restart | delivery came back | PASS | newest ReportId received 1864 of 1864 |
| late | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (does not exist until 4 s after the sensor started) |
| late | files complete | PASS | 1864 events, ReportId 1 to 1864; nothing dropped before the output |
| late | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| late | syslog loss accounted for | PASS | 1137 of 1864 received, 727 missing; the sensor counted 727 lost at exit (727 by its last heartbeat) |
| late | delivery came back | PASS | newest ReportId received 1864 of 1864 |
| tcp-stall | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (TCP, stops reading for 6 s; queue of 256) |
| tcp-stall | files complete | PASS | 1860 events, ReportId 1 to 1860; nothing dropped before the output |
| tcp-stall | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-stall | syslog loss accounted for | PASS | 1860 of 1860 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| tcp-stall | delivery came back | PASS | newest ReportId received 1860 of 1860 |
| tcp-restart | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (TCP, gone for 3 s) |
| tcp-restart | files complete | PASS | 1871 events, ReportId 1 to 1871; nothing dropped before the output |
| tcp-restart | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-restart | syslog loss accounted for | PASS | 1500 of 1871 received, 371 missing; the sensor counted 370 lost at exit (370 by its last heartbeat); up to 4096 more can die with the receiver |
| tcp-restart | delivery came back | PASS | newest ReportId received 1871 of 1871 |
| tcp-deaf | the sensor starts | PASS | started: yes, 1.2 s to the first heartbeat (TCP port whose connects hang) |
| tcp-deaf | files complete | PASS | 1872 events, ReportId 1 to 1872; nothing dropped before the output |
| tcp-deaf | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-deaf | syslog loss accounted for | PASS | 0 of 1872 received, 1872 missing; the sensor counted 1872 lost at exit (1757 by its last heartbeat) |
| tcp-blackhole | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (TCP target that refuses) |
| tcp-blackhole | files complete | PASS | 1881 events, ReportId 1 to 1881; nothing dropped before the output |
| tcp-blackhole | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-blackhole | syslog loss accounted for | PASS | 0 of 1881 received, 1881 missing; the sensor counted 1881 lost at exit (1880 by its last heartbeat) |
| udp-ok | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (UDP, receives everything) |
| udp-ok | files complete | PASS | 1856 events, ReportId 1 to 1856; nothing dropped before the output |
| udp-ok | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| udp-ok | syslog loss accounted for | PASS | 1856 of 1856 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| udp-ok | delivery came back | PASS | newest ReportId received 1856 of 1856 |
| udp-restart | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (UDP, port closed for 3 s) |
| udp-restart | files complete | PASS | 1864 events, ReportId 1 to 1864; nothing dropped before the output |
| udp-restart | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| udp-restart | syslog loss never overstated (UDP: the sender cannot know it) | PASS | 1495 of 1864 received, 369 missing; the sensor counted 358 lost at exit (358 by its last heartbeat) |
| udp-restart | delivery came back | PASS | newest ReportId received 1864 of 1864 |
