# Syslog outages

What a misbehaving syslog receiver costs. The files must stay complete in every case.

**53 checks: 53 pass, 0 fail.**

| Scenario | Check | Result | Detail |
|---|---|---|---|
| ok | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (receives everything) |
| ok | files complete | PASS | 2098 events, ReportId 1 to 2098; nothing dropped before the output |
| ok | heartbeat rhythm kept (1 s) | PASS | 19 heartbeats, longest pause 1.0 s |
| ok | syslog loss accounted for | PASS | 2098 of 2098 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| ok | delivery came back | PASS | newest ReportId received 2098 of 2098 |
| stall | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (stops reading for 6 s; default queue) |
| stall | files complete | PASS | 1893 events, ReportId 1 to 1893; nothing dropped before the output |
| stall | heartbeat rhythm kept (1 s) | PASS | 19 heartbeats, longest pause 1.0 s |
| stall | syslog loss accounted for | PASS | 1893 of 1893 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| stall | delivery came back | PASS | newest ReportId received 1893 of 1893 |
| stall-smallq | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (stops reading for 6 s; queue of 256 messages) |
| stall-smallq | files complete | PASS | 1887 events, ReportId 1 to 1887; nothing dropped before the output |
| stall-smallq | heartbeat rhythm kept (1 s) | PASS | 19 heartbeats, longest pause 1.0 s |
| stall-smallq | syslog loss accounted for | PASS | 1434 of 1887 received, 453 missing; the sensor counted 453 lost at exit (453 by its last heartbeat) |
| stall-smallq | delivery came back | PASS | newest ReportId received 1887 of 1887 |
| restart | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (socket gone for 3 s) |
| restart | files complete | PASS | 1865 events, ReportId 1 to 1865; nothing dropped before the output |
| restart | heartbeat rhythm kept (1 s) | PASS | 19 heartbeats, longest pause 1.0 s |
| restart | syslog loss accounted for | PASS | 1495 of 1865 received, 370 missing; the sensor counted 370 lost at exit (370 by its last heartbeat); up to 600 more can die with the receiver |
| restart | delivery came back | PASS | newest ReportId received 1865 of 1865 |
| late | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (does not exist until 4 s after the sensor started) |
| late | files complete | PASS | 1888 events, ReportId 1 to 1888; nothing dropped before the output |
| late | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| late | syslog loss accounted for | PASS | 1161 of 1888 received, 727 missing; the sensor counted 727 lost at exit (727 by its last heartbeat) |
| late | delivery came back | PASS | newest ReportId received 1888 of 1888 |
| tcp-stall | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (TCP, stops reading for 6 s; queue of 256) |
| tcp-stall | files complete | PASS | 3290 events, ReportId 1 to 3290; nothing dropped before the output |
| tcp-stall | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-stall | syslog loss accounted for | PASS | 3290 of 3290 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| tcp-stall | delivery came back | PASS | newest ReportId received 3290 of 3290 |
| tcp-restart | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (TCP, gone for 3 s) |
| tcp-restart | files complete | PASS | 1892 events, ReportId 1 to 1892; nothing dropped before the output |
| tcp-restart | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-restart | syslog loss accounted for | PASS | 1496 of 1892 received, 396 missing; the sensor counted 395 lost at exit (395 by its last heartbeat); up to 4096 more can die with the receiver |
| tcp-restart | delivery came back | PASS | newest ReportId received 1892 of 1892 |
| tcp-deaf | the sensor starts | PASS | started: yes, 1.2 s to the first heartbeat (TCP port whose connects hang) |
| tcp-deaf | files complete | PASS | 1869 events, ReportId 1 to 1869; nothing dropped before the output |
| tcp-deaf | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-deaf | syslog loss accounted for | PASS | 0 of 1869 received, 1869 missing; the sensor counted 1869 lost at exit (1777 by its last heartbeat) |
| tcp-blackhole | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (TCP target that refuses) |
| tcp-blackhole | files complete | PASS | 1881 events, ReportId 1 to 1881; nothing dropped before the output |
| tcp-blackhole | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-blackhole | syslog loss accounted for | PASS | 0 of 1881 received, 1881 missing; the sensor counted 1881 lost at exit (1880 by its last heartbeat) |
| udp-ok | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (UDP, receives everything) |
| udp-ok | files complete | PASS | 1858 events, ReportId 1 to 1858; nothing dropped before the output |
| udp-ok | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| udp-ok | syslog loss accounted for | PASS | 1858 of 1858 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| udp-ok | delivery came back | PASS | newest ReportId received 1858 of 1858 |
| udp-restart | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (UDP, port closed for 3 s) |
| udp-restart | files complete | PASS | 1862 events, ReportId 1 to 1862; nothing dropped before the output |
| udp-restart | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| udp-restart | syslog loss never overstated (UDP: the sender cannot know it) | PASS | 1507 of 1862 received, 355 missing; the sensor counted 342 lost at exit (342 by its last heartbeat) |
| udp-restart | delivery came back | PASS | newest ReportId received 1862 of 1862 |
