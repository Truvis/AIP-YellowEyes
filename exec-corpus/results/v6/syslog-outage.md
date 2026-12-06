# Syslog outages

What a misbehaving syslog receiver costs. The files must stay complete in every case.

**53 checks: 53 pass, 0 fail.**

| Scenario | Check | Result | Detail |
|---|---|---|---|
| ok | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (receives everything) |
| ok | files complete | PASS | 1858 events, ReportId 1 to 1858; nothing dropped before the output |
| ok | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| ok | syslog loss accounted for | PASS | 1858 of 1858 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| ok | delivery came back | PASS | newest ReportId received 1858 of 1858 |
| stall | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (stops reading for 6 s; default queue) |
| stall | files complete | PASS | 1856 events, ReportId 1 to 1856; nothing dropped before the output |
| stall | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| stall | syslog loss accounted for | PASS | 1856 of 1856 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| stall | delivery came back | PASS | newest ReportId received 1856 of 1856 |
| stall-smallq | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (stops reading for 6 s; queue of 256 messages) |
| stall-smallq | files complete | PASS | 1863 events, ReportId 1 to 1863; nothing dropped before the output |
| stall-smallq | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| stall-smallq | syslog loss accounted for | PASS | 1424 of 1863 received, 439 missing; the sensor counted 439 lost at exit (439 by its last heartbeat) |
| stall-smallq | delivery came back | PASS | newest ReportId received 1863 of 1863 |
| restart | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (socket gone for 3 s) |
| restart | files complete | PASS | 1864 events, ReportId 1 to 1864; nothing dropped before the output |
| restart | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| restart | syslog loss accounted for | PASS | 1497 of 1864 received, 367 missing; the sensor counted 357 lost at exit (357 by its last heartbeat); up to 600 more can die with the receiver |
| restart | delivery came back | PASS | newest ReportId received 1864 of 1864 |
| late | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (does not exist until 4 s after the sensor started) |
| late | files complete | PASS | 1866 events, ReportId 1 to 1866; nothing dropped before the output |
| late | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| late | syslog loss accounted for | PASS | 1147 of 1866 received, 719 missing; the sensor counted 719 lost at exit (719 by its last heartbeat) |
| late | delivery came back | PASS | newest ReportId received 1866 of 1866 |
| tcp-stall | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (TCP, stops reading for 6 s; queue of 256) |
| tcp-stall | files complete | PASS | 1858 events, ReportId 1 to 1858; nothing dropped before the output |
| tcp-stall | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-stall | syslog loss accounted for | PASS | 1858 of 1858 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| tcp-stall | delivery came back | PASS | newest ReportId received 1858 of 1858 |
| tcp-restart | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (TCP, gone for 3 s) |
| tcp-restart | files complete | PASS | 1873 events, ReportId 1 to 1873; nothing dropped before the output |
| tcp-restart | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-restart | syslog loss accounted for | PASS | 1522 of 1873 received, 351 missing; the sensor counted 350 lost at exit (350 by its last heartbeat); up to 4096 more can die with the receiver |
| tcp-restart | delivery came back | PASS | newest ReportId received 1873 of 1873 |
| tcp-deaf | the sensor starts | PASS | started: yes, 1.2 s to the first heartbeat (TCP port whose connects hang) |
| tcp-deaf | files complete | PASS | 1873 events, ReportId 1 to 1873; nothing dropped before the output |
| tcp-deaf | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-deaf | syslog loss accounted for | PASS | 0 of 1873 received, 1873 missing; the sensor counted 1873 lost at exit (1753 by its last heartbeat) |
| tcp-blackhole | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (TCP target that refuses) |
| tcp-blackhole | files complete | PASS | 1881 events, ReportId 1 to 1881; nothing dropped before the output |
| tcp-blackhole | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-blackhole | syslog loss accounted for | PASS | 0 of 1881 received, 1881 missing; the sensor counted 1881 lost at exit (1880 by its last heartbeat) |
| udp-ok | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (UDP, receives everything) |
| udp-ok | files complete | PASS | 1859 events, ReportId 1 to 1859; nothing dropped before the output |
| udp-ok | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| udp-ok | syslog loss accounted for | PASS | 1859 of 1859 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| udp-ok | delivery came back | PASS | newest ReportId received 1859 of 1859 |
| udp-restart | the sensor starts | PASS | started: yes, 0.2 s to the first heartbeat (UDP, port closed for 3 s) |
| udp-restart | files complete | PASS | 1865 events, ReportId 1 to 1865; nothing dropped before the output |
| udp-restart | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| udp-restart | syslog loss never overstated (UDP: the sender cannot know it) | PASS | 1517 of 1865 received, 348 missing; the sensor counted 348 lost at exit (348 by its last heartbeat) |
| udp-restart | delivery came back | PASS | newest ReportId received 1865 of 1865 |
