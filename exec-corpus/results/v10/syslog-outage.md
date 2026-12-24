# Syslog outages

What a misbehaving syslog receiver costs. The files must stay complete in every case.

**53 checks: 53 pass, 0 fail.**

| Scenario | Check | Result | Detail |
|---|---|---|---|
| ok | the sensor starts | PASS | started: yes, 1.4 s to the first heartbeat (receives everything) |
| ok | files complete | PASS | 1866 events, ReportId 1 to 1866; nothing dropped before the output |
| ok | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| ok | syslog loss accounted for | PASS | 1866 of 1866 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| ok | delivery came back | PASS | newest ReportId received 1866 of 1866 |
| stall | the sensor starts | PASS | started: yes, 1.6 s to the first heartbeat (stops reading for 6 s; default queue) |
| stall | files complete | PASS | 1877 events, ReportId 1 to 1877; nothing dropped before the output |
| stall | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| stall | syslog loss accounted for | PASS | 1877 of 1877 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| stall | delivery came back | PASS | newest ReportId received 1877 of 1877 |
| stall-smallq | the sensor starts | PASS | started: yes, 1.0 s to the first heartbeat (stops reading for 6 s; queue of 256 messages) |
| stall-smallq | files complete | PASS | 1863 events, ReportId 1 to 1863; nothing dropped before the output |
| stall-smallq | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| stall-smallq | syslog loss accounted for | PASS | 1439 of 1863 received, 424 missing; the sensor counted 424 lost at exit (424 by its last heartbeat) |
| stall-smallq | delivery came back | PASS | newest ReportId received 1863 of 1863 |
| restart | the sensor starts | PASS | started: yes, 1.2 s to the first heartbeat (socket gone for 3 s) |
| restart | files complete | PASS | 1866 events, ReportId 1 to 1866; nothing dropped before the output |
| restart | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| restart | syslog loss accounted for | PASS | 1039 of 1866 received, 827 missing; the sensor counted 816 lost at exit (816 by its last heartbeat); up to 600 more can die with the receiver |
| restart | delivery came back | PASS | newest ReportId received 1866 of 1866 |
| late | the sensor starts | PASS | started: yes, 1.2 s to the first heartbeat (does not exist until 4 s after the sensor started) |
| late | files complete | PASS | 1864 events, ReportId 1 to 1864; nothing dropped before the output |
| late | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| late | syslog loss accounted for | PASS | 1165 of 1864 received, 699 missing; the sensor counted 699 lost at exit (699 by its last heartbeat) |
| late | delivery came back | PASS | newest ReportId received 1864 of 1864 |
| tcp-stall | the sensor starts | PASS | started: yes, 1.0 s to the first heartbeat (TCP, stops reading for 6 s; queue of 256) |
| tcp-stall | files complete | PASS | 1858 events, ReportId 1 to 1858; nothing dropped before the output |
| tcp-stall | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-stall | syslog loss accounted for | PASS | 1858 of 1858 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| tcp-stall | delivery came back | PASS | newest ReportId received 1858 of 1858 |
| tcp-restart | the sensor starts | PASS | started: yes, 1.6 s to the first heartbeat (TCP, gone for 3 s) |
| tcp-restart | files complete | PASS | 1869 events, ReportId 1 to 1869; nothing dropped before the output |
| tcp-restart | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-restart | syslog loss accounted for | PASS | 1506 of 1869 received, 363 missing; the sensor counted 347 lost at exit (347 by its last heartbeat); up to 4096 more can die with the receiver |
| tcp-restart | delivery came back | PASS | newest ReportId received 1869 of 1869 |
| tcp-deaf | the sensor starts | PASS | started: yes, 2.7 s to the first heartbeat (TCP port whose connects hang) |
| tcp-deaf | files complete | PASS | 1980 events, ReportId 1 to 1980; nothing dropped before the output |
| tcp-deaf | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-deaf | syslog loss accounted for | PASS | 0 of 1980 received, 1980 missing; the sensor counted 1980 lost at exit (1856 by its last heartbeat) |
| tcp-blackhole | the sensor starts | PASS | started: yes, 1.2 s to the first heartbeat (TCP target that refuses) |
| tcp-blackhole | files complete | PASS | 1896 events, ReportId 1 to 1896; nothing dropped before the output |
| tcp-blackhole | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| tcp-blackhole | syslog loss accounted for | PASS | 0 of 1896 received, 1896 missing; the sensor counted 1896 lost at exit (1895 by its last heartbeat) |
| udp-ok | the sensor starts | PASS | started: yes, 1.2 s to the first heartbeat (UDP, receives everything) |
| udp-ok | files complete | PASS | 1872 events, ReportId 1 to 1872; nothing dropped before the output |
| udp-ok | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| udp-ok | syslog loss accounted for | PASS | 1872 of 1872 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat) |
| udp-ok | delivery came back | PASS | newest ReportId received 1872 of 1872 |
| udp-restart | the sensor starts | PASS | started: yes, 1.0 s to the first heartbeat (UDP, port closed for 3 s) |
| udp-restart | files complete | PASS | 1879 events, ReportId 1 to 1879; nothing dropped before the output |
| udp-restart | heartbeat rhythm kept (1 s) | PASS | 20 heartbeats, longest pause 1.0 s |
| udp-restart | syslog loss never overstated (UDP: the sender cannot know it) | PASS | 1533 of 1879 received, 346 missing; the sensor counted 346 lost at exit (346 by its last heartbeat) |
| udp-restart | delivery came back | PASS | newest ReportId received 1879 of 1879 |
