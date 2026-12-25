PASS ok: the sensor starts: started: yes, 1.2 s to the first heartbeat (receives everything)
PASS ok: files complete: 1867 events, ReportId 1 to 1867; nothing dropped before the output
PASS ok: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS ok: syslog loss accounted for: 1867 of 1867 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat)
PASS ok: delivery came back: newest ReportId received 1867 of 1867
PASS stall: the sensor starts: started: yes, 1.2 s to the first heartbeat (stops reading for 6 s; default queue)
PASS stall: files complete: 1867 events, ReportId 1 to 1867; nothing dropped before the output
PASS stall: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS stall: syslog loss accounted for: 1867 of 1867 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat)
PASS stall: delivery came back: newest ReportId received 1867 of 1867
PASS stall-smallq: the sensor starts: started: yes, 1.0 s to the first heartbeat (stops reading for 6 s; queue of 256 messages)
PASS stall-smallq: files complete: 1871 events, ReportId 1 to 1871; nothing dropped before the output
PASS stall-smallq: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS stall-smallq: syslog loss accounted for: 1447 of 1871 received, 424 missing; the sensor counted 424 lost at exit (424 by its last heartbeat)
PASS stall-smallq: delivery came back: newest ReportId received 1871 of 1871
PASS restart: the sensor starts: started: yes, 1.2 s to the first heartbeat (socket gone for 3 s)
PASS restart: files complete: 1872 events, ReportId 1 to 1872; nothing dropped before the output
PASS restart: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS restart: syslog loss accounted for: 1515 of 1872 received, 357 missing; the sensor counted 357 lost at exit (357 by its last heartbeat); up to 600 more can die with the receiver
PASS restart: delivery came back: newest ReportId received 1872 of 1872
PASS late: the sensor starts: started: yes, 1.0 s to the first heartbeat (does not exist until 4 s after the sensor started)
PASS late: files complete: 1869 events, ReportId 1 to 1869; nothing dropped before the output
PASS late: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS late: syslog loss accounted for: 1170 of 1869 received, 699 missing; the sensor counted 699 lost at exit (699 by its last heartbeat)
PASS late: delivery came back: newest ReportId received 1869 of 1869
PASS tcp-stall: the sensor starts: started: yes, 1.4 s to the first heartbeat (TCP, stops reading for 6 s; queue of 256)
PASS tcp-stall: files complete: 1869 events, ReportId 1 to 1869; nothing dropped before the output
PASS tcp-stall: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS tcp-stall: syslog loss accounted for: 1869 of 1869 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat)
PASS tcp-stall: delivery came back: newest ReportId received 1869 of 1869
PASS tcp-restart: the sensor starts: started: yes, 1.0 s to the first heartbeat (TCP, gone for 3 s)
PASS tcp-restart: files complete: 1876 events, ReportId 1 to 1876; nothing dropped before the output
PASS tcp-restart: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS tcp-restart: syslog loss accounted for: 1511 of 1876 received, 365 missing; the sensor counted 349 lost at exit (349 by its last heartbeat); up to 4096 more can die with the receiver
PASS tcp-restart: delivery came back: newest ReportId received 1876 of 1876
PASS tcp-deaf: the sensor starts: started: yes, 2.3 s to the first heartbeat (TCP port whose connects hang)
PASS tcp-deaf: files complete: 1871 events, ReportId 1 to 1871; nothing dropped before the output
PASS tcp-deaf: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS tcp-deaf: syslog loss accounted for: 0 of 1871 received, 1871 missing; the sensor counted 1871 lost at exit (1722 by its last heartbeat)
PASS tcp-blackhole: the sensor starts: started: yes, 1.2 s to the first heartbeat (TCP target that refuses)
PASS tcp-blackhole: files complete: 1874 events, ReportId 1 to 1874; nothing dropped before the output
PASS tcp-blackhole: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS tcp-blackhole: syslog loss accounted for: 0 of 1874 received, 1874 missing; the sensor counted 1874 lost at exit (1873 by its last heartbeat)
PASS udp-ok: the sensor starts: started: yes, 1.2 s to the first heartbeat (UDP, receives everything)
PASS udp-ok: files complete: 1866 events, ReportId 1 to 1866; nothing dropped before the output
PASS udp-ok: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS udp-ok: syslog loss accounted for: 1866 of 1866 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat)
PASS udp-ok: delivery came back: newest ReportId received 1866 of 1866
PASS udp-restart: the sensor starts: started: yes, 1.2 s to the first heartbeat (UDP, port closed for 3 s)
PASS udp-restart: files complete: 1871 events, ReportId 1 to 1871; nothing dropped before the output
PASS udp-restart: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS udp-restart: syslog loss never overstated (UDP: the sender cannot know it): 1510 of 1871 received, 361 missing; the sensor counted 361 lost at exit (361 by its last heartbeat)
PASS udp-restart: delivery came back: newest ReportId received 1871 of 1871

53 checks: 53 pass, 0 fail
