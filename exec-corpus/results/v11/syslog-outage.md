PASS ok: the sensor starts: started: yes, 1.0 s to the first heartbeat (receives everything)
PASS ok: files complete: 2076 events, ReportId 1 to 2076; nothing dropped before the output
PASS ok: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS ok: syslog loss accounted for: 2076 of 2076 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat)
PASS ok: delivery came back: newest ReportId received 2076 of 2076
PASS stall: the sensor starts: started: yes, 1.0 s to the first heartbeat (stops reading for 6 s; default queue)
PASS stall: files complete: 1976 events, ReportId 1 to 1976; nothing dropped before the output
PASS stall: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS stall: syslog loss accounted for: 1976 of 1976 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat)
PASS stall: delivery came back: newest ReportId received 1976 of 1976
PASS stall-smallq: the sensor starts: started: yes, 1.0 s to the first heartbeat (stops reading for 6 s; queue of 256 messages)
PASS stall-smallq: files complete: 1948 events, ReportId 1 to 1948; nothing dropped before the output
PASS stall-smallq: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS stall-smallq: syslog loss accounted for: 1481 of 1948 received, 467 missing; the sensor counted 467 lost at exit (467 by its last heartbeat)
PASS stall-smallq: delivery came back: newest ReportId received 1948 of 1948
PASS restart: the sensor starts: started: yes, 1.0 s to the first heartbeat (socket gone for 3 s)
PASS restart: files complete: 1937 events, ReportId 1 to 1937; nothing dropped before the output
PASS restart: heartbeat rhythm kept (1 s): 19 heartbeats, longest pause 1.0 s
PASS restart: syslog loss accounted for: 1559 of 1937 received, 378 missing; the sensor counted 378 lost at exit (378 by its last heartbeat); up to 600 more can die with the receiver
PASS restart: delivery came back: newest ReportId received 1937 of 1937
PASS late: the sensor starts: started: yes, 1.2 s to the first heartbeat (does not exist until 4 s after the sensor started)
PASS late: files complete: 1939 events, ReportId 1 to 1939; nothing dropped before the output
PASS late: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS late: syslog loss accounted for: 1230 of 1939 received, 709 missing; the sensor counted 709 lost at exit (709 by its last heartbeat)
PASS late: delivery came back: newest ReportId received 1939 of 1939
PASS tcp-stall: the sensor starts: started: yes, 1.0 s to the first heartbeat (TCP, stops reading for 6 s; queue of 256)
PASS tcp-stall: files complete: 1941 events, ReportId 1 to 1941; nothing dropped before the output
PASS tcp-stall: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS tcp-stall: syslog loss accounted for: 1941 of 1941 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat)
PASS tcp-stall: delivery came back: newest ReportId received 1941 of 1941
PASS tcp-restart: the sensor starts: started: yes, 1.0 s to the first heartbeat (TCP, gone for 3 s)
PASS tcp-restart: files complete: 1970 events, ReportId 1 to 1970; nothing dropped before the output
PASS tcp-restart: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS tcp-restart: syslog loss accounted for: 1617 of 1970 received, 353 missing; the sensor counted 349 lost at exit (349 by its last heartbeat); up to 4096 more can die with the receiver
PASS tcp-restart: delivery came back: newest ReportId received 1970 of 1970
PASS tcp-deaf: the sensor starts: started: yes, 2.1 s to the first heartbeat (TCP port whose connects hang)
PASS tcp-deaf: files complete: 1967 events, ReportId 1 to 1967; nothing dropped before the output
PASS tcp-deaf: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS tcp-deaf: syslog loss accounted for: 0 of 1967 received, 1967 missing; the sensor counted 1967 lost at exit (1843 by its last heartbeat)
PASS tcp-blackhole: the sensor starts: started: yes, 1.0 s to the first heartbeat (TCP target that refuses)
PASS tcp-blackhole: files complete: 1968 events, ReportId 1 to 1968; nothing dropped before the output
PASS tcp-blackhole: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS tcp-blackhole: syslog loss accounted for: 0 of 1968 received, 1968 missing; the sensor counted 1968 lost at exit (1967 by its last heartbeat)
PASS udp-ok: the sensor starts: started: yes, 1.0 s to the first heartbeat (UDP, receives everything)
PASS udp-ok: files complete: 1982 events, ReportId 1 to 1982; nothing dropped before the output
PASS udp-ok: heartbeat rhythm kept (1 s): 19 heartbeats, longest pause 1.0 s
PASS udp-ok: syslog loss accounted for: 1982 of 1982 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat)
PASS udp-ok: delivery came back: newest ReportId received 1982 of 1982
PASS udp-restart: the sensor starts: started: yes, 1.0 s to the first heartbeat (UDP, port closed for 3 s)
PASS udp-restart: files complete: 1934 events, ReportId 1 to 1934; nothing dropped before the output
PASS udp-restart: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS udp-restart: syslog loss never overstated (UDP: the sender cannot know it): 1577 of 1934 received, 357 missing; the sensor counted 348 lost at exit (348 by its last heartbeat)
PASS udp-restart: delivery came back: newest ReportId received 1934 of 1934

53 checks: 53 pass, 0 fail
