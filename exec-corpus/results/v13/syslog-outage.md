PASS ok: the sensor starts: started: yes, 0.8 s to the first heartbeat (receives everything)
PASS ok: files complete: 1867 events, ReportId 1 to 1867; nothing dropped before the output
PASS ok: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS ok: syslog loss accounted for: 1867 of 1867 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat)
PASS ok: delivery came back: newest ReportId received 1867 of 1867
PASS stall: the sensor starts: started: yes, 0.8 s to the first heartbeat (stops reading for 6 s; default queue)
PASS stall: files complete: 1867 events, ReportId 1 to 1867; nothing dropped before the output
PASS stall: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS stall: syslog loss accounted for: 1867 of 1867 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat)
PASS stall: delivery came back: newest ReportId received 1867 of 1867
PASS stall-smallq: the sensor starts: started: yes, 0.8 s to the first heartbeat (stops reading for 6 s; queue of 256 messages)
PASS stall-smallq: files complete: 1867 events, ReportId 1 to 1867; nothing dropped before the output
PASS stall-smallq: heartbeat rhythm kept (1 s): 19 heartbeats, longest pause 1.0 s
PASS stall-smallq: syslog loss accounted for: 1424 of 1867 received, 443 missing; the sensor counted 443 lost at exit (443 by its last heartbeat)
PASS stall-smallq: delivery came back: newest ReportId received 1867 of 1867
PASS restart: the sensor starts: started: yes, 0.8 s to the first heartbeat (socket gone for 3 s)
PASS restart: files complete: 1870 events, ReportId 1 to 1870; nothing dropped before the output
PASS restart: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS restart: syslog loss accounted for: 1495 of 1870 received, 375 missing; the sensor counted 375 lost at exit (375 by its last heartbeat); up to 600 more can die with the receiver
PASS restart: delivery came back: newest ReportId received 1870 of 1870
PASS late: the sensor starts: started: yes, 0.8 s to the first heartbeat (does not exist until 4 s after the sensor started)
PASS late: files complete: 1868 events, ReportId 1 to 1868; nothing dropped before the output
PASS late: heartbeat rhythm kept (1 s): 19 heartbeats, longest pause 1.0 s
PASS late: syslog loss accounted for: 1144 of 1868 received, 724 missing; the sensor counted 724 lost at exit (724 by its last heartbeat)
PASS late: delivery came back: newest ReportId received 1868 of 1868
PASS tcp-stall: the sensor starts: started: yes, 0.8 s to the first heartbeat (TCP, stops reading for 6 s; queue of 256)
PASS tcp-stall: files complete: 1867 events, ReportId 1 to 1867; nothing dropped before the output
PASS tcp-stall: heartbeat rhythm kept (1 s): 19 heartbeats, longest pause 1.0 s
PASS tcp-stall: syslog loss accounted for: 1867 of 1867 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat)
PASS tcp-stall: delivery came back: newest ReportId received 1867 of 1867
PASS tcp-restart: the sensor starts: started: yes, 0.8 s to the first heartbeat (TCP, gone for 3 s)
PASS tcp-restart: files complete: 1889 events, ReportId 1 to 1889; nothing dropped before the output
PASS tcp-restart: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS tcp-restart: syslog loss accounted for: 1517 of 1889 received, 372 missing; the sensor counted 371 lost at exit (371 by its last heartbeat); up to 4096 more can die with the receiver
PASS tcp-restart: delivery came back: newest ReportId received 1889 of 1889
PASS tcp-deaf: the sensor starts: started: yes, 1.8 s to the first heartbeat (TCP port whose connects hang)
PASS tcp-deaf: files complete: 1873 events, ReportId 1 to 1873; nothing dropped before the output
PASS tcp-deaf: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS tcp-deaf: syslog loss accounted for: 0 of 1873 received, 1873 missing; the sensor counted 1873 lost at exit (1775 by its last heartbeat)
PASS tcp-blackhole: the sensor starts: started: yes, 1.0 s to the first heartbeat (TCP target that refuses)
PASS tcp-blackhole: files complete: 1872 events, ReportId 1 to 1872; nothing dropped before the output
PASS tcp-blackhole: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS tcp-blackhole: syslog loss accounted for: 0 of 1872 received, 1872 missing; the sensor counted 1872 lost at exit (1871 by its last heartbeat)
PASS udp-ok: the sensor starts: started: yes, 0.8 s to the first heartbeat (UDP, receives everything)
PASS udp-ok: files complete: 1863 events, ReportId 1 to 1863; nothing dropped before the output
PASS udp-ok: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS udp-ok: syslog loss accounted for: 1863 of 1863 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat)
PASS udp-ok: delivery came back: newest ReportId received 1863 of 1863
PASS udp-restart: the sensor starts: started: yes, 0.8 s to the first heartbeat (UDP, port closed for 3 s)
PASS udp-restart: files complete: 1865 events, ReportId 1 to 1865; nothing dropped before the output
PASS udp-restart: heartbeat rhythm kept (1 s): 19 heartbeats, longest pause 1.0 s
PASS udp-restart: syslog loss never overstated (UDP: the sender cannot know it): 1512 of 1865 received, 353 missing; the sensor counted 340 lost at exit (340 by its last heartbeat)
PASS udp-restart: delivery came back: newest ReportId received 1865 of 1865

53 checks: 53 pass, 0 fail
