PASS ok: the sensor starts: started: yes, 0.8 s to the first heartbeat (receives everything)
PASS ok: files complete: 1872 events, ReportId 1 to 1872; nothing dropped before the output
PASS ok: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS ok: syslog loss accounted for: 1872 of 1872 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat)
PASS ok: delivery came back: newest ReportId received 1872 of 1872
PASS stall: the sensor starts: started: yes, 0.8 s to the first heartbeat (stops reading for 6 s; default queue)
PASS stall: files complete: 1874 events, ReportId 1 to 1874; nothing dropped before the output
PASS stall: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS stall: syslog loss accounted for: 1874 of 1874 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat)
PASS stall: delivery came back: newest ReportId received 1874 of 1874
PASS stall-smallq: the sensor starts: started: yes, 1.0 s to the first heartbeat (stops reading for 6 s; queue of 256 messages)
PASS stall-smallq: files complete: 1867 events, ReportId 1 to 1867; nothing dropped before the output
PASS stall-smallq: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS stall-smallq: syslog loss accounted for: 1421 of 1867 received, 446 missing; the sensor counted 446 lost at exit (446 by its last heartbeat)
PASS stall-smallq: delivery came back: newest ReportId received 1867 of 1867
PASS restart: the sensor starts: started: yes, 0.8 s to the first heartbeat (socket gone for 3 s)
PASS restart: files complete: 1897 events, ReportId 1 to 1897; nothing dropped before the output
PASS restart: heartbeat rhythm kept (1 s): 19 heartbeats, longest pause 1.0 s
PASS restart: syslog loss accounted for: 1556 of 1897 received, 341 missing; the sensor counted 341 lost at exit (341 by its last heartbeat); up to 600 more can die with the receiver
PASS restart: delivery came back: newest ReportId received 1897 of 1897
PASS late: the sensor starts: started: yes, 0.8 s to the first heartbeat (does not exist until 4 s after the sensor started)
PASS late: files complete: 1876 events, ReportId 1 to 1876; nothing dropped before the output
PASS late: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS late: syslog loss accounted for: 1174 of 1876 received, 702 missing; the sensor counted 702 lost at exit (702 by its last heartbeat)
PASS late: delivery came back: newest ReportId received 1876 of 1876
PASS tcp-stall: the sensor starts: started: yes, 0.8 s to the first heartbeat (TCP, stops reading for 6 s; queue of 256)
PASS tcp-stall: files complete: 1875 events, ReportId 1 to 1875; nothing dropped before the output
PASS tcp-stall: heartbeat rhythm kept (1 s): 19 heartbeats, longest pause 1.0 s
PASS tcp-stall: syslog loss accounted for: 1875 of 1875 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat)
PASS tcp-stall: delivery came back: newest ReportId received 1875 of 1875
PASS tcp-restart: the sensor starts: started: yes, 0.8 s to the first heartbeat (TCP, gone for 3 s)
PASS tcp-restart: files complete: 1888 events, ReportId 1 to 1888; nothing dropped before the output
PASS tcp-restart: heartbeat rhythm kept (1 s): 19 heartbeats, longest pause 1.0 s
PASS tcp-restart: syslog loss accounted for: 1513 of 1888 received, 375 missing; the sensor counted 374 lost at exit (374 by its last heartbeat); up to 4096 more can die with the receiver
PASS tcp-restart: delivery came back: newest ReportId received 1888 of 1888
PASS tcp-deaf: the sensor starts: started: yes, 1.8 s to the first heartbeat (TCP port whose connects hang)
PASS tcp-deaf: files complete: 1878 events, ReportId 1 to 1878; nothing dropped before the output
PASS tcp-deaf: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS tcp-deaf: syslog loss accounted for: 0 of 1878 received, 1878 missing; the sensor counted 1878 lost at exit (1785 by its last heartbeat)
PASS tcp-blackhole: the sensor starts: started: yes, 0.8 s to the first heartbeat (TCP target that refuses)
PASS tcp-blackhole: files complete: 1880 events, ReportId 1 to 1880; nothing dropped before the output
PASS tcp-blackhole: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS tcp-blackhole: syslog loss accounted for: 0 of 1880 received, 1880 missing; the sensor counted 1880 lost at exit (1879 by its last heartbeat)
PASS udp-ok: the sensor starts: started: yes, 0.8 s to the first heartbeat (UDP, receives everything)
PASS udp-ok: files complete: 1872 events, ReportId 1 to 1872; nothing dropped before the output
PASS udp-ok: heartbeat rhythm kept (1 s): 19 heartbeats, longest pause 1.0 s
PASS udp-ok: syslog loss accounted for: 1872 of 1872 received, 0 missing; the sensor counted 0 lost at exit (0 by its last heartbeat)
PASS udp-ok: delivery came back: newest ReportId received 1872 of 1872
PASS udp-restart: the sensor starts: started: yes, 0.8 s to the first heartbeat (UDP, port closed for 3 s)
PASS udp-restart: files complete: 1942 events, ReportId 1 to 1942; nothing dropped before the output
PASS udp-restart: heartbeat rhythm kept (1 s): 20 heartbeats, longest pause 1.0 s
PASS udp-restart: syslog loss never overstated (UDP: the sender cannot know it): 1602 of 1942 received, 340 missing; the sensor counted 340 lost at exit (340 by its last heartbeat)
PASS udp-restart: delivery came back: newest ReportId received 1942 of 1942

53 checks: 53 pass, 0 fail
