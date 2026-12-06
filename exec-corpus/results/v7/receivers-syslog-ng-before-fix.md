Finding 4. This run is from 2026-11-24 04:01Z, with a build of this pass that still sent what kit v6 sends to udp: and tcp: targets: the RFC 5424 header.
The rows that fail are syslog-ng's network() source as installed taking the version digit for the program name. The final build is in receivers-syslog-ng.md.

# The sensor's syslog output through real receivers

Receivers: syslog-ng 4.3.1. Sensor: cmdwatchd ref-0.5.0 abi 2. Kernel 6.18.44-fc-v819. Burst: 20000 new files. 2026-11-24T04:01Z.
Each receiver ran with a configuration of its own; the forwarding part is the one Azure Monitor Agent installs, pointed at a listener. The agent was not part of the test.

| Check | Result | Detail |
|---|---|---|
| syslog-ng, unixgram: the sensor's file has the whole workload | PASS | 20456 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9256 bytes, 20000 of 20000 new files |
| syslog-ng, unixgram: every message arrived whole, as one JSON object | PASS | 20456 of 20456 whole |
| syslog-ng, unixgram: the receiver took every header apart as the sensor meant it: local0, info, program cmdwatch, the daemon's pid | PASS | 20456 messages, 0 read differently; 0 lines of other programs ignored |
| syslog-ng, unixgram: every message is the same object as in the event file | PASS | 20456 compared, 1 shortened by the sensor and marked so, 0 different |
| syslog-ng, unixgram: nothing arrived twice | PASS | 0 duplicates |
| syslog-ng, unixgram: nothing is missing that the sensor did not count | PASS | 20456 of 20456 events arrived, 0 missing (0 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| syslog-ng, unixgram: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| syslog-ng, unixgram: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9256 bytes in the file, 3142 as received; command line ends with the mark: True; SyslogShortened 1 |
| syslog-ng, unixgram: the 11 awkward arguments (semicolons, quotes, a line feed, control characters, UTF-8, bytes that are no text, a fake header) arrived unchanged | PASS | 11 of 11 arrived and equal the file's |
| syslog-ng, unixgram: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 20456 of 20456 forwarded unchanged, 0 not; a line starts: <134>Nov 23 23:00:36 vm cmdwatch[12587]: {"TimeGenerated":"2026-11-24T |
| syslog-ng, udp: the sensor's file has the whole workload | PASS | 20454 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9256 bytes, 20000 of 20000 new files |
| syslog-ng, udp: every message arrived whole, as one JSON object | FAIL | 0 of 6401 whole; first broken: 2026-11-24T04:00:46.079Z vm cmdwatch 12874 - - {"TimeGenerat ... e,\"uid\":0,\"lockdown\":\"unknown\"}}"} |
| syslog-ng, udp: the receiver took every header apart as the sensor meant it: local0, info, program cmdwatch, the daemon's pid | FAIL | 6401 messages, 6401 read differently; 0 lines of other programs ignored |
| syslog-ng, udp: every message is the same object as in the event file | PASS | 0 compared, 0 shortened by the sensor and marked so, 0 different |
| syslog-ng, udp: nothing arrived twice | PASS | 0 duplicates |
| syslog-ng, udp: what did not arrive (nobody is told what a UDP receiver drops) | INFO | 0 of 20454 events arrived, 20454 missing (20000 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| syslog-ng, udp: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | FAIL | 0 of 0 forwarded unchanged, 6401 not (first: <134>Nov 23 23:00:46 localhost 1 2026-11-24T04:00:46.079Z vm cmdwatch 12874 - - {"TimeGenerated":"20); a line starts: <134>Nov 23 23:00:46 localhost 1 2026-11-24T04:00:46.079Z vm cmdwat |
| syslog-ng, tcp: the sensor's file has the whole workload | PASS | 20452 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9256 bytes, 20000 of 20000 new files |
| syslog-ng, tcp: every message arrived whole, as one JSON object | FAIL | 0 of 20452 whole; first broken: 2026-11-24T04:00:53.558Z vm cmdwatch 13163 - - {"TimeGenerat ... e,\"uid\":0,\"lockdown\":\"unknown\"}}"} |
| syslog-ng, tcp: the receiver took every header apart as the sensor meant it: local0, info, program cmdwatch, the daemon's pid | FAIL | 20452 messages, 20452 read differently; 0 lines of other programs ignored |
| syslog-ng, tcp: every message is the same object as in the event file | PASS | 0 compared, 0 shortened by the sensor and marked so, 0 different |
| syslog-ng, tcp: nothing arrived twice | PASS | 0 duplicates |
| syslog-ng, tcp: nothing is missing that the sensor did not count | FAIL | 0 of 20452 events arrived, 20452 missing (20000 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| syslog-ng, tcp: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | FAIL | arrived: False; command line 0 bytes; ArgvTruncated None, ArgvBytes None |
| syslog-ng, tcp: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | FAIL | arrived: False; 9256 bytes in the file, 0 as received; command line ends with the mark: False; SyslogShortened 1 |
| syslog-ng, tcp: the 11 awkward arguments (semicolons, quotes, a line feed, control characters, UTF-8, bytes that are no text, a fake header) arrived unchanged | FAIL | 0 of 11 arrived and equal the file's |
| syslog-ng, tcp: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | FAIL | 0 of 0 forwarded unchanged, 20452 not (first: <134>Nov 23 23:00:53 localhost 1 2026-11-24T04:00:53.558Z vm cmdwatch 13163 - - {"TimeGenerated":"20); a line starts: <134>Nov 23 23:00:53 localhost 1 2026-11-24T04:00:53.558Z vm cmdwa |

26 checks: 16 pass, 10 fail; 1 rows of information
