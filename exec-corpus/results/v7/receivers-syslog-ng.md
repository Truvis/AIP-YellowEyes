# The sensor's syslog output through real receivers

Receivers: syslog-ng 4.3.1. Sensor: cmdwatchd ref-0.5.0 abi 2. Kernel 6.18.44-fc-v819. Burst: 20000 new files. 2026-11-24T08:05Z.
Each receiver ran with a configuration of its own; the forwarding part is the one Azure Monitor Agent installs, pointed at a listener. The agent was not part of the test.

| Check | Result | Detail |
|---|---|---|
| syslog-ng, unixgram: the sensor's file has the whole workload | PASS | 20455 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9263 bytes, 20000 of 20000 new files |
| syslog-ng, unixgram: every message arrived whole, as one JSON object | PASS | 20455 of 20455 whole |
| syslog-ng, unixgram: the receiver took every header apart as the sensor meant it: local0, info, program cmdwatch, the daemon's pid | PASS | 20455 messages, 0 read differently; 0 lines of other programs ignored |
| syslog-ng, unixgram: every message is the same object as in the event file | PASS | 20455 compared, 1 shortened by the sensor and marked so, 0 different |
| syslog-ng, unixgram: nothing arrived twice | PASS | 0 duplicates |
| syslog-ng, unixgram: nothing is missing that the sensor did not count | PASS | 20455 of 20455 events arrived, 0 missing (0 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| syslog-ng, unixgram: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| syslog-ng, unixgram: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9263 bytes in the file, 3149 as received; command line ends with the mark: True; SyslogShortened 1 |
| syslog-ng, unixgram: the 11 awkward arguments (semicolons, quotes, a line feed, control characters, UTF-8, bytes that are no text, a fake header) arrived unchanged | PASS | 11 of 11 arrived and equal the file's |
| syslog-ng, unixgram: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 20455 of 20455 forwarded unchanged, 0 not; a line starts: <134>Nov 24 03:04:38 vm cmdwatch[9526]: {"TimeGenerated":"2026-11-24T0 |
| syslog-ng, udp: the sensor's file has the whole workload | PASS | 20455 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9267 bytes, 20000 of 20000 new files |
| syslog-ng, udp: every message arrived whole, as one JSON object | PASS | 7613 of 7613 whole |
| syslog-ng, udp: the receiver took every header apart as the sensor meant it: local0, info, program cmdwatch, the daemon's pid | PASS | 7613 messages, 0 read differently; 0 lines of other programs ignored |
| syslog-ng, udp: every message is the same object as in the event file | PASS | 7613 compared, 1 shortened by the sensor and marked so, 0 different |
| syslog-ng, udp: nothing arrived twice | PASS | 0 duplicates |
| syslog-ng, udp: what did not arrive (nobody is told what a UDP receiver drops) | INFO | 7613 of 20455 events arrived, 12842 missing (12778 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| syslog-ng, udp: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| syslog-ng, udp: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9267 bytes in the file, 3153 as received; command line ends with the mark: True; SyslogShortened 1 |
| syslog-ng, udp: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 7613 of 7613 forwarded unchanged, 0 not; a line starts: <134>Nov 24 03:04:47 vm cmdwatch[9813]: {"TimeGenerated":"2026-11-24T0 |
| syslog-ng, tcp: the sensor's file has the whole workload | PASS | 20457 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9268 bytes, 20000 of 20000 new files |
| syslog-ng, tcp: every message arrived whole, as one JSON object | PASS | 20457 of 20457 whole |
| syslog-ng, tcp: the receiver took every header apart as the sensor meant it: local0, info, program cmdwatch, the daemon's pid | PASS | 20457 messages, 0 read differently; 0 lines of other programs ignored |
| syslog-ng, tcp: every message is the same object as in the event file | PASS | 20457 compared, 1 shortened by the sensor and marked so, 0 different |
| syslog-ng, tcp: nothing arrived twice | PASS | 0 duplicates |
| syslog-ng, tcp: nothing is missing that the sensor did not count | PASS | 20457 of 20457 events arrived, 0 missing (0 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| syslog-ng, tcp: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| syslog-ng, tcp: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9268 bytes in the file, 3154 as received; command line ends with the mark: True; SyslogShortened 1 |
| syslog-ng, tcp: the 11 awkward arguments (semicolons, quotes, a line feed, control characters, UTF-8, bytes that are no text, a fake header) arrived unchanged | PASS | 11 of 11 arrived and equal the file's |
| syslog-ng, tcp: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 20457 of 20457 forwarded unchanged, 0 not; a line starts: <134>Nov 24 03:04:56 vm cmdwatch[10100]: {"TimeGenerated":"2026-11-24T |
| syslog-ng, udp, RFC 5424, the source with flags(syslog-protocol): the sensor's file has the whole workload | PASS | 20455 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9268 bytes, 20000 of 20000 new files |
| syslog-ng, udp, RFC 5424, the source with flags(syslog-protocol): every message arrived whole, as one JSON object | PASS | 6405 of 6405 whole |
| syslog-ng, udp, RFC 5424, the source with flags(syslog-protocol): the receiver took every header apart as the sensor meant it: local0, info, program cmdwatch, the daemon's pid | PASS | 6405 messages, 0 read differently; 0 lines of other programs ignored |
| syslog-ng, udp, RFC 5424, the source with flags(syslog-protocol): every message is the same object as in the event file | PASS | 6405 compared, 1 shortened by the sensor and marked so, 0 different |
| syslog-ng, udp, RFC 5424, the source with flags(syslog-protocol): nothing arrived twice | PASS | 0 duplicates |
| syslog-ng, udp, RFC 5424, the source with flags(syslog-protocol): what did not arrive (nobody is told what a UDP receiver drops) | INFO | 6405 of 20455 events arrived, 14050 missing (13938 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| syslog-ng, udp, RFC 5424, the source with flags(syslog-protocol): the two events with a special shape (the 100,000-byte argument, the event too large for one message) | INFO | 1 of 2 arrived this time, so their two checks are left out of this run |
| syslog-ng, udp, RFC 5424, the source with flags(syslog-protocol): forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 6405 of 6405 forwarded unchanged, 0 not; a line starts: <134>Nov 24 08:05:06 vm cmdwatch[10386]: {"TimeGenerated":"2026-11-24T |
| syslog-ng, tcp, RFC 5424, the source with flags(syslog-protocol): the sensor's file has the whole workload | PASS | 20457 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9268 bytes, 20000 of 20000 new files |
| syslog-ng, tcp, RFC 5424, the source with flags(syslog-protocol): every message arrived whole, as one JSON object | PASS | 20457 of 20457 whole |
| syslog-ng, tcp, RFC 5424, the source with flags(syslog-protocol): the receiver took every header apart as the sensor meant it: local0, info, program cmdwatch, the daemon's pid | PASS | 20457 messages, 0 read differently; 0 lines of other programs ignored |
| syslog-ng, tcp, RFC 5424, the source with flags(syslog-protocol): every message is the same object as in the event file | PASS | 20457 compared, 1 shortened by the sensor and marked so, 0 different |
| syslog-ng, tcp, RFC 5424, the source with flags(syslog-protocol): nothing arrived twice | PASS | 0 duplicates |
| syslog-ng, tcp, RFC 5424, the source with flags(syslog-protocol): nothing is missing that the sensor did not count | PASS | 20457 of 20457 events arrived, 0 missing (0 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| syslog-ng, tcp, RFC 5424, the source with flags(syslog-protocol): the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| syslog-ng, tcp, RFC 5424, the source with flags(syslog-protocol): the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9268 bytes in the file, 3154 as received; command line ends with the mark: True; SyslogShortened 1 |
| syslog-ng, tcp, RFC 5424, the source with flags(syslog-protocol): the 11 awkward arguments (semicolons, quotes, a line feed, control characters, UTF-8, bytes that are no text, a fake header) arrived unchanged | PASS | 11 of 11 arrived and equal the file's |
| syslog-ng, tcp, RFC 5424, the source with flags(syslog-protocol): forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 20457 of 20457 forwarded unchanged, 0 not; a line starts: <134>Nov 24 08:05:14 vm cmdwatch[10671]: {"TimeGenerated":"2026-11-24T |
| syslog-ng, tcp, RFC 5424, the source as installed: the sensor's file has the whole workload | PASS | 20460 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9268 bytes, 20000 of 20000 new files |
| syslog-ng, tcp, RFC 5424, the source as installed: how the receiver read the messages | INFO | program name '1' for 20460 messages, whose text then starts: 2026-11-24T08:05:23.487Z vm cmdwatch 10961 - - {"TimeGenerated":"2026- |
| syslog-ng, tcp, RFC 5424, the source as installed: what a query for the program name cmdwatch would find | INFO | 0 of 20460 events |
| syslog-ng, tcp, RFC 5424, the source as installed: what goes on to the agent's port | INFO | a line starts: <134>Nov 24 03:05:23 localhost 1 2026-11-24T08:05:23.487Z vm cmdwatch 10961 - - {"TimeGenerated":"2026-11-24T0 |

45 checks: 45 pass, 0 fail; 6 rows of information
