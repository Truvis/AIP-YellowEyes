# The sensor's syslog output through real receivers

Receivers: rsyslogd 8.2312.0. Sensor: yelloweyed ref-0.5.0 abi 2. Kernel 6.18.44-fc-v1252. Burst: 20000 new files. 2026-12-05T23:22Z.
Each receiver ran with a configuration of its own; the forwarding part is the one Azure Monitor Agent installs, pointed at a listener. The agent was not part of the test.

| Check | Result | Detail |
|---|---|---|
| rsyslog, unixgram: the sensor's file has the whole workload | PASS | 20458 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9241 bytes, 20000 of 20000 new files |
| rsyslog, unixgram: every message arrived whole, as one JSON object | PASS | 20458 of 20458 whole |
| rsyslog, unixgram: the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 20458 messages, 0 read differently; 0 lines of other programs ignored |
| rsyslog, unixgram: every message is the same object as in the event file | PASS | 20458 compared, 1 shortened by the sensor and marked so, 0 different |
| rsyslog, unixgram: nothing arrived twice | PASS | 0 duplicates |
| rsyslog, unixgram: nothing is missing that the sensor did not count | PASS | 20458 of 20458 events arrived, 0 missing (0 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| rsyslog, unixgram: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| rsyslog, unixgram: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9241 bytes in the file, 3127 as received; command line ends with the mark: True; SyslogShortened 1 |
| rsyslog, unixgram: the 11 awkward arguments (semicolons, quotes, a line feed, control characters, UTF-8, bytes that are no text, a fake header) arrived unchanged | PASS | 11 of 11 arrived and equal the file's |
| rsyslog, unixgram: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 20458 of 20458 forwarded unchanged, 0 not; a line starts: <134>Dec  5 18:22:18 vm yelloweye[17864]: {"TimeGenerated":"2026-12-05 |
| rsyslog, udp: the sensor's file has the whole workload | PASS | 20454 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9241 bytes, 20000 of 20000 new files |
| rsyslog, udp: every message arrived whole, as one JSON object | PASS | 7606 of 7606 whole |
| rsyslog, udp: the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 7606 messages, 0 read differently; 0 lines of other programs ignored |
| rsyslog, udp: every message is the same object as in the event file | PASS | 7606 compared, 1 shortened by the sensor and marked so, 0 different |
| rsyslog, udp: nothing arrived twice | PASS | 0 duplicates |
| rsyslog, udp: what did not arrive (nobody is told what a UDP receiver drops) | INFO | 7606 of 20454 events arrived, 12848 missing (12779 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| rsyslog, udp: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| rsyslog, udp: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9241 bytes in the file, 3127 as received; command line ends with the mark: True; SyslogShortened 1 |
| rsyslog, udp: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 7606 of 7606 forwarded unchanged, 0 not; a line starts: <134>Dec  5 18:22:26 vm yelloweye[18154]: {"TimeGenerated":"2026-12-05 |
| rsyslog, tcp: the sensor's file has the whole workload | PASS | 20458 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9241 bytes, 20000 of 20000 new files |
| rsyslog, tcp: every message arrived whole, as one JSON object | PASS | 20458 of 20458 whole |
| rsyslog, tcp: the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 20458 messages, 0 read differently; 0 lines of other programs ignored |
| rsyslog, tcp: every message is the same object as in the event file | PASS | 20458 compared, 1 shortened by the sensor and marked so, 0 different |
| rsyslog, tcp: nothing arrived twice | PASS | 0 duplicates |
| rsyslog, tcp: nothing is missing that the sensor did not count | PASS | 20458 of 20458 events arrived, 0 missing (0 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| rsyslog, tcp: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| rsyslog, tcp: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9241 bytes in the file, 3127 as received; command line ends with the mark: True; SyslogShortened 1 |
| rsyslog, tcp: the 11 awkward arguments (semicolons, quotes, a line feed, control characters, UTF-8, bytes that are no text, a fake header) arrived unchanged | PASS | 11 of 11 arrived and equal the file's |
| rsyslog, tcp: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 20458 of 20458 forwarded unchanged, 0 not; a line starts: <134>Dec  5 18:22:33 vm yelloweye[18443]: {"TimeGenerated":"2026-12-05 |
| rsyslog, udp, RFC 5424: the sensor's file has the whole workload | PASS | 20456 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9241 bytes, 20000 of 20000 new files |
| rsyslog, udp, RFC 5424: every message arrived whole, as one JSON object | PASS | 11036 of 11036 whole |
| rsyslog, udp, RFC 5424: the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 11036 messages, 0 read differently; 0 lines of other programs ignored |
| rsyslog, udp, RFC 5424: every message is the same object as in the event file | PASS | 11036 compared, 1 shortened by the sensor and marked so, 0 different |
| rsyslog, udp, RFC 5424: nothing arrived twice | PASS | 0 duplicates |
| rsyslog, udp, RFC 5424: what did not arrive (nobody is told what a UDP receiver drops) | INFO | 11036 of 20456 events arrived, 9420 missing (9412 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| rsyslog, udp, RFC 5424: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| rsyslog, udp, RFC 5424: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9241 bytes in the file, 3127 as received; command line ends with the mark: True; SyslogShortened 1 |
| rsyslog, udp, RFC 5424: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 11036 of 11036 forwarded unchanged, 0 not; a line starts: <134>Dec  5 23:22:40 vm yelloweye[18736] {"TimeGenerated":"2026-12-05T |
| rsyslog, tcp, RFC 5424: the sensor's file has the whole workload | PASS | 20460 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9241 bytes, 20000 of 20000 new files |
| rsyslog, tcp, RFC 5424: every message arrived whole, as one JSON object | PASS | 20460 of 20460 whole |
| rsyslog, tcp, RFC 5424: the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 20460 messages, 0 read differently; 0 lines of other programs ignored |
| rsyslog, tcp, RFC 5424: every message is the same object as in the event file | PASS | 20460 compared, 1 shortened by the sensor and marked so, 0 different |
| rsyslog, tcp, RFC 5424: nothing arrived twice | PASS | 0 duplicates |
| rsyslog, tcp, RFC 5424: nothing is missing that the sensor did not count | PASS | 20460 of 20460 events arrived, 0 missing (0 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| rsyslog, tcp, RFC 5424: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| rsyslog, tcp, RFC 5424: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9241 bytes in the file, 3127 as received; command line ends with the mark: True; SyslogShortened 1 |
| rsyslog, tcp, RFC 5424: the 11 awkward arguments (semicolons, quotes, a line feed, control characters, UTF-8, bytes that are no text, a fake header) arrived unchanged | PASS | 11 of 11 arrived and equal the file's |
| rsyslog, tcp, RFC 5424: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 20460 of 20460 forwarded unchanged, 0 not; a line starts: <134>Dec  5 23:22:46 vm yelloweye[19029] {"TimeGenerated":"2026-12-05T |
| rsyslog, unixgram, messages of up to 16,000 bytes: the sensor's file has the whole workload | PASS | 20456 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9241 bytes, 20000 of 20000 new files |
| rsyslog, unixgram, messages of up to 16,000 bytes: messages longer than the receiver takes | INFO | 1 of 20456 messages did not arrive as one JSON object (first: {"TimeGenerated":"2026-12-05T23:22:53.597Z","DeviceName":"vm ... BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB) |
| rsyslog, unixgram, messages of up to 16,000 bytes: the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 20456 messages, 0 read differently; 0 lines of other programs ignored |
| rsyslog, unixgram, messages of up to 16,000 bytes: every message is the same object as in the event file | PASS | 20455 compared, 0 shortened by the sensor and marked so, 0 different |
| rsyslog, unixgram, messages of up to 16,000 bytes: nothing arrived twice | PASS | 0 duplicates |
| rsyslog, unixgram, messages of up to 16,000 bytes: what did not arrive | INFO | 20455 of 20456 events arrived, 1 missing (0 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| rsyslog, unixgram, messages of up to 16,000 bytes: the event that is larger than the receiver's limit | INFO | arrived as an object: False |
| rsyslog, unixgram, messages of up to 16,000 bytes: forwarded with the agent's configuration | INFO | 20455 lines carry the receiver's object unchanged, 1 do not |

50 checks: 50 pass, 0 fail; 6 rows of information
