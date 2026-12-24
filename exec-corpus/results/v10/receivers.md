# The sensor's syslog output through real receivers

Receivers: rsyslogd 8.2312.0. Sensor: yelloweyed ref-0.6.0 abi 3. Kernel 6.18.44-fc-v5705. Burst: 20000 new files. 2026-12-24T06:11Z.
Each receiver ran with a configuration of its own; the forwarding part is the one Azure Monitor Agent installs, pointed at a listener. The agent was not part of the test.

| Check | Result | Detail |
|---|---|---|
| rsyslog, unixgram: the sensor's file has the whole workload | PASS | 20455 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9254 bytes, 20000 of 20000 new files |
| rsyslog, unixgram: every message arrived whole, as one JSON object | PASS | 20455 of 20455 whole |
| rsyslog, unixgram: the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 20455 messages, 0 read differently; 0 lines of other programs ignored |
| rsyslog, unixgram: every message is the same object as in the event file | PASS | 20455 compared, 1 shortened by the sensor and marked so, 0 different |
| rsyslog, unixgram: nothing arrived twice | PASS | 0 duplicates |
| rsyslog, unixgram: nothing is missing that the sensor did not count | PASS | 20455 of 20455 events arrived, 0 missing (0 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| rsyslog, unixgram: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| rsyslog, unixgram: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9254 bytes in the file, 3140 as received; command line ends with the mark: True; SyslogShortened 1 |
| rsyslog, unixgram: the 11 awkward arguments (semicolons, quotes, a line feed, control characters, UTF-8, bytes that are no text, a fake header) arrived unchanged | PASS | 11 of 11 arrived and equal the file's |
| rsyslog, unixgram: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 20455 of 20455 forwarded unchanged, 0 not; a line starts: <134>Dec 24 06:10:57 vm yelloweye[15214]: {"TimeGenerated":"2026-12-24 |
| rsyslog, udp: the sensor's file has the whole workload | PASS | 20456 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9254 bytes, 20000 of 20000 new files |
| rsyslog, udp: every message arrived whole, as one JSON object | PASS | 14516 of 14516 whole |
| rsyslog, udp: the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 14516 messages, 0 read differently; 0 lines of other programs ignored |
| rsyslog, udp: every message is the same object as in the event file | PASS | 14516 compared, 1 shortened by the sensor and marked so, 0 different |
| rsyslog, udp: nothing arrived twice | PASS | 0 duplicates |
| rsyslog, udp: what did not arrive (nobody is told what a UDP receiver drops) | INFO | 14516 of 20456 events arrived, 5940 missing (5940 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| rsyslog, udp: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| rsyslog, udp: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9254 bytes in the file, 3140 as received; command line ends with the mark: True; SyslogShortened 1 |
| rsyslog, udp: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 14516 of 14516 forwarded unchanged, 0 not; a line starts: <134>Dec 24 06:11:04 vm yelloweye[15524]: {"TimeGenerated":"2026-12-24 |
| rsyslog, tcp: the sensor's file has the whole workload | PASS | 20458 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9254 bytes, 20000 of 20000 new files |
| rsyslog, tcp: every message arrived whole, as one JSON object | PASS | 20458 of 20458 whole |
| rsyslog, tcp: the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 20458 messages, 0 read differently; 0 lines of other programs ignored |
| rsyslog, tcp: every message is the same object as in the event file | PASS | 20458 compared, 1 shortened by the sensor and marked so, 0 different |
| rsyslog, tcp: nothing arrived twice | PASS | 0 duplicates |
| rsyslog, tcp: nothing is missing that the sensor did not count | PASS | 20458 of 20458 events arrived, 0 missing (0 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| rsyslog, tcp: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| rsyslog, tcp: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9254 bytes in the file, 3140 as received; command line ends with the mark: True; SyslogShortened 1 |
| rsyslog, tcp: the 11 awkward arguments (semicolons, quotes, a line feed, control characters, UTF-8, bytes that are no text, a fake header) arrived unchanged | PASS | 11 of 11 arrived and equal the file's |
| rsyslog, tcp: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 20458 of 20458 forwarded unchanged, 0 not; a line starts: <134>Dec 24 06:11:12 vm yelloweye[15833]: {"TimeGenerated":"2026-12-24 |
| rsyslog, udp, RFC 5424: the sensor's file has the whole workload | PASS | 20455 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9254 bytes, 20000 of 20000 new files |
| rsyslog, udp, RFC 5424: every message arrived whole, as one JSON object | PASS | 12987 of 12987 whole |
| rsyslog, udp, RFC 5424: the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 12987 messages, 0 read differently; 0 lines of other programs ignored |
| rsyslog, udp, RFC 5424: every message is the same object as in the event file | PASS | 12987 compared, 1 shortened by the sensor and marked so, 0 different |
| rsyslog, udp, RFC 5424: nothing arrived twice | PASS | 0 duplicates |
| rsyslog, udp, RFC 5424: what did not arrive (nobody is told what a UDP receiver drops) | INFO | 12987 of 20455 events arrived, 7468 missing (7466 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| rsyslog, udp, RFC 5424: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| rsyslog, udp, RFC 5424: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9254 bytes in the file, 3140 as received; command line ends with the mark: True; SyslogShortened 1 |
| rsyslog, udp, RFC 5424: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 12987 of 12987 forwarded unchanged, 0 not; a line starts: <134>Dec 24 06:11:19 vm yelloweye[16143] {"TimeGenerated":"2026-12-24T |
| rsyslog, tcp, RFC 5424: the sensor's file has the whole workload | PASS | 20456 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9254 bytes, 20000 of 20000 new files |
| rsyslog, tcp, RFC 5424: every message arrived whole, as one JSON object | PASS | 20456 of 20456 whole |
| rsyslog, tcp, RFC 5424: the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 20456 messages, 0 read differently; 0 lines of other programs ignored |
| rsyslog, tcp, RFC 5424: every message is the same object as in the event file | PASS | 20456 compared, 1 shortened by the sensor and marked so, 0 different |
| rsyslog, tcp, RFC 5424: nothing arrived twice | PASS | 0 duplicates |
| rsyslog, tcp, RFC 5424: nothing is missing that the sensor did not count | PASS | 20456 of 20456 events arrived, 0 missing (0 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| rsyslog, tcp, RFC 5424: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| rsyslog, tcp, RFC 5424: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9254 bytes in the file, 3140 as received; command line ends with the mark: True; SyslogShortened 1 |
| rsyslog, tcp, RFC 5424: the 11 awkward arguments (semicolons, quotes, a line feed, control characters, UTF-8, bytes that are no text, a fake header) arrived unchanged | PASS | 11 of 11 arrived and equal the file's |
| rsyslog, tcp, RFC 5424: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 20456 of 20456 forwarded unchanged, 0 not; a line starts: <134>Dec 24 06:11:26 vm yelloweye[16450] {"TimeGenerated":"2026-12-24T |
| rsyslog, unixgram, messages of up to 16,000 bytes: the sensor's file has the whole workload | PASS | 20456 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9254 bytes, 20000 of 20000 new files |
| rsyslog, unixgram, messages of up to 16,000 bytes: messages longer than the receiver takes | INFO | 1 of 20456 messages did not arrive as one JSON object (first: {"TimeGenerated":"2026-12-24T06:11:34.856Z","DeviceName":"vm ... BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB) |
| rsyslog, unixgram, messages of up to 16,000 bytes: the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 20456 messages, 0 read differently; 0 lines of other programs ignored |
| rsyslog, unixgram, messages of up to 16,000 bytes: every message is the same object as in the event file | PASS | 20455 compared, 0 shortened by the sensor and marked so, 0 different |
| rsyslog, unixgram, messages of up to 16,000 bytes: nothing arrived twice | PASS | 0 duplicates |
| rsyslog, unixgram, messages of up to 16,000 bytes: what did not arrive | INFO | 20455 of 20456 events arrived, 1 missing (0 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| rsyslog, unixgram, messages of up to 16,000 bytes: the event that is larger than the receiver's limit | INFO | arrived as an object: False |
| rsyslog, unixgram, messages of up to 16,000 bytes: forwarded with the agent's configuration | INFO | 20455 lines carry the receiver's object unchanged, 1 do not |

50 checks: 50 pass, 0 fail; 6 rows of information
