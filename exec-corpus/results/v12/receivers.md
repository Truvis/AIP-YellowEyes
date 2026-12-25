# The sensor's syslog output through real receivers

Receivers: rsyslogd 8.2312.0; syslog-ng 4.3.1. Sensor: yelloweyed ref-0.8.0 abi 4. Kernel 6.18.44-fc-v5705. Burst: 20000 new files. 2026-12-25T13:10Z.
Each receiver ran with a configuration of its own; the forwarding part is the one Azure Monitor Agent installs, pointed at a listener. The agent was not part of the test.

| Check | Result | Detail |
|---|---|---|
| rsyslog, unixgram: the sensor's file has the whole workload | PASS | 20455 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9577 bytes, 20000 of 20000 new files |
| rsyslog, unixgram: every message arrived whole, as one JSON object | PASS | 20455 of 20455 whole |
| rsyslog, unixgram: the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 20455 messages, 0 read differently; 0 lines of other programs ignored |
| rsyslog, unixgram: every message is the same object as in the event file | PASS | 20455 compared, 1 shortened by the sensor and marked so, 0 different |
| rsyslog, unixgram: nothing arrived twice | PASS | 0 duplicates |
| rsyslog, unixgram: nothing is missing that the sensor did not count | PASS | 20455 of 20455 events arrived, 0 missing (0 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| rsyslog, unixgram: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| rsyslog, unixgram: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9577 bytes in the file, 3463 as received; command line ends with the mark: True; SyslogShortened 1 |
| rsyslog, unixgram: the 11 awkward arguments (semicolons, quotes, a line feed, control characters, UTF-8, bytes that are no text, a fake header) arrived unchanged | PASS | 11 of 11 arrived and equal the file's |
| rsyslog, unixgram: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 20455 of 20455 forwarded unchanged, 0 not; a line starts: <134>Dec 25 13:09:17 vm yelloweye[3843]: {"TimeGenerated":"2026-12-25T |
| rsyslog, udp: the sensor's file has the whole workload | PASS | 20460 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9577 bytes, 20000 of 20000 new files |
| rsyslog, udp: every message arrived whole, as one JSON object | PASS | 15796 of 15796 whole |
| rsyslog, udp: the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 15796 messages, 0 read differently; 0 lines of other programs ignored |
| rsyslog, udp: every message is the same object as in the event file | PASS | 15796 compared, 1 shortened by the sensor and marked so, 0 different |
| rsyslog, udp: nothing arrived twice | PASS | 0 duplicates |
| rsyslog, udp: what did not arrive (nobody is told what a UDP receiver drops) | INFO | 15796 of 20460 events arrived, 4664 missing (4662 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| rsyslog, udp: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| rsyslog, udp: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9577 bytes in the file, 3463 as received; command line ends with the mark: True; SyslogShortened 1 |
| rsyslog, udp: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 15796 of 15796 forwarded unchanged, 0 not; a line starts: <134>Dec 25 13:09:25 vm yelloweye[4154]: {"TimeGenerated":"2026-12-25T |
| rsyslog, tcp: the sensor's file has the whole workload | PASS | 20462 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9577 bytes, 20000 of 20000 new files |
| rsyslog, tcp: every message arrived whole, as one JSON object | PASS | 20462 of 20462 whole |
| rsyslog, tcp: the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 20462 messages, 0 read differently; 0 lines of other programs ignored |
| rsyslog, tcp: every message is the same object as in the event file | PASS | 20462 compared, 1 shortened by the sensor and marked so, 0 different |
| rsyslog, tcp: nothing arrived twice | PASS | 0 duplicates |
| rsyslog, tcp: nothing is missing that the sensor did not count | PASS | 20462 of 20462 events arrived, 0 missing (0 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| rsyslog, tcp: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| rsyslog, tcp: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9577 bytes in the file, 3463 as received; command line ends with the mark: True; SyslogShortened 1 |
| rsyslog, tcp: the 11 awkward arguments (semicolons, quotes, a line feed, control characters, UTF-8, bytes that are no text, a fake header) arrived unchanged | PASS | 11 of 11 arrived and equal the file's |
| rsyslog, tcp: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 20462 of 20462 forwarded unchanged, 0 not; a line starts: <134>Dec 25 13:09:33 vm yelloweye[4466]: {"TimeGenerated":"2026-12-25T |
| rsyslog, udp, RFC 5424: the sensor's file has the whole workload | PASS | 20455 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9577 bytes, 20000 of 20000 new files |
| rsyslog, udp, RFC 5424: every message arrived whole, as one JSON object | PASS | 15504 of 15504 whole |
| rsyslog, udp, RFC 5424: the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 15504 messages, 0 read differently; 0 lines of other programs ignored |
| rsyslog, udp, RFC 5424: every message is the same object as in the event file | PASS | 15504 compared, 1 shortened by the sensor and marked so, 0 different |
| rsyslog, udp, RFC 5424: nothing arrived twice | PASS | 0 duplicates |
| rsyslog, udp, RFC 5424: what did not arrive (nobody is told what a UDP receiver drops) | INFO | 15504 of 20455 events arrived, 4951 missing (4950 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| rsyslog, udp, RFC 5424: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| rsyslog, udp, RFC 5424: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9577 bytes in the file, 3463 as received; command line ends with the mark: True; SyslogShortened 1 |
| rsyslog, udp, RFC 5424: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 15504 of 15504 forwarded unchanged, 0 not; a line starts: <134>Dec 25 13:09:40 vm yelloweye[4772] {"TimeGenerated":"2026-12-25T1 |
| rsyslog, tcp, RFC 5424: the sensor's file has the whole workload | PASS | 20466 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9577 bytes, 20000 of 20000 new files |
| rsyslog, tcp, RFC 5424: every message arrived whole, as one JSON object | PASS | 20466 of 20466 whole |
| rsyslog, tcp, RFC 5424: the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 20466 messages, 0 read differently; 0 lines of other programs ignored |
| rsyslog, tcp, RFC 5424: every message is the same object as in the event file | PASS | 20466 compared, 1 shortened by the sensor and marked so, 0 different |
| rsyslog, tcp, RFC 5424: nothing arrived twice | PASS | 0 duplicates |
| rsyslog, tcp, RFC 5424: nothing is missing that the sensor did not count | PASS | 20466 of 20466 events arrived, 0 missing (0 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| rsyslog, tcp, RFC 5424: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| rsyslog, tcp, RFC 5424: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9577 bytes in the file, 3463 as received; command line ends with the mark: True; SyslogShortened 1 |
| rsyslog, tcp, RFC 5424: the 11 awkward arguments (semicolons, quotes, a line feed, control characters, UTF-8, bytes that are no text, a fake header) arrived unchanged | PASS | 11 of 11 arrived and equal the file's |
| rsyslog, tcp, RFC 5424: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 20466 of 20466 forwarded unchanged, 0 not; a line starts: <134>Dec 25 13:09:48 vm yelloweye[5077] {"TimeGenerated":"2026-12-25T1 |
| rsyslog, unixgram, messages of up to 16,000 bytes: the sensor's file has the whole workload | PASS | 20460 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9577 bytes, 20000 of 20000 new files |
| rsyslog, unixgram, messages of up to 16,000 bytes: messages longer than the receiver takes | INFO | 1 of 20460 messages did not arrive as one JSON object (first: {"TimeGenerated":"2026-12-25T13:09:56.591Z","DeviceName":"vm ... BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB) |
| rsyslog, unixgram, messages of up to 16,000 bytes: the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 20460 messages, 0 read differently; 0 lines of other programs ignored |
| rsyslog, unixgram, messages of up to 16,000 bytes: every message is the same object as in the event file | PASS | 20459 compared, 0 shortened by the sensor and marked so, 0 different |
| rsyslog, unixgram, messages of up to 16,000 bytes: nothing arrived twice | PASS | 0 duplicates |
| rsyslog, unixgram, messages of up to 16,000 bytes: what did not arrive | INFO | 20459 of 20460 events arrived, 1 missing (0 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| rsyslog, unixgram, messages of up to 16,000 bytes: the event that is larger than the receiver's limit | INFO | arrived as an object: False |
| rsyslog, unixgram, messages of up to 16,000 bytes: forwarded with the agent's configuration | INFO | 20459 lines carry the receiver's object unchanged, 1 do not |
| syslog-ng, unixgram: the sensor's file has the whole workload | PASS | 20457 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9577 bytes, 20000 of 20000 new files |
| syslog-ng, unixgram: every message arrived whole, as one JSON object | PASS | 17888 of 17888 whole |
| syslog-ng, unixgram: the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 17888 messages, 0 read differently; 0 lines of other programs ignored |
| syslog-ng, unixgram: every message is the same object as in the event file | PASS | 17888 compared, 1 shortened by the sensor and marked so, 0 different |
| syslog-ng, unixgram: nothing arrived twice | PASS | 0 duplicates |
| syslog-ng, unixgram: nothing is missing that the sensor did not count | PASS | 17888 of 20457 events arrived, 2569 missing (2569 of them from the burst of 20000); the sensor counted 2569 it could not hand over |
| syslog-ng, unixgram: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| syslog-ng, unixgram: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9577 bytes in the file, 3463 as received; command line ends with the mark: True; SyslogShortened 1 |
| syslog-ng, unixgram: the 11 awkward arguments (semicolons, quotes, a line feed, control characters, UTF-8, bytes that are no text, a fake header) arrived unchanged | PASS | 11 of 11 arrived and equal the file's |
| syslog-ng, unixgram: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 17888 of 17888 forwarded unchanged, 0 not; a line starts: <134>Dec 25 13:10:04 vm yelloweye[5697]: {"TimeGenerated":"2026-12-25T |
| syslog-ng, udp: the sensor's file has the whole workload | PASS | 20456 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9577 bytes, 20000 of 20000 new files |
| syslog-ng, udp: every message arrived whole, as one JSON object | PASS | 8931 of 8931 whole |
| syslog-ng, udp: the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 8931 messages, 0 read differently; 0 lines of other programs ignored |
| syslog-ng, udp: every message is the same object as in the event file | PASS | 8931 compared, 1 shortened by the sensor and marked so, 0 different |
| syslog-ng, udp: nothing arrived twice | PASS | 0 duplicates |
| syslog-ng, udp: what did not arrive (nobody is told what a UDP receiver drops) | INFO | 8931 of 20456 events arrived, 11525 missing (11480 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| syslog-ng, udp: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| syslog-ng, udp: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9577 bytes in the file, 3463 as received; command line ends with the mark: True; SyslogShortened 1 |
| syslog-ng, udp: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 8931 of 8931 forwarded unchanged, 0 not; a line starts: <134>Dec 25 13:10:11 vm yelloweye[6001]: {"TimeGenerated":"2026-12-25T |
| syslog-ng, tcp: the sensor's file has the whole workload | PASS | 20462 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9577 bytes, 20000 of 20000 new files |
| syslog-ng, tcp: every message arrived whole, as one JSON object | PASS | 20462 of 20462 whole |
| syslog-ng, tcp: the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 20462 messages, 0 read differently; 0 lines of other programs ignored |
| syslog-ng, tcp: every message is the same object as in the event file | PASS | 20462 compared, 1 shortened by the sensor and marked so, 0 different |
| syslog-ng, tcp: nothing arrived twice | PASS | 0 duplicates |
| syslog-ng, tcp: nothing is missing that the sensor did not count | PASS | 20462 of 20462 events arrived, 0 missing (0 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| syslog-ng, tcp: the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| syslog-ng, tcp: the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9577 bytes in the file, 3463 as received; command line ends with the mark: True; SyslogShortened 1 |
| syslog-ng, tcp: the 11 awkward arguments (semicolons, quotes, a line feed, control characters, UTF-8, bytes that are no text, a fake header) arrived unchanged | PASS | 11 of 11 arrived and equal the file's |
| syslog-ng, tcp: forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 20462 of 20462 forwarded unchanged, 0 not; a line starts: <134>Dec 25 13:10:19 vm yelloweye[6303]: {"TimeGenerated":"2026-12-25T |
| syslog-ng, udp, RFC 5424, the source with flags(syslog-protocol): the sensor's file has the whole workload | PASS | 20456 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9577 bytes, 20000 of 20000 new files |
| syslog-ng, udp, RFC 5424, the source with flags(syslog-protocol): every message arrived whole, as one JSON object | PASS | 8587 of 8587 whole |
| syslog-ng, udp, RFC 5424, the source with flags(syslog-protocol): the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 8587 messages, 0 read differently; 0 lines of other programs ignored |
| syslog-ng, udp, RFC 5424, the source with flags(syslog-protocol): every message is the same object as in the event file | PASS | 8587 compared, 1 shortened by the sensor and marked so, 0 different |
| syslog-ng, udp, RFC 5424, the source with flags(syslog-protocol): nothing arrived twice | PASS | 0 duplicates |
| syslog-ng, udp, RFC 5424, the source with flags(syslog-protocol): what did not arrive (nobody is told what a UDP receiver drops) | INFO | 8587 of 20456 events arrived, 11869 missing (11861 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| syslog-ng, udp, RFC 5424, the source with flags(syslog-protocol): the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| syslog-ng, udp, RFC 5424, the source with flags(syslog-protocol): the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9577 bytes in the file, 3463 as received; command line ends with the mark: True; SyslogShortened 1 |
| syslog-ng, udp, RFC 5424, the source with flags(syslog-protocol): forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 8587 of 8587 forwarded unchanged, 0 not; a line starts: <134>Dec 25 13:10:27 vm yelloweye[6612]: {"TimeGenerated":"2026-12-25T |
| syslog-ng, tcp, RFC 5424, the source with flags(syslog-protocol): the sensor's file has the whole workload | PASS | 20458 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9577 bytes, 20000 of 20000 new files |
| syslog-ng, tcp, RFC 5424, the source with flags(syslog-protocol): every message arrived whole, as one JSON object | PASS | 20458 of 20458 whole |
| syslog-ng, tcp, RFC 5424, the source with flags(syslog-protocol): the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid | PASS | 20458 messages, 0 read differently; 0 lines of other programs ignored |
| syslog-ng, tcp, RFC 5424, the source with flags(syslog-protocol): every message is the same object as in the event file | PASS | 20458 compared, 1 shortened by the sensor and marked so, 0 different |
| syslog-ng, tcp, RFC 5424, the source with flags(syslog-protocol): nothing arrived twice | PASS | 0 duplicates |
| syslog-ng, tcp, RFC 5424, the source with flags(syslog-protocol): nothing is missing that the sensor did not count | PASS | 20458 of 20458 events arrived, 0 missing (0 of them from the burst of 20000); the sensor counted 0 it could not hand over |
| syslog-ng, tcp, RFC 5424, the source with flags(syslog-protocol): the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length | PASS | arrived: True; command line 4095 bytes; ArgvTruncated True, ArgvBytes 100035 |
| syslog-ng, tcp, RFC 5424, the source with flags(syslog-protocol): the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged | PASS | arrived: True; 9577 bytes in the file, 3463 as received; command line ends with the mark: True; SyslogShortened 1 |
| syslog-ng, tcp, RFC 5424, the source with flags(syslog-protocol): the 11 awkward arguments (semicolons, quotes, a line feed, control characters, UTF-8, bytes that are no text, a fake header) arrived unchanged | PASS | 11 of 11 arrived and equal the file's |
| syslog-ng, tcp, RFC 5424, the source with flags(syslog-protocol): forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line | PASS | 20458 of 20458 forwarded unchanged, 0 not; a line starts: <134>Dec 25 13:10:34 vm yelloweye[6926]: {"TimeGenerated":"2026-12-25T |
| syslog-ng, tcp, RFC 5424, the source as installed: the sensor's file has the whole workload | PASS | 20458 events in the file: 200 of 200 programs, 11 of 11 with awkward arguments, 1 with the long argument, 1 whose event is 9577 bytes, 20000 of 20000 new files |
| syslog-ng, tcp, RFC 5424, the source as installed: how the receiver read the messages | INFO | program name '1' for 20458 messages, whose text then starts: 2026-12-25T13:10:42.643Z vm yelloweye 7233 - - {"TimeGenerated":"2026- |
| syslog-ng, tcp, RFC 5424, the source as installed: what a query for the program name yelloweye would find | INFO | 0 of 20458 events |
| syslog-ng, tcp, RFC 5424, the source as installed: what goes on to the agent's port | INFO | a line starts: <134>Dec 25 13:10:42 localhost 1 2026-12-25T13:10:42.643Z vm yelloweye 7233 - - {"TimeGenerated":"2026-12-25T1 |

97 checks: 97 pass, 0 fail; 11 rows of information
