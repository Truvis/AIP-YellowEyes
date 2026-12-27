# The kit's configurations for the receiving end (2026-12-27)

Made with `exec-corpus/shipping/receivers.py`. Each receiver was started with the file in `shipping/receivers/`, changed only in names, certificates, passwords and paths. The shipper sent it the events with the configuration of `setup.sh`, over TLS, and every member of every event was compared with what was sent. Outages and crashes are not part of this test, see [`shipping.md`](shipping.md).

The events are the sensor's own (`ref-0.8.0`), recorded on the machine described in [`README.md`](README.md). Its kernel has no DNS queries and no messages of the audit system for the sensor, so the third table has made events with those.

## Defender format, recorded

| Receiver | Version | Result | What arrived |
|---|---|---|---|
| rsyslog | 8.2312.0 | ok | 847 of 847 events; 41 hosts at once, 5 names that try to lead out of the directory, a message of 300 KB |
| syslog-ng | 4.8.0 | ok | 847 of 847 events; 41 hosts at once, 5 names that try to lead out of the directory, a message of 300 KB |
| logstash | 9.2.3 | ok | 847 of 847 events; 0 in the failure store; a wrong password: 401 |
| graylog | 7.0 | ok | 847 of 847 events; 0 failures of the indexer; the input's defaults: {'max_message_size': 2097152, 'use_null_delimiter': False} |
| panther | 1.132.220 | ok | 847 of 847 events; of 3 events of something else 0 taken |
| secops | - | ok | 858 events, 0 wrong; {'GENERIC_EVENT': 18, 'FILE_CREATION': 81, 'PROCESS_LAUNCH': 244, 'PROCESS_TERMINATION': 324, 'FILE_MODIFICATION': 81, 'FILE_MOVE': 81, 'NETWORK_CONNECTION': 24, 'USER_LOGIN': 3, 'NETWORK_DNS': 1, 'FILE_READ': 1}; not Google's parser |

## ECS format, recorded

| Receiver | Version | Result | What arrived |
|---|---|---|---|
| rsyslog | 8.2312.0 | ok | 856 of 856 events; 41 hosts at once, 5 names that try to lead out of the directory, a message of 300 KB |
| syslog-ng | 4.8.0 | ok | 856 of 856 events; 41 hosts at once, 5 names that try to lead out of the directory, a message of 300 KB |
| logstash | 9.2.3 | ok | 856 of 856 events; 0 in the failure store; a wrong password: 401 |

## Defender format, made with `sentinel/tools/gen_events.py`

| Receiver | Version | Result | What arrived |
|---|---|---|---|
| panther | 1.132.220 | ok | 2000 of 2000 events; of 3 events of something else 0 taken |
| secops | - | ok | 2011 events, 0 wrong; {'GENERIC_EVENT': 501, 'USER_LOGIN': 171, 'PROCESS_LAUNCH': 669, 'FILE_CREATION': 165, 'PROCESS_TERMINATION': 164, 'FILE_MODIFICATION': 168, 'NETWORK_DNS': 85, 'FILE_READ': 85, 'NETWORK_CONNECTION': 2, 'FILE_MOVE': 1}; not Google's parser |

## What these rows do not say

- **secops is not Google's parser.** That one runs in a tenant only. The test reads the file the way Google's documentation of the syntax says it is read, is strict about what that says goes wrong, and compares the result with the types of Google's field list and with what each type of event needs. Ten faults planted in the parser were all found, each for its own reason, and the parser without them passed.
- **panther** is Panther's own `pantherlog` with the kit's schema, not its HTTP source.
- Nothing here was run against Splunk, LogScale, QRadar, ArcSight, Cribl Stream or Sumo Logic. Their steps in `shipping/RECEIVERS.md` are from the vendors' documentation.
- `rsyslogd -N1` also took `rsyslog.conf` on Ubuntu 22.04 (8.2112) and Rocky Linux 9.9 (8.2604). No events were sent there.

## The size of a request

The shipper's `http` destination with event files waiting, against a stand-in that notes the size of each request before compression. With `HTTP_BATCH_BYTES` the stand-in answered 413 to everything above 1 MB, and never had to.

| Waiting | `HTTP_BATCH_BYTES` | Largest request | Requests | Refused | Events missing |
|---|---|---|---|---|---|
| 6,776 events, 6.2 MB | not set | 5,383,785 bytes | 2 | 0 | 0 |
| the same, and the stand-in refuses above 1 MB | not set | 5,383,785 bytes, then 23,778 | 339 | 1 | 0 |
| 20,328 events, 18.7 MB | 1000000 | 541,401 bytes | 35 | 0 | 0 |
| 2,541 events with long command lines, 30.8 MB | 1000000 | 936,768 bytes | 33 | 0 | 0 |
| 847 events with longer ones than the sensor writes, 71.9 MB | 1000000 | 936,575 bytes | 77 | 0 | 0 |

`lab.py --only 'http (limit)'` is the lasting form of it: an outage, a kill and refused credentials, with a limit of 100,000 bytes, and one request above that fails the test. 847 of 847 events arrived. Without the line in the template the same test fails, with a request of 235,285 bytes.
