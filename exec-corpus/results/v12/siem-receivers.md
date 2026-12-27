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

The shipper's `http` destination with 6,776 events (6.2 MB) waiting, against a stand-in that notes the size of each request before compression:

| The stand-in | The configuration | Largest request taken | Requests | Refused | Events missing |
|---|---|---|---|---|---|
| Takes everything | as `setup.sh` writes it | 5,383,785 bytes | 2 | 0 | 0 |
| 413 above 1 MB | as `setup.sh` writes it | 23,778 bytes | 339 | 1 | 0 |
| 413 above 1 MB | with `batch: {max_events: 500, timeout_secs: 1}` | 466,268 bytes | 14 | 0 | 0 |
