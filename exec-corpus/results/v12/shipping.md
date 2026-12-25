# Every destination of the shipper, kit v12 (2026-12-25)

Made with `exec-corpus/shipping/lab.py` and the kit's own Vector 0.60.0, and once more with 0.64.0. 2,500 recorded events go to each destination. On the way the receiver is taken away, the shipper is killed with SIGKILL, and the credentials are refused for a while. Then every event has to be there as it was written. "With a wrong secret": nothing may arrive, and the journal has to say why.

## Defender format, Vector 0.60.0

| Destination | Receiver | Vector | Result | Events | With a wrong secret |
|---|---|---|---|---|---|
| azure-blob | Azurite | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 24 s; at most 55 MiB | refused, and said so |
| datadog | stand-in | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 29 s; at most 57 MiB | refused, and said so |
| elastic (may only write) | stand-in | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 31 s; at most 57 MiB; Vector gave up on a request, 2 restarts brought it back | refused, and said so |
| elastic (trial licence) | Elasticsearch with the paid features | 0.60.0 | ok | 2500 of 2500 events, 1181 twice; 25 s; at most 69 MiB | refused, and said so |
| elastic | Elasticsearch | 0.60.0 | ok | 2500 of 2500 events, 1500 twice; 25 s; at most 69 MiB | refused, and said so |
| file | a directory | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 24 s; at most 42 MiB | - |
| gcs | stand-in | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 30 s; at most 53 MiB; Vector gave up on a request, 2 restarts brought it back | - |
| http (proxy) | stand-in | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 29 s; at most 56 MiB | refused, and said so |
| http | stand-in | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 29 s; at most 58 MiB | refused, and said so |
| kafka | Apache Kafka | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 25 s; at most 55 MiB | refused, and said so |
| logscale | stand-in | 0.60.0 | ok | 2500 of 2500 events, 336 twice; 27 s; at most 55 MiB; Vector gave up on a request, 1 restarts brought it back | refused, and said so |
| loki | Grafana Loki | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 25 s; at most 55 MiB | - |
| opensearch | OpenSearch | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 25 s; at most 59 MiB | - |
| s3 (role behind a proxy) | the same behind a web proxy | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 29 s; at most 63 MiB | - |
| s3 (role) | stand-in for S3 and the metadata service | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 29 s; at most 62 MiB | - |
| s3 | Versity S3 gateway | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 25 s; at most 58 MiB | refused, and said so |
| secops | stand-in | 0.60.0 | ok | 2500 of 2500 events, 1631 twice; 44 s; at most 55 MiB; Vector gave up on a request, 8 restarts brought it back | - |
| sentinel | stand-in | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 29 s; at most 62 MiB | - |
| splunk | stand-in | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 31 s; at most 54 MiB; Vector gave up on a request, 2 restarts brought it back | refused, and said so |
| syslog | stand-in (TLS) | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 24 s; at most 51 MiB | refused, and said so |

## ECS, Vector 0.60.0

| Destination | Receiver | Vector | Result | Events | With a wrong secret |
|---|---|---|---|---|---|
| azure-blob | Azurite | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 24 s; at most 56 MiB | refused, and said so |
| datadog | stand-in | 0.60.0 | ok | 2500 of 2500 events, 1500 twice; 29 s; at most 59 MiB | refused, and said so |
| elastic (may only write) | stand-in | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 31 s; at most 61 MiB; Vector gave up on a request, 2 restarts brought it back | refused, and said so |
| elastic (trial licence) | Elasticsearch with the paid features | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 25 s; at most 78 MiB | refused, and said so |
| elastic | Elasticsearch | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 25 s; at most 77 MiB | refused, and said so |
| file | a directory | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 24 s; at most 42 MiB | - |
| gcs | stand-in | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 30 s; at most 54 MiB; Vector gave up on a request, 2 restarts brought it back | - |
| http (proxy) | stand-in | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 29 s; at most 57 MiB | refused, and said so |
| http | stand-in | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 29 s; at most 58 MiB | refused, and said so |
| kafka | Apache Kafka | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 24 s; at most 55 MiB | refused, and said so |
| logscale | stand-in | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 27 s; at most 54 MiB; Vector gave up on a request, 1 restarts brought it back | refused, and said so |
| loki | Grafana Loki | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 25 s; at most 55 MiB | - |
| opensearch | OpenSearch | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 25 s; at most 75 MiB | - |
| s3 (role behind a proxy) | the same behind a web proxy | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 29 s; at most 60 MiB | - |
| s3 (role) | stand-in for S3 and the metadata service | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 29 s; at most 63 MiB | - |
| s3 | Versity S3 gateway | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 24 s; at most 59 MiB | refused, and said so |
| secops | stand-in | 0.60.0 | ok | 2500 of 2500 events, 1596 twice; 44 s; at most 57 MiB; Vector gave up on a request, 8 restarts brought it back | - |
| sentinel | stand-in | 0.60.0 | ok | 2500 of 2500 events, 84 twice; 29 s; at most 62 MiB | - |
| splunk | stand-in | 0.60.0 | ok | 2500 of 2500 events, 431 twice; 31 s; at most 53 MiB; Vector gave up on a request, 2 restarts brought it back | refused, and said so |
| syslog | stand-in (TLS) | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 24 s; at most 50 MiB | refused, and said so |

## Defender format, Vector 0.64.0

| Destination | Receiver | Vector | Result | Events | With a wrong secret |
|---|---|---|---|---|---|
| azure-blob | Azurite | 0.64.0 | ok | 2500 of 2500 events, 1254 twice; 25 s; at most 98 MiB | refused, and said so |
| datadog | stand-in | 0.64.0 | ok | 2500 of 2500 events, 1500 twice; 29 s; at most 99 MiB | refused, and said so |
| elastic (may only write) | stand-in | 0.64.0 | ok | 2500 of 2500 events, 0 twice; 28 s; at most 98 MiB; Vector gave up on a request, 1 restarts brought it back | refused, and said so |
| elastic (trial licence) | Elasticsearch with the paid features | 0.64.0 | ok | 2500 of 2500 events, 750 twice; 25 s; at most 106 MiB | refused, and said so |
| elastic | Elasticsearch | 0.64.0 | ok | 2500 of 2500 events, 750 twice; 25 s; at most 105 MiB | refused, and said so |
| file | a directory | 0.64.0 | ok | 2500 of 2500 events, 0 twice; 25 s; at most 86 MiB | - |
| gcs | stand-in | 0.64.0 | ok | 2500 of 2500 events, 0 twice; 29 s; at most 92 MiB; Vector gave up on a request, 6 restarts brought it back | - |
| http (proxy) | stand-in | 0.64.0 | ok | 2500 of 2500 events, 0 twice; 30 s; at most 96 MiB | refused, and said so |
| http | stand-in | 0.64.0 | ok | 2500 of 2500 events, 31 twice; 30 s; at most 96 MiB | refused, and said so |
| kafka | Apache Kafka | 0.64.0 | ok | 2500 of 2500 events, 0 twice; 25 s; at most 96 MiB | refused, and said so |
| logscale | stand-in | 0.64.0 | ok | 2500 of 2500 events, 750 twice; 29 s; at most 95 MiB; Vector gave up on a request, 1 restarts brought it back | refused, and said so |
| loki | Grafana Loki | 0.64.0 | ok | 2500 of 2500 events, 0 twice; 25 s; at most 95 MiB | - |
| opensearch | OpenSearch | 0.64.0 | ok | 2500 of 2500 events, 0 twice; 25 s; at most 105 MiB | - |
| s3 (role behind a proxy) | the same behind a web proxy | 0.64.0 | ok | 2500 of 2500 events, 0 twice; 30 s; at most 97 MiB | - |
| s3 (role) | stand-in for S3 and the metadata service | 0.64.0 | ok | 2500 of 2500 events, 1500 twice; 29 s; at most 100 MiB | - |
| s3 | Versity S3 gateway | 0.64.0 | ok | 2500 of 2500 events, 1500 twice; 25 s; at most 98 MiB | refused, and said so |
| secops | stand-in | 0.64.0 | ok | 2500 of 2500 events, 1631 twice; 45 s; at most 98 MiB; Vector gave up on a request, 7 restarts brought it back | - |
| sentinel | stand-in | 0.64.0 | ok | 2500 of 2500 events, 13 twice; 29 s; at most 97 MiB | - |
| splunk | stand-in | 0.64.0 | ok | 2500 of 2500 events, 210 twice; 28 s; at most 94 MiB; Vector gave up on a request, 1 restarts brought it back | refused, and said so |
| syslog | stand-in (TLS) | 0.64.0 | ok | 2500 of 2500 events, 0 twice; 25 s; at most 94 MiB | refused, and said so |

## Events that a destination refuses (`--poison`)

12 of 3,000 events have something the destination has to refuse: a time where the index wants a number, one that is too old, and the like. The hour after which such an event is passed over is eight seconds here. For Splunk the token is refused for a while as well; for HTTP there follow a wrong setting (400 for everything) and a crash with a half-written position. The two lines about Loki are from a second run, for the reason given above.

```text
ok   datadog 0.60.0 12 of 3000 events are refused for what is in them: held up for 17 s (patience 8 s), then passed over with 228 others that shared a request with them; 2760 arrived; the journal speaks of 240
ok   datadog 0.64.0 12 of 3000 events are refused for what is in them: held up for 15 s (patience 8 s), then passed over with 228 others that shared a request with them; 2760 arrived; the journal speaks of 240
ok   elastic (failure store) 0.60.0 12 of 3000 events do not fit the index: all are taken, 12 of them into the failure store; 2988 are in the stream; no restart, nothing in the journal
ok   elastic (failure store) 0.64.0 12 of 3000 events do not fit the index: all are taken, 12 of them into the failure store; 2988 are in the stream; no restart, nothing in the journal
ok   elastic 0.60.0 12 of 3000 events are refused for what is in them: held up for 31 s (patience 8 s), then passed over with 0 others that shared a request with them; 2988 arrived; the journal speaks of 240
ok   elastic 0.64.0 12 of 3000 events are refused for what is in them: held up for 34 s (patience 8 s), then passed over with 0 others that shared a request with them; 2988 arrived; the journal speaks of 240
ok   http 0.60.0 12 of 3000 events are refused for what is in them: held up for 19 s (patience 8 s), then passed over with 228 others that shared a request with them; 2760 arrived; the journal speaks of 240. Then 400 for everything for 15 s: 1 times nothing was passed over; 0 of 300 events lost. Then a crash that leaves a position nobody has confirmed: 320 of 320 new events arrived
ok   http 0.64.0 12 of 3000 events are refused for what is in them: held up for 15 s (patience 8 s), then passed over with 228 others that shared a request with them; 2760 arrived; the journal speaks of 240. Then 400 for everything for 11 s: 1 times nothing was passed over; 0 of 300 events lost. Then a crash that leaves a position nobody has confirmed: 320 of 320 new events arrived
ok   loki 0.60.0 12 of 3000 events are refused for what is in them: held up for 17 s (patience 8 s), then passed over with 0 others that shared a request with them; 2988 arrived; the journal speaks of 240
ok   loki 0.64.0 12 of 3000 events are refused for what is in them: held up for 14 s (patience 8 s), then passed over with 0 others that shared a request with them; 2988 arrived; the journal speaks of 240
ok   opensearch 0.60.0 12 of 3000 events are refused for what is in them: held up for 22 s (patience 8 s), then passed over with 0 others that shared a request with them; 2988 arrived; the journal speaks of 240
ok   opensearch 0.64.0 12 of 3000 events are refused for what is in them: held up for 19 s (patience 8 s), then passed over with 0 others that shared a request with them; 2988 arrived; the journal speaks of 240
ok   splunk 0.60.0 12 of 3000 events are refused for what is in them and the token for 5 s: held up for 30 s (patience 8 s), then passed over with 228 others that shared a request with them; 2760 arrived; the journal speaks of 240
ok   splunk 0.64.0 12 of 3000 events are refused for what is in them and the token for 5 s: held up for 20 s (patience 8 s), then passed over with 228 others that shared a request with them; 2760 arrived; the journal speaks of 240
```

## 220 MB from three days (`--backlog 220`)

```text
ok   s3 0.60.0 228 MB waiting in 72 files: delivered in 16 s in 288 objects, with at most 115 MiB (the unit allows 512); then 300 events a second for 45 s: 3 objects; 301068 of 301068 events, 0 twice
ok   azure-blob 0.60.0 228 MB waiting in 72 files: delivered in 16 s in 288 objects, with at most 116 MiB (the unit allows 512); then 300 events a second for 45 s: 3 objects; 301068 of 301068 events, 0 twice
ok   gcs 0.60.0 228 MB waiting in 72 files: delivered in 16 s in 288 objects, with at most 121 MiB (the unit allows 512); then 300 events a second for 45 s: 3 objects; 301068 of 301068 events, 0 twice
```

## Vector without `run.sh` (`--bare`): this has to lose events

```text
FAIL gcs          0.60.0 2205 of 2756 events, 827 twice; 29 s; at most 57 MiB; Vector gave up on a request, 0 restarts brought it back; wrong secret: -
FAIL splunk       0.60.0 2205 of 2756 events, 827 twice; 29 s; at most 57 MiB; Vector gave up on a request, 0 restarts brought it back; wrong secret: refused, and said so
FAIL logscale     0.60.0 2205 of 2756 events, 261 twice; 29 s; at most 58 MiB; Vector gave up on a request, 0 restarts brought it back; wrong secret: refused, and said so
```

## `run.sh` by itself (`guard.py`)

```text
ok   a position that a kill left half finished is not taken for the confirmed one: [0, 100]
ok   a drop behind a line of 60 KB is seen before the position behind it is taken: exit 1, copy at 100
ok   a line that comes in two parts, with a pause between them, is one line: exit 1, copy at 100
ok   a log that never pauses does not keep the position from being taken: copy at 100
ok   what is about the events starts the clock, what is about the destination does not: 8 and 8 messages
ok   twelve refusals in one burst with deliveries between them are single events: all are passed over: copy at 3000, exit 1
ok   six refusals one after another, reported out of order, are a setting: nothing is passed over: copy at 100, exit 1
ok   the same after ten times the patience, and with something delivered behind them: a program made many such events: after 5 and 10 times the patience the copy is at 100 and 3000
ok   a refused credential is not passed over with the event that is refused beside it: copy at 100, exit 1, ['99181796-17', '2', '1798191314']
ok   from the first refusal on requests are small, and have their usual size again when it is over: ['--quiet --config /tmp/yeguard.8ovty8lo/c.yaml', '--quiet --internal-log-rate-limit 0 --config /tmp/yeguard.8ovty8lo/state/small.yaml', '--quiet --config /tmp/yeguard.8ovty8lo/c.yaml']
ok   a changed configuration that Vector objects to is not used, and the journal says so: ['--quiet --config /tmp/yeguard.ke9jz_eu/c.yaml', '--quiet --internal-log-rate-limit 0 --config /tmp/yeguard.ke9jz_eu/c.yaml']
ok   the pause before the next try grows, a stop ends it at once, and a delivery ends the counting: 0.1, 1.1, 2.1, 4.1 s; stopped after 4.0 s; then ['99181796-17', '1', '0']
ok   a drop, and a position behind it, between the last look at the log and the look at the position: it does not count: exit 1, copy at 100
ok   a copy that cannot be written does not replace the good one: copy at 100
ok   refusals without a number (Kafka) count as well: copy at 200, exit 1
ok   while Vector runs, no program is started but the two that write a copy, and that not for every new position: 4 for 49 positions within 19 seconds, 0 in the 5 seconds after them: dd mv
ok   what was confirmed after the last copy was written is not sent again after a refusal, nor after a stop: [0, 200, 400]
ok   many event files for a bucket: small objects until Vector has read them, and then those of the usual size: ['behind.yaml', 'c.yaml', 'behind.yaml'], the first for 6 s
ok   few event files, or a destination that is no bucket: nothing of that: [(None, 'c.yaml'), (None, 'c.yaml')]
ok   the bucket cannot be reached for a while, and the files get many: small objects from then on: ['c.yaml', 'behind.yaml']
ok   syslog comes in and the destination refuses: the port is closed, for longer each time, and what is there is still tried: 0.1, 1.1, 2.1 s; after a while without a refusal 4.1 s, ['start', '1', '0']
ok   syslog comes in and the destination objects to one event: the others go on: exit None, None
ok   Vector gets the proxy of the configuration in its environment too, and this script does not depend on the language: {'HTTPS_PROXY': 'http://u:a"b\\\\c@proxy:3128', 'LC_ALL': 'C', 'VECTOR_THREADS': '2'}
ok   a share that is not mounted: nothing is started, and nothing is written into the directory below it: [(1, 0, True), (1, 0, True), (None, 1, False)]
24 cases, 0 wrong
```
