# Every destination of the shipper, kit v11 (2026-12-24)

Made with `exec-corpus/shipping/lab.py` and the kit's own Vector 0.60.0, and once more with 0.64.0. 2,500 recorded events go to each destination. On the way the receiver is taken away, the shipper is killed with SIGKILL, and the credentials are refused for a while. Then every event has to be there as it was written. "With a wrong secret": nothing may arrive, and the journal has to say why.

## Defender format, Vector 0.60.0

| Destination | Receiver | Vector | Result | Events | With a wrong secret |
|---|---|---|---|---|---|
| azure-blob | Azurite | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 24 s; at most 58 MiB | refused, and said so |
| datadog | stand-in | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 29 s; at most 63 MiB | refused, and said so |
| elastic (trial licence) | Elasticsearch with the paid features | 0.60.0 | ok | 2500 of 2500 events, 354 twice; 25 s; at most 61 MiB | refused, and said so |
| elastic | Elasticsearch | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 25 s; at most 69 MiB | refused, and said so |
| file | a directory | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 23 s; at most 46 MiB | - |
| gcs | stand-in | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 29 s; at most 55 MiB; Vector gave up on a request, 1 restarts brought it back | - |
| http (proxy) | stand-in | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 29 s; at most 60 MiB | refused, and said so |
| http | stand-in | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 29 s; at most 58 MiB | refused, and said so |
| kafka | Apache Kafka | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 23 s; at most 56 MiB | refused, and said so |
| logscale | stand-in | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 27 s; at most 56 MiB; Vector gave up on a request, 1 restarts brought it back | refused, and said so |
| loki | Grafana Loki | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 25 s; at most 56 MiB | - |
| opensearch | OpenSearch | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 25 s; at most 59 MiB | - |
| s3 (role) | stand-in for S3 and the metadata service | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 29 s; at most 65 MiB | - |
| s3 | Versity S3 gateway | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 24 s; at most 62 MiB | refused, and said so |
| secops | stand-in | 0.60.0 | ok | 2500 of 2500 events, 1959 twice; 43 s; at most 64 MiB; Vector gave up on a request, 7 restarts brought it back | - |
| sentinel | stand-in | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 29 s; at most 64 MiB | - |
| splunk | stand-in | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 27 s; at most 57 MiB; Vector gave up on a request, 1 restarts brought it back | refused, and said so |
| syslog | stand-in (TLS) | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 24 s; at most 53 MiB | refused, and said so |

## ECS, Vector 0.60.0

| Destination | Receiver | Vector | Result | Events | With a wrong secret |
|---|---|---|---|---|---|
| azure-blob | Azurite | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 25 s; at most 58 MiB | refused, and said so |
| datadog | stand-in | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 29 s; at most 56 MiB | refused, and said so |
| elastic (trial licence) | Elasticsearch with the paid features | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 25 s; at most 79 MiB | refused, and said so |
| elastic | Elasticsearch | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 25 s; at most 79 MiB | refused, and said so |
| file | a directory | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 23 s; at most 46 MiB | - |
| gcs | stand-in | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 29 s; at most 56 MiB; Vector gave up on a request, 1 restarts brought it back | - |
| http (proxy) | stand-in | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 29 s; at most 61 MiB | refused, and said so |
| http | stand-in | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 29 s; at most 62 MiB | refused, and said so |
| kafka | Apache Kafka | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 24 s; at most 60 MiB | refused, and said so |
| logscale | stand-in | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 27 s; at most 56 MiB; Vector gave up on a request, 1 restarts brought it back | refused, and said so |
| opensearch | OpenSearch | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 24 s; at most 75 MiB | - |
| s3 (role) | stand-in for S3 and the metadata service | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 29 s; at most 65 MiB | - |
| s3 | Versity S3 gateway | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 25 s; at most 62 MiB | refused, and said so |
| secops | stand-in | 0.60.0 | ok | 2500 of 2500 events, 1936 twice; 44 s; at most 63 MiB; Vector gave up on a request, 7 restarts brought it back | - |
| sentinel | stand-in | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 29 s; at most 70 MiB | - |
| splunk | stand-in | 0.60.0 | ok | 2500 of 2500 events, 235 twice; 27 s; at most 56 MiB; Vector gave up on a request, 1 restarts brought it back | refused, and said so |
| syslog | stand-in (TLS) | 0.60.0 | ok | 2500 of 2500 events, 750 twice; 23 s; at most 53 MiB | refused, and said so |
| loki | Grafana Loki | 0.60.0 | ok | 2500 of 2500 events, 0 twice; 23 s; at most 59 MiB | - |

## Defender format, Vector 0.64.0

| Destination | Receiver | Vector | Result | Events | With a wrong secret |
|---|---|---|---|---|---|
| azure-blob | Azurite | 0.64.0 | ok | 2500 of 2500 events, 0 twice; 24 s; at most 93 MiB | refused, and said so |
| datadog | stand-in | 0.64.0 | ok | 2500 of 2500 events, 1500 twice; 30 s; at most 101 MiB | refused, and said so |
| file | a directory | 0.64.0 | ok | 2500 of 2500 events, 0 twice; 24 s; at most 83 MiB | - |
| gcs | stand-in | 0.64.0 | ok | 2500 of 2500 events, 0 twice; 29 s; at most 95 MiB; Vector gave up on a request, 1 restarts brought it back | - |
| http (proxy) | stand-in | 0.64.0 | ok | 2500 of 2500 events, 0 twice; 29 s; at most 98 MiB | refused, and said so |
| http | stand-in | 0.64.0 | ok | 2500 of 2500 events, 0 twice; 29 s; at most 96 MiB | refused, and said so |
| kafka | Apache Kafka | 0.64.0 | ok | 2500 of 2500 events, 0 twice; 24 s; at most 97 MiB | refused, and said so |
| logscale | stand-in | 0.64.0 | ok | 2500 of 2500 events, 594 twice; 27 s; at most 95 MiB; Vector gave up on a request, 1 restarts brought it back | refused, and said so |
| opensearch | OpenSearch | 0.64.0 | ok | 2500 of 2500 events, 0 twice; 25 s; at most 100 MiB | - |
| s3 (role) | stand-in for S3 and the metadata service | 0.64.0 | ok | 2500 of 2500 events, 0 twice; 29 s; at most 98 MiB | - |
| s3 | Versity S3 gateway | 0.64.0 | ok | 2500 of 2500 events, 0 twice; 25 s; at most 97 MiB | refused, and said so |
| secops | stand-in | 0.64.0 | ok | 2500 of 2500 events, 1959 twice; 43 s; at most 98 MiB; Vector gave up on a request, 6 restarts brought it back | - |
| sentinel | stand-in | 0.64.0 | ok | 2500 of 2500 events, 684 twice; 29 s; at most 100 MiB | - |
| splunk | stand-in | 0.64.0 | ok | 2500 of 2500 events, 246 twice; 27 s; at most 94 MiB; Vector gave up on a request, 1 restarts brought it back | refused, and said so |
| syslog | stand-in (TLS) | 0.64.0 | ok | 2500 of 2500 events, 0 twice; 24 s; at most 92 MiB | refused, and said so |
| elastic (trial licence) | Elasticsearch with the paid features | 0.64.0 | ok | 2500 of 2500 events, 0 twice; 24 s; at most 96 MiB | refused, and said so |
| elastic | Elasticsearch | 0.64.0 | ok | 2500 of 2500 events, 265 twice; 25 s; at most 98 MiB | refused, and said so |
| loki | Grafana Loki | 0.64.0 | ok | 2500 of 2500 events, 0 twice; 24 s; at most 95 MiB | - |

Loki in the second and third table, and Elasticsearch in the third, are from a second run: Loki does not search its memory for what is older than about two and a half hours, which the recording was by then (the test empties that memory first now), and on the busy machine Docker did not manage to pause Elasticsearch.

## Events that a destination refuses (`--poison`)

12 of 3,000 events have something the destination has to refuse: a time where the index wants a number, one that is too old, and the like. The hour after which such an event is passed over is eight seconds here. For Splunk the token is refused for a while as well; for HTTP there follow a wrong setting (400 for everything) and a crash with a half-written position. The two lines about Loki are from a second run, for the reason given above.

```text
ok   datadog 0.60.0 12 of 3000 events are refused for what is in them: held up for 17 s (patience 8 s), then passed over with 228 others that shared a request with them; 2760 arrived; the journal speaks of 240
ok   datadog 0.64.0 12 of 3000 events are refused for what is in them: held up for 19 s (patience 8 s), then passed over with 228 others that shared a request with them; 2760 arrived; the journal speaks of 240
ok   elastic (failure store) 0.60.0 12 of 3000 events do not fit the index: all are taken, 12 of them into the failure store; 2988 are in the stream; no restart, nothing in the journal
ok   elastic (failure store) 0.64.0 12 of 3000 events do not fit the index: all are taken, 12 of them into the failure store; 2988 are in the stream; no restart, nothing in the journal
ok   elastic 0.60.0 12 of 3000 events are refused for what is in them: held up for 27 s (patience 8 s), then passed over with 0 others that shared a request with them; 2988 arrived; the journal speaks of 240
ok   elastic 0.64.0 12 of 3000 events are refused for what is in them: held up for 26 s (patience 8 s), then passed over with 0 others that shared a request with them; 2988 arrived; the journal speaks of 240
ok   http 0.60.0 12 of 3000 events are refused for what is in them: held up for 19 s (patience 8 s), then passed over with 228 others that shared a request with them; 2760 arrived; the journal speaks of 240. Then 400 for everything for 25 s: 1 times nothing was passed over; 0 of 300 events lost. Then a crash that leaves a position nobody has confirmed: 320 of 320 new events arrived
ok   http 0.64.0 12 of 3000 events are refused for what is in them: held up for 15 s (patience 8 s), then passed over with 228 others that shared a request with them; 2760 arrived; the journal speaks of 240. Then 400 for everything for 25 s: 1 times nothing was passed over; 0 of 300 events lost. Then a crash that leaves a position nobody has confirmed: 320 of 320 new events arrived
ok   loki 0.60.0 12 of 3000 events are refused for what is in them: held up for 17 s (patience 8 s), then passed over with 0 others that shared a request with them; 2988 arrived; the journal speaks of 240
ok   loki 0.64.0 12 of 3000 events are refused for what is in them: held up for 19 s (patience 8 s), then passed over with 0 others that shared a request with them; 2988 arrived; the journal speaks of 240
ok   opensearch 0.60.0 12 of 3000 events are refused for what is in them: held up for 20 s (patience 8 s), then passed over with 0 others that shared a request with them; 2988 arrived; the journal speaks of 240
ok   opensearch 0.64.0 12 of 3000 events are refused for what is in them: held up for 23 s (patience 8 s), then passed over with 0 others that shared a request with them; 2988 arrived; the journal speaks of 240
ok   splunk 0.60.0 12 of 3000 events are refused for what is in them and the token for 5 s: held up for 30 s (patience 8 s), then passed over with 228 others that shared a request with them; 2760 arrived; the journal speaks of 240
ok   splunk 0.64.0 12 of 3000 events are refused for what is in them and the token for 5 s: held up for 22 s (patience 8 s), then passed over with 228 others that shared a request with them; 2760 arrived; the journal speaks of 240
```

## Vector without `run.sh` (`--bare`): this has to lose events

```text
FAIL gcs          0.60.0 2000 of 2500 events, 0 twice; 28 s; Vector gave up on a request, 0 restarts brought it back; wrong secret: -
FAIL splunk       0.60.0 2000 of 2500 events, 431 twice; 28 s; Vector gave up on a request, 0 restarts brought it back; wrong secret: refused, and said so
FAIL logscale     0.60.0 2000 of 2500 events, 414 twice; 28 s; Vector gave up on a request, 0 restarts brought it back; wrong secret: refused, and said so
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
ok   a refused credential is not passed over with the event that is refused beside it: copy at 100, exit 1, ['99181796-17', '2', '1798120966']
ok   from the first refusal on requests are small, and have their usual size again when it is over: ['--quiet --config /tmp/yeguard.i5u3koms/c.yaml', '--quiet --internal-log-rate-limit 0 --config /tmp/yeguard.i5u3koms/state/small.yaml', '--quiet --config /tmp/yeguard.i5u3koms/c.yaml']
ok   the pause before the next try grows, a stop ends it at once, and a delivery ends the counting: 0.1, 1.1, 2.1, 4.1 s; stopped after 4.0 s; then ['99181796-17', '1', '0']
ok   a drop, and a position behind it, at the moment the copy is made: the copy does not count: exit 1, copy at 0
ok   a copy that cannot be written does not replace the good one: copy at 100
ok   refusals without a number (Kafka) count as well: copy at 200, exit 1
14 cases, 0 wrong
```
