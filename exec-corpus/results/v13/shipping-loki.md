# Late events and Grafana Loki, kit v13 (2027-01-01)

Made with `exec-corpus/shipping/lab.py --only loki` against the real server (`grafana/loki:latest`, image `4c86f2ad5003`) and Vector 0.60.0. 24,000 events of two hosts, in the order of their times, which are spread over the 72 hours before the run: what waits after a long weekend without Loki. Then the test's usual outage and the kill of the shipper.

With `shipping/vector/loki.yaml` of v12:

```
24000 events, 20292102 bytes
FAIL loki         0.60.0 9980 of 24000 events, 0 twice; 59 s; at most 1 MiB; Vector gave up on a request, 5 restarts brought it back; wrong secret: -
       confirmation of all bytes did not happen within 40 s: 6083784 of 20292102; yelloweye-ship: the destination objects to some events (above). They are sent again from the last confirmed place, for 3600 seconds from the first time on / 2027-01-01T21:33:22.795280Z ERROR sink{component_kind="sink" component_id=loki component_type=loki}: vector::sinks::util::retries: Non-retriable error; dropping the request. error=Server responded with an error: 400 Bad Request / yelloweye-ship: the destination objects to some events (above). They are sent again from the last confirmed place, for 3600 seconds from the first time on
```

With that of v13, where late events have a stream for each hour:

```
24000 events, 20292102 bytes
ok   loki         0.60.0 24000 of 24000 events, 0 twice; 25 s; at most 64 MiB; wrong secret: -
```

The test that runs for every change has 2,880 events from half a day, and a second run in which Loki refuses twelve events for good. With the configuration of v12 the second one fails every time, with that of v13 both pass.
