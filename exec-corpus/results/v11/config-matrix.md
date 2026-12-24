# Every combination of settings, kit v11 (2026-12-24)

Made with `exec-corpus/config-matrix/matrix.py`. `--check` gives configurations to `yelloweyed --check-config` and compares what it says with what the settings mean; `--mistakes` gives it wrong ones; `--live` starts the sensor with 66 configurations that contain every pair of 25 settings, does something of each kind, and compares the events with what this configuration has to report.

## Checked, and wrong ones

```text
check: 9486 configurations, 45 event types from the documentation, 0 wrong
mistakes: 91 refused and 13 accepted as they have to be, 0 wrong
```

## Live, in the sandbox

```text
live: 66 of 66 runs cover every pair of 25 settings; kernel 6.18.44-fc-v5705, not running here: ye_audit ye_kmod ye_udp4 ye_udp6
live: 66 of 66 as expected in 57 s; 13 did not start because of strict, as they have to
```

Every pair of these settings is in at least one run. Only what differs from the default is shown.

| Run | Settings | Result |
|---|---|---|
| 0 | profile=balanced, modules=file, events=on, shape=ecs+, syslog_format=rfc5424, profile_filters=False, repeats=off, hash=True, snapshot=False, verify_entry=True, fallback=True, rate=0, ring_mb=64, wake=0, reserve=0, keep_hours=72, log_level=error, account=service, given=command line | ok, 68 events |
| 1 | profile=verbose, modules=process,file, events=off, sinks=tcp, shape=columns, filters=drop, redact=False, strict=True, seen=0, cache_max=500, log_level=error | ok, 50 events |
| 2 | modules=kernel, sinks=files,unixgram, shape=ecs, filters=keep, profile_filters=False, repeats=off, hash=True, verify_entry=True, strict=True, fallback=True, seen=0, ring_mb=1, cache_max=0, keep_hours=72, given=command line | ok, 68 events |
| 3 | modules=process, sinks=stdout, syslog_format=rfc5424, filters=keep, redact=False, snapshot=False, rate=0, ring_mb=1, wake=0, reserve=0, cache_max=0, log_level=debug, account=service | ok, 9 events |
| 4 | profile=balanced, modules=network,logon, events=off, sinks=udp, shape=object, filters=drop, profile_filters=False, redact=False, hash=True, snapshot=False, verify_entry=True, seen=0, wake=0, reserve=0, cache_max=500, keep_hours=72, log_level=debug, account=service, given=command line | ok, 21 events |
| 5 | profile=verbose, modules=network,logon, events=on, sinks=files,stdout,tcp, shape=rename, syslog_format=rfc5424, repeats=off, strict=True, rate=0, ring_mb=64, wake=0 | ok, strict: refused to start |
| 6 | profile=balanced, modules=network, events=off, sinks=unixgram, shape=split, syslog_format=rfc5424, filters=drop, profile_filters=False, repeats=off, redact=False, fallback=True, rate=0, cache_max=500, keep_hours=72, account=service | ok, 2 events |
| 7 | profile=balanced, modules=logon, events=on, sinks=unixgram, shape=split, hash=True, snapshot=False, verify_entry=True, strict=True, fallback=True, seen=0, ring_mb=1, reserve=0, log_level=debug, given=command line | ok, strict: refused to start |
| 8 | profile=verbose, shape=ecs+, filters=drop, redact=False, hash=True, strict=True, seen=0, ring_mb=64, cache_max=0, log_level=debug, account=service | ok, strict: refused to start |
| 9 | profile=verbose, sinks=tcp, shape=columns, syslog_format=rfc5424, filters=keep, profile_filters=False, repeats=off, snapshot=False, verify_entry=True, fallback=True, rate=0, wake=0, reserve=0, keep_hours=72, given=command line | ok, 73 events |
| 10 | modules=kernel, events=on, sinks=files,unixgram, shape=ecs, syslog_format=rfc5424, redact=False, snapshot=False, rate=0, wake=0, reserve=0, cache_max=500, log_level=error, account=service | ok, 150 events |
| 11 | profile=verbose, modules=file, events=off, sinks=udp, shape=object, syslog_format=rfc5424, filters=keep, repeats=off, strict=True, fallback=True, rate=0, seen=0, ring_mb=1, cache_max=0, log_level=error | ok, 45 events |
| 12 | profile=verbose, modules=process, events=on, sinks=stdout, filters=drop, profile_filters=False, repeats=off, hash=True, strict=True, fallback=True, rate=0, seen=0, ring_mb=64, cache_max=500, keep_hours=72, given=command line | ok, 22 events |
| 13 | profile=balanced, modules=process,file, sinks=files,stdout,tcp, shape=rename, syslog_format=rfc5424, filters=keep, repeats=off, redact=False, hash=True, verify_entry=True, fallback=True, reserve=0, cache_max=0, keep_hours=72, log_level=debug, account=service, given=command line | ok, 171 events |
| 14 | modules=logon, events=off, sinks=files,stdout,tcp, shape=rename, filters=drop, profile_filters=False, redact=False, snapshot=False, rate=0, seen=0, ring_mb=64, wake=0, keep_hours=72, log_level=error, account=service | ok, 6 events |
| 15 | modules=network, events=on, sinks=tcp, shape=columns, hash=True, snapshot=False, verify_entry=True, strict=True, ring_mb=64, wake=0, reserve=0, cache_max=0, log_level=debug, account=service, given=command line | ok, strict: refused to start |
| 16 | modules=process,file, events=on, sinks=udp, shape=ecs+, profile_filters=False, snapshot=False, fallback=True, rate=0, ring_mb=1, wake=0, reserve=0, given=command line | ok, 46 events |
| 17 | modules=network,logon, shape=split, syslog_format=rfc5424, filters=keep, profile_filters=False, repeats=off, redact=False, snapshot=False, strict=True, fallback=True, ring_mb=1, reserve=0, cache_max=500, keep_hours=72, log_level=error, given=command line | ok, strict: refused to start |
| 18 | profile=balanced, modules=process, events=off, sinks=stdout, syslog_format=rfc5424, profile_filters=False, redact=False, hash=True, snapshot=False, verify_entry=True, fallback=True, seen=0, reserve=0, log_level=error, account=service | ok, 28 events |
| 19 | profile=verbose, modules=file, sinks=unixgram, shape=split, syslog_format=rfc5424, filters=keep, ring_mb=64, wake=0, cache_max=0, keep_hours=72, account=service, given=command line | ok, 29 events |
| 20 | profile=balanced, modules=file, events=off, sinks=files,unixgram, shape=ecs, filters=drop, repeats=off, redact=False, hash=True, verify_entry=True, fallback=True, rate=0, seen=0, ring_mb=64, wake=0, reserve=0, keep_hours=72, log_level=debug, given=command line | ok, 48 events |
| 21 | modules=logon, shape=object, syslog_format=rfc5424, profile_filters=False, repeats=off, redact=False, hash=True, verify_entry=True, fallback=True, rate=0, ring_mb=64, reserve=0 | ok, 11 events |
| 22 | profile=verbose, modules=network, sinks=files,stdout,tcp, shape=ecs+, syslog_format=rfc5424, filters=keep, profile_filters=False, snapshot=False, verify_entry=True, strict=True, fallback=True, seen=0, ring_mb=1, wake=0, reserve=0, cache_max=500, keep_hours=72, log_level=error, given=command line | ok, strict: refused to start |
| 23 | events=on, sinks=unixgram, shape=object, syslog_format=rfc5424, profile_filters=False, redact=False, strict=True, fallback=True, ring_mb=1, reserve=0, cache_max=500, keep_hours=72, log_level=error, given=command line | ok, strict: refused to start |
| 24 | profile=verbose, modules=logon, events=on, shape=ecs, syslog_format=rfc5424, filters=keep, snapshot=False, verify_entry=True, strict=True, fallback=True, seen=0, reserve=0, cache_max=0, keep_hours=72, account=service, given=command line | ok, strict: refused to start |
| 25 | profile=balanced, modules=kernel, events=off, sinks=tcp, shape=rename, syslog_format=rfc5424, filters=drop, repeats=off, hash=True, strict=True, ring_mb=1, wake=0, cache_max=500, log_level=debug, account=service, given=command line | ok, 49 events |
| 26 | profile=balanced, modules=logon, sinks=udp, shape=columns, syslog_format=rfc5424, filters=drop, repeats=off, redact=False, ring_mb=1, reserve=0, cache_max=500, keep_hours=72, log_level=debug | ok, 40 events |
| 27 | profile=balanced, events=off, sinks=udp, shape=ecs, profile_filters=False, hash=True, verify_entry=True, strict=True, rate=0, seen=0, ring_mb=64, cache_max=0, keep_hours=72, account=service, given=command line | ok, strict: refused to start |
| 28 | profile=verbose, modules=kernel, events=off, syslog_format=rfc5424, repeats=off, snapshot=False, strict=True, fallback=True, rate=0, ring_mb=64, wake=0, keep_hours=72, log_level=error | ok, 59 events |
| 29 | modules=kernel, events=off, sinks=unixgram, shape=ecs+, filters=keep, redact=False, verify_entry=True, strict=True, fallback=True, reserve=0, log_level=debug, given=command line | ok, 18 events |
| 30 | modules=file, events=on, sinks=files,stdout,tcp, shape=columns, redact=False, verify_entry=True, rate=0, seen=0, wake=0, reserve=0, cache_max=500, keep_hours=72, account=service, given=command line | ok, 93 events |
| 31 | profile=balanced, modules=network, sinks=udp, shape=rename, profile_filters=False, redact=False, seen=0, wake=0, log_level=error | ok, 27 events |
| 32 | profile=verbose, modules=process,file, events=off, sinks=files,unixgram, syslog_format=rfc5424, filters=drop, profile_filters=False, repeats=off, fallback=True, seen=0, ring_mb=64, reserve=0, cache_max=0, log_level=error | ok, 80 events |
| 33 | modules=network,logon, events=on, sinks=unixgram, shape=columns, syslog_format=rfc5424, filters=keep, repeats=off, hash=True, fallback=True, rate=0, ring_mb=1, wake=0, cache_max=0, account=service | ok, 27 events |
| 34 | modules=process, events=off, sinks=unixgram, shape=rename, syslog_format=rfc5424, filters=drop, verify_entry=True, fallback=True, rate=0, seen=0, wake=0, cache_max=0, keep_hours=72, log_level=debug, given=command line | ok, 2 events |
| 35 | profile=verbose, modules=kernel, events=off, sinks=stdout, shape=columns, syslog_format=rfc5424, filters=keep, profile_filters=False, repeats=off, redact=False, hash=True, snapshot=False, verify_entry=True, rate=0, seen=0, ring_mb=1, cache_max=500, keep_hours=72, log_level=debug, account=service, given=command line | ok, 53 events |
| 36 | modules=process, events=on, sinks=files,stdout,tcp, shape=ecs, syslog_format=rfc5424, filters=drop, redact=False, snapshot=False, strict=True, fallback=True, ring_mb=1, reserve=0, cache_max=0, log_level=error, account=service, given=command line | ok, 114 events |
| 37 | profile=balanced, modules=process,file, sinks=unixgram, shape=ecs, filters=drop, profile_filters=False, snapshot=False, strict=True, seen=0, ring_mb=64, wake=0, reserve=0, cache_max=0 | ok, 52 events |
| 38 | profile=verbose, modules=process, sinks=files,unixgram, shape=object, syslog_format=rfc5424, repeats=off, redact=False, verify_entry=True, strict=True, rate=0, wake=0, reserve=0, cache_max=0, log_level=error | ok, 54 events |
| 39 | profile=verbose, sinks=files,stdout,tcp, repeats=off, redact=False, snapshot=False, fallback=True, rate=0, cache_max=500, account=service | ok, 372 events |
| 40 | profile=verbose, modules=process, sinks=tcp, shape=ecs+, filters=drop, profile_filters=False, redact=False, hash=True, snapshot=False, verify_entry=True, strict=True, fallback=True, seen=0, ring_mb=1, keep_hours=72, log_level=debug, account=service | ok, 20 events |
| 41 | modules=logon, sinks=files,unixgram, shape=ecs+, filters=keep, repeats=off, redact=False, hash=True, fallback=True, seen=0, ring_mb=1, keep_hours=72, account=service, given=command line | ok, 28 events |
| 42 | profile=balanced, modules=file, events=off, sinks=stdout, shape=rename, filters=drop, repeats=off, redact=False, hash=True, strict=True, seen=0, reserve=0, log_level=error, given=command line | ok, 21 events |
| 43 | profile=verbose, modules=logon, events=off, sinks=tcp, syslog_format=rfc5424, filters=keep, profile_filters=False, snapshot=False, verify_entry=True, fallback=True, rate=0, seen=0, ring_mb=64, reserve=0, cache_max=0, log_level=error, given=command line | ok, 26 events |
| 44 | profile=balanced, modules=kernel, events=on, sinks=files,stdout,tcp, shape=split, filters=keep, repeats=off, redact=False, verify_entry=True, fallback=True, rate=0, ring_mb=1, wake=0, reserve=0, cache_max=500, keep_hours=72, log_level=debug | ok, 56 events |
| 45 | profile=verbose, modules=network,logon, events=off, sinks=stdout, shape=ecs, filters=keep, snapshot=False, strict=True, ring_mb=64, wake=0, log_level=error | ok, strict: refused to start |
| 46 | profile=balanced, modules=process,file, sinks=stdout, shape=object, filters=keep, repeats=off, hash=True, verify_entry=True, strict=True, ring_mb=1, account=service, given=command line | ok, 46 events |
| 47 | events=off, sinks=files,unixgram, shape=rename, repeats=off, hash=True, seen=0, wake=0, reserve=0, cache_max=0, account=service, given=command line | ok, 18 events |
| 48 | modules=process, sinks=udp, shape=split, syslog_format=rfc5424, filters=keep, profile_filters=False, repeats=off, redact=False, verify_entry=True, fallback=True, ring_mb=1, reserve=0, cache_max=0, log_level=error, account=service | ok, 15 events |
| 49 | profile=verbose, events=on, sinks=stdout, shape=split, profile_filters=False, repeats=off, redact=False, snapshot=False, reserve=0, cache_max=500, keep_hours=72, log_level=error, given=command line | ok, 31 events |
| 50 | profile=balanced, modules=process, events=off, shape=columns, filters=drop, repeats=off, redact=False, snapshot=False, verify_entry=True, seen=0, ring_mb=64, reserve=0, log_level=debug, given=command line | ok, 25 events |
| 51 | modules=kernel, sinks=udp, shape=object, filters=keep, verify_entry=True, ring_mb=1, reserve=0, log_level=debug | ok, 41 events |
| 52 | modules=network, sinks=files,stdout,tcp, shape=object, filters=drop, repeats=off, snapshot=False, verify_entry=True, strict=True, fallback=True, rate=0, keep_hours=72, log_level=error | ok, 54 events |
| 53 | modules=file, sinks=tcp, filters=keep, redact=False, snapshot=False, strict=True, rate=0, ring_mb=64, keep_hours=72, log_level=debug | ok, 25 events |
| 54 | profile=verbose, modules=network, events=off, sinks=stdout, shape=ecs+, syslog_format=rfc5424, profile_filters=False, redact=False, hash=True, verify_entry=True, ring_mb=64, reserve=0, log_level=debug, account=service | ok, 32 events |
| 55 | modules=process,file, events=on, sinks=tcp, shape=split, repeats=off, hash=True, verify_entry=True, strict=True, fallback=True, ring_mb=1, reserve=0, cache_max=0, keep_hours=72, log_level=debug | ok, 26 events |
| 56 | profile=verbose, modules=network, events=off, shape=ecs, syslog_format=rfc5424, repeats=off, redact=False, hash=True, verify_entry=True, ring_mb=64, wake=0, cache_max=500, keep_hours=72, account=service | ok, 26 events |
| 57 | profile=verbose, modules=network,logon, events=on, sinks=files,unixgram, shape=split, filters=drop, profile_filters=False, repeats=off, strict=True, rate=0, ring_mb=64, wake=0, reserve=0, cache_max=500, account=service, given=command line | ok, strict: refused to start |
| 58 | profile=balanced, modules=network,logon, sinks=tcp, shape=ecs+, repeats=off, redact=False, hash=True, verify_entry=True, reserve=0, cache_max=500, log_level=error, account=service, given=command line | ok, 54 events |
| 59 | profile=balanced, modules=network,logon, events=on, sinks=udp, repeats=off, redact=False, verify_entry=True, seen=0, ring_mb=1, keep_hours=72, account=service | ok, 35 events |
| 60 | profile=verbose, modules=process,file, shape=rename, syslog_format=rfc5424, hash=True, snapshot=False, strict=True, fallback=True, rate=0, ring_mb=64, wake=0, cache_max=0, keep_hours=72, log_level=error | ok, 48 events |
| 61 | profile=verbose, modules=network, events=on, sinks=files,unixgram, shape=columns, filters=keep, snapshot=False, verify_entry=True, fallback=True, ring_mb=1, wake=0, log_level=debug, given=command line | ok, 92 events |
| 62 | modules=network, events=off, sinks=unixgram, filters=keep, repeats=off, redact=False, hash=True, verify_entry=True, seen=0, ring_mb=64, wake=0, log_level=debug, given=command line | ok, 5 events |
| 63 | profile=verbose, modules=file, events=off, sinks=tcp, shape=ecs, syslog_format=rfc5424, filters=keep, profile_filters=False, repeats=off, redact=False, hash=True, snapshot=False, strict=True, seen=0, ring_mb=1, wake=0, reserve=0, cache_max=500, log_level=error, account=service, given=command line | ok, 28 events |
| 64 | profile=balanced, modules=network,logon, events=on, sinks=tcp, shape=object, filters=drop, profile_filters=False, repeats=off, hash=True, snapshot=False, strict=True, fallback=True, reserve=0, cache_max=0, log_level=debug, account=service, given=command line | ok, strict: refused to start |
| 65 | profile=balanced, modules=logon, events=on, sinks=stdout, shape=rename, syslog_format=rfc5424, filters=keep, profile_filters=False, hash=True, snapshot=False, strict=True, seen=0, ring_mb=64, wake=0, reserve=0, cache_max=0, keep_hours=72, log_level=debug, account=service, given=command line | ok, strict: refused to start |

## Live, on Ubuntu 24.04 with its own kernel, where every program runs

```text
live: 66 of 66 runs cover every pair of 25 settings; kernel 6.8.0-155-generic, not running here: nothing
live: 66 of 66 as expected in 1043 s; 0 did not start because of strict, as they have to
```

Every pair of these settings is in at least one run. Only what differs from the default is shown.

| Run | Settings | Result |
|---|---|---|
| 0 | profile=balanced, modules=file, events=on, shape=ecs+, syslog_format=rfc5424, profile_filters=False, repeats=off, hash=True, snapshot=False, verify_entry=True, fallback=True, rate=0, ring_mb=64, wake=0, reserve=0, keep_hours=72, log_level=error, account=service, given=command line | ok, 63 events |
| 1 | profile=verbose, modules=process,file, events=off, sinks=tcp, shape=columns, filters=drop, redact=False, strict=True, seen=0, cache_max=500, log_level=error | ok, 50 events |
| 2 | modules=kernel, sinks=files,unixgram, shape=ecs, filters=keep, profile_filters=False, repeats=off, hash=True, verify_entry=True, strict=True, fallback=True, seen=0, ring_mb=1, cache_max=0, keep_hours=72, given=command line | ok, 48 events |
| 3 | modules=process, sinks=stdout, syslog_format=rfc5424, filters=keep, redact=False, snapshot=False, rate=0, ring_mb=1, wake=0, reserve=0, cache_max=0, log_level=debug, account=service | ok, 9 events |
| 4 | profile=balanced, modules=network,logon, events=off, sinks=udp, shape=object, filters=drop, profile_filters=False, redact=False, hash=True, snapshot=False, verify_entry=True, seen=0, wake=0, reserve=0, cache_max=500, keep_hours=72, log_level=debug, account=service, given=command line | ok, 39 events |
| 5 | profile=verbose, modules=network,logon, events=on, sinks=files,stdout,tcp, shape=rename, syslog_format=rfc5424, repeats=off, strict=True, rate=0, ring_mb=64, wake=0 | ok, 165 events |
| 6 | profile=balanced, modules=network, events=off, sinks=unixgram, shape=split, syslog_format=rfc5424, filters=drop, profile_filters=False, repeats=off, redact=False, fallback=True, rate=0, cache_max=500, keep_hours=72, account=service | ok, 8 events |
| 7 | profile=balanced, modules=logon, events=on, sinks=unixgram, shape=split, hash=True, snapshot=False, verify_entry=True, strict=True, fallback=True, seen=0, ring_mb=1, reserve=0, log_level=debug, given=command line | ok, 20 events |
| 8 | profile=verbose, shape=ecs+, filters=drop, redact=False, hash=True, strict=True, seen=0, ring_mb=64, cache_max=0, log_level=debug, account=service | ok, 96 events |
| 9 | profile=verbose, sinks=tcp, shape=columns, syslog_format=rfc5424, filters=keep, profile_filters=False, repeats=off, snapshot=False, verify_entry=True, fallback=True, rate=0, wake=0, reserve=0, keep_hours=72, given=command line | ok, 116 events |
| 10 | modules=kernel, events=on, sinks=files,unixgram, shape=ecs, syslog_format=rfc5424, redact=False, snapshot=False, rate=0, wake=0, reserve=0, cache_max=500, log_level=error, account=service | ok, 82 events |
| 11 | profile=verbose, modules=file, events=off, sinks=udp, shape=object, syslog_format=rfc5424, filters=keep, repeats=off, strict=True, fallback=True, rate=0, seen=0, ring_mb=1, cache_max=0, log_level=error | ok, 34 events |
| 12 | profile=verbose, modules=process, events=on, sinks=stdout, filters=drop, profile_filters=False, repeats=off, hash=True, strict=True, fallback=True, rate=0, seen=0, ring_mb=64, cache_max=500, keep_hours=72, given=command line | ok, 20 events |
| 13 | profile=balanced, modules=process,file, sinks=files,stdout,tcp, shape=rename, syslog_format=rfc5424, filters=keep, repeats=off, redact=False, hash=True, verify_entry=True, fallback=True, reserve=0, cache_max=0, keep_hours=72, log_level=debug, account=service, given=command line | ok, 156 events |
| 14 | modules=logon, events=off, sinks=files,stdout,tcp, shape=rename, filters=drop, profile_filters=False, redact=False, snapshot=False, rate=0, seen=0, ring_mb=64, wake=0, keep_hours=72, log_level=error, account=service | ok, 12 events |
| 15 | modules=network, events=on, sinks=tcp, shape=columns, hash=True, snapshot=False, verify_entry=True, strict=True, ring_mb=64, wake=0, reserve=0, cache_max=0, log_level=debug, account=service, given=command line | ok, 37 events |
| 16 | modules=process,file, events=on, sinks=udp, shape=ecs+, profile_filters=False, snapshot=False, fallback=True, rate=0, ring_mb=1, wake=0, reserve=0, given=command line | ok, 31 events |
| 17 | modules=network,logon, shape=split, syslog_format=rfc5424, filters=keep, profile_filters=False, repeats=off, redact=False, snapshot=False, strict=True, fallback=True, ring_mb=1, reserve=0, cache_max=500, keep_hours=72, log_level=error, given=command line | ok, 20 events |
| 18 | profile=balanced, modules=process, events=off, sinks=stdout, syslog_format=rfc5424, profile_filters=False, redact=False, hash=True, snapshot=False, verify_entry=True, fallback=True, seen=0, reserve=0, log_level=error, account=service | ok, 16 events |
| 19 | profile=verbose, modules=file, sinks=unixgram, shape=split, syslog_format=rfc5424, filters=keep, ring_mb=64, wake=0, cache_max=0, keep_hours=72, account=service, given=command line | ok, 20 events |
| 20 | profile=balanced, modules=file, events=off, sinks=files,unixgram, shape=ecs, filters=drop, repeats=off, redact=False, hash=True, verify_entry=True, fallback=True, rate=0, seen=0, ring_mb=64, wake=0, reserve=0, keep_hours=72, log_level=debug, given=command line | ok, 44 events |
| 21 | modules=logon, shape=object, syslog_format=rfc5424, profile_filters=False, repeats=off, redact=False, hash=True, verify_entry=True, fallback=True, rate=0, ring_mb=64, reserve=0 | ok, 11 events |
| 22 | profile=verbose, modules=network, sinks=files,stdout,tcp, shape=ecs+, syslog_format=rfc5424, filters=keep, profile_filters=False, snapshot=False, verify_entry=True, strict=True, fallback=True, seen=0, ring_mb=1, wake=0, reserve=0, cache_max=500, keep_hours=72, log_level=error, given=command line | ok, 153 events |
| 23 | events=on, sinks=unixgram, shape=object, syslog_format=rfc5424, profile_filters=False, redact=False, strict=True, fallback=True, ring_mb=1, reserve=0, cache_max=500, keep_hours=72, log_level=error, given=command line | ok, 112 events |
| 24 | profile=verbose, modules=logon, events=on, shape=ecs, syslog_format=rfc5424, filters=keep, snapshot=False, verify_entry=True, strict=True, fallback=True, seen=0, reserve=0, cache_max=0, keep_hours=72, account=service, given=command line | ok, 23 events |
| 25 | profile=balanced, modules=kernel, events=off, sinks=tcp, shape=rename, syslog_format=rfc5424, filters=drop, repeats=off, hash=True, strict=True, ring_mb=1, wake=0, cache_max=500, log_level=debug, account=service, given=command line | ok, 37 events |
| 26 | profile=balanced, modules=logon, sinks=udp, shape=columns, syslog_format=rfc5424, filters=drop, repeats=off, redact=False, ring_mb=1, reserve=0, cache_max=500, keep_hours=72, log_level=debug | ok, 27 events |
| 27 | profile=balanced, events=off, sinks=udp, shape=ecs, profile_filters=False, hash=True, verify_entry=True, strict=True, rate=0, seen=0, ring_mb=64, cache_max=0, keep_hours=72, account=service, given=command line | ok, 48 events |
| 28 | profile=verbose, modules=kernel, events=off, syslog_format=rfc5424, repeats=off, snapshot=False, strict=True, fallback=True, rate=0, ring_mb=64, wake=0, keep_hours=72, log_level=error | ok, 37 events |
| 29 | modules=kernel, events=off, sinks=unixgram, shape=ecs+, filters=keep, redact=False, verify_entry=True, strict=True, fallback=True, reserve=0, log_level=debug, given=command line | ok, 6 events |
| 30 | modules=file, events=on, sinks=files,stdout,tcp, shape=columns, redact=False, verify_entry=True, rate=0, seen=0, wake=0, reserve=0, cache_max=500, keep_hours=72, account=service, given=command line | ok, 153 events |
| 31 | profile=balanced, modules=network, sinks=udp, shape=rename, profile_filters=False, redact=False, seen=0, wake=0, log_level=error | ok, 53 events |
| 32 | profile=verbose, modules=process,file, events=off, sinks=files,unixgram, syslog_format=rfc5424, filters=drop, profile_filters=False, repeats=off, fallback=True, seen=0, ring_mb=64, reserve=0, cache_max=0, log_level=error | ok, 82 events |
| 33 | modules=network,logon, events=on, sinks=unixgram, shape=columns, syslog_format=rfc5424, filters=keep, repeats=off, hash=True, fallback=True, rate=0, ring_mb=1, wake=0, cache_max=0, account=service | ok, 53 events |
| 34 | modules=process, events=off, sinks=unixgram, shape=rename, syslog_format=rfc5424, filters=drop, verify_entry=True, fallback=True, rate=0, seen=0, wake=0, cache_max=0, keep_hours=72, log_level=debug, given=command line | ok, 4 events |
| 35 | profile=verbose, modules=kernel, events=off, sinks=stdout, shape=columns, syslog_format=rfc5424, filters=keep, profile_filters=False, repeats=off, redact=False, hash=True, snapshot=False, verify_entry=True, rate=0, seen=0, ring_mb=1, cache_max=500, keep_hours=72, log_level=debug, account=service, given=command line | ok, 35 events |
| 36 | modules=process, events=on, sinks=files,stdout,tcp, shape=ecs, syslog_format=rfc5424, filters=drop, redact=False, snapshot=False, strict=True, fallback=True, ring_mb=1, reserve=0, cache_max=0, log_level=error, account=service, given=command line | ok, 60 events |
| 37 | profile=balanced, modules=process,file, sinks=unixgram, shape=ecs, filters=drop, profile_filters=False, snapshot=False, strict=True, seen=0, ring_mb=64, wake=0, reserve=0, cache_max=0 | ok, 29 events |
| 38 | profile=verbose, modules=process, sinks=files,unixgram, shape=object, syslog_format=rfc5424, repeats=off, redact=False, verify_entry=True, strict=True, rate=0, wake=0, reserve=0, cache_max=0, log_level=error | ok, 56 events |
| 39 | profile=verbose, sinks=files,stdout,tcp, repeats=off, redact=False, snapshot=False, fallback=True, rate=0, cache_max=500, account=service | ok, 363 events |
| 40 | profile=verbose, modules=process, sinks=tcp, shape=ecs+, filters=drop, profile_filters=False, redact=False, hash=True, snapshot=False, verify_entry=True, strict=True, fallback=True, seen=0, ring_mb=1, keep_hours=72, log_level=debug, account=service | ok, 38 events |
| 41 | modules=logon, sinks=files,unixgram, shape=ecs+, filters=keep, repeats=off, redact=False, hash=True, fallback=True, seen=0, ring_mb=1, keep_hours=72, account=service, given=command line | ok, 28 events |
| 42 | profile=balanced, modules=file, events=off, sinks=stdout, shape=rename, filters=drop, repeats=off, redact=False, hash=True, strict=True, seen=0, reserve=0, log_level=error, given=command line | ok, 24 events |
| 43 | profile=verbose, modules=logon, events=off, sinks=tcp, syslog_format=rfc5424, filters=keep, profile_filters=False, snapshot=False, verify_entry=True, fallback=True, rate=0, seen=0, ring_mb=64, reserve=0, cache_max=0, log_level=error, given=command line | ok, 16 events |
| 44 | profile=balanced, modules=kernel, events=on, sinks=files,stdout,tcp, shape=split, filters=keep, repeats=off, redact=False, verify_entry=True, fallback=True, rate=0, ring_mb=1, wake=0, reserve=0, cache_max=500, keep_hours=72, log_level=debug | ok, 76 events |
| 45 | profile=verbose, modules=network,logon, events=off, sinks=stdout, shape=ecs, filters=keep, snapshot=False, strict=True, ring_mb=64, wake=0, log_level=error | ok, 40 events |
| 46 | profile=balanced, modules=process,file, sinks=stdout, shape=object, filters=keep, repeats=off, hash=True, verify_entry=True, strict=True, ring_mb=1, account=service, given=command line | ok, 55 events |
| 47 | events=off, sinks=files,unixgram, shape=rename, repeats=off, hash=True, seen=0, wake=0, reserve=0, cache_max=0, account=service, given=command line | ok, 36 events |
| 48 | modules=process, sinks=udp, shape=split, syslog_format=rfc5424, filters=keep, profile_filters=False, repeats=off, redact=False, verify_entry=True, fallback=True, ring_mb=1, reserve=0, cache_max=0, log_level=error, account=service | ok, 12 events |
| 49 | profile=verbose, events=on, sinks=stdout, shape=split, profile_filters=False, repeats=off, redact=False, snapshot=False, reserve=0, cache_max=500, keep_hours=72, log_level=error, given=command line | ok, 33 events |
| 50 | profile=balanced, modules=process, events=off, shape=columns, filters=drop, repeats=off, redact=False, snapshot=False, verify_entry=True, seen=0, ring_mb=64, reserve=0, log_level=debug, given=command line | ok, 26 events |
| 51 | modules=kernel, sinks=udp, shape=object, filters=keep, verify_entry=True, ring_mb=1, reserve=0, log_level=debug | ok, 16 events |
| 52 | modules=network, sinks=files,stdout,tcp, shape=object, filters=drop, repeats=off, snapshot=False, verify_entry=True, strict=True, fallback=True, rate=0, keep_hours=72, log_level=error | ok, 39 events |
| 53 | modules=file, sinks=tcp, filters=keep, redact=False, snapshot=False, strict=True, rate=0, ring_mb=64, keep_hours=72, log_level=debug | ok, 13 events |
| 54 | profile=verbose, modules=network, events=off, sinks=stdout, shape=ecs+, syslog_format=rfc5424, profile_filters=False, redact=False, hash=True, verify_entry=True, ring_mb=64, reserve=0, log_level=debug, account=service | ok, 38 events |
| 55 | modules=process,file, events=on, sinks=tcp, shape=split, repeats=off, hash=True, verify_entry=True, strict=True, fallback=True, ring_mb=1, reserve=0, cache_max=0, keep_hours=72, log_level=debug | ok, 18 events |
| 56 | profile=verbose, modules=network, events=off, shape=ecs, syslog_format=rfc5424, repeats=off, redact=False, hash=True, verify_entry=True, ring_mb=64, wake=0, cache_max=500, keep_hours=72, account=service | ok, 25 events |
| 57 | profile=verbose, modules=network,logon, events=on, sinks=files,unixgram, shape=split, filters=drop, profile_filters=False, repeats=off, strict=True, rate=0, ring_mb=64, wake=0, reserve=0, cache_max=500, account=service, given=command line | ok, 39 events |
| 58 | profile=balanced, modules=network,logon, sinks=tcp, shape=ecs+, repeats=off, redact=False, hash=True, verify_entry=True, reserve=0, cache_max=500, log_level=error, account=service, given=command line | ok, 30 events |
| 59 | profile=balanced, modules=network,logon, events=on, sinks=udp, repeats=off, redact=False, verify_entry=True, seen=0, ring_mb=1, keep_hours=72, account=service | ok, 35 events |
| 60 | profile=verbose, modules=process,file, shape=rename, syslog_format=rfc5424, hash=True, snapshot=False, strict=True, fallback=True, rate=0, ring_mb=64, wake=0, cache_max=0, keep_hours=72, log_level=error | ok, 54 events |
| 61 | profile=verbose, modules=network, events=on, sinks=files,unixgram, shape=columns, filters=keep, snapshot=False, verify_entry=True, fallback=True, ring_mb=1, wake=0, log_level=debug, given=command line | ok, 56 events |
| 62 | modules=network, events=off, sinks=unixgram, filters=keep, repeats=off, redact=False, hash=True, verify_entry=True, seen=0, ring_mb=64, wake=0, log_level=debug, given=command line | ok, 8 events |
| 63 | profile=verbose, modules=file, events=off, sinks=tcp, shape=ecs, syslog_format=rfc5424, filters=keep, profile_filters=False, repeats=off, redact=False, hash=True, snapshot=False, strict=True, seen=0, ring_mb=1, wake=0, reserve=0, cache_max=500, log_level=error, account=service, given=command line | ok, 22 events |
| 64 | profile=balanced, modules=network,logon, events=on, sinks=tcp, shape=object, filters=drop, profile_filters=False, repeats=off, hash=True, snapshot=False, strict=True, fallback=True, reserve=0, cache_max=0, log_level=debug, account=service, given=command line | ok, 54 events |
| 65 | profile=balanced, modules=logon, events=on, sinks=stdout, shape=rename, syslog_format=rfc5424, filters=keep, profile_filters=False, hash=True, snapshot=False, strict=True, seen=0, ring_mb=64, wake=0, reserve=0, cache_max=0, keep_hours=72, log_level=debug, account=service, given=command line | ok, 41 events |
