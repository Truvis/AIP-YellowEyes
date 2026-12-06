# Health queries against real sensor output

Each query in `sentinel/queries` (as its model in `sentinel/tools/query_model.py`) over the output of the reference sensor.

**57 checks: 54 pass, 0 fail, 2 blind by design, 1 informational.**

| Query | Situation | Kind | Result | Detail |
|---|---|---|---|---|
| reportid-gaps | intact session | negative | PASS | 361 events, ids 1 to 361: 0 row(s) |
| reportid-gaps | 37 scattered events removed | positive | PASS | reported 37 |
| reportid-gaps | 72 consecutive events removed | positive | PASS | reported 72 |
| reportid-gaps-locate | the removed block is located | positive | PASS | [(121, 192)], removed 121 to 192 |
| reportid-gaps-locate | intact session | negative | PASS | 0 run(s) |
| reportid-gaps | 50 events delivered twice | negative | PASS | 0 row(s): a duplicate is not a hole |
| reportid-gaps | 10 removed and 10 others delivered twice | variation | PASS | MissingEvents 10, DuplicateRows 10: duplicates do not hide holes |
| reportid-gaps | two sessions of one host, holes in one | variation | PASS | [('5bcb0e6c', 12)]: ReportId restarts with each session and is compared per session |
| reportid-gaps | window starts in the middle of a session | variation | PASS | intact: 0 row(s); 5 holes before the window and 7 inside: reported 7 (slack 142 ms) |
| reportid-gaps | holes in the newest 15 minutes | negative | PASS | 0 row(s) 5 minutes after the last event (late arrivals are not reported); 37 once the window covers them |
| reportid-gaps | window ends between two events written out of time order | variation | PASS | ids 198 and 199 (made by swapping the times of two neighbours), 401.000 ms apart: 0 row(s) |
| reportid-gaps | the same without the slack | control | PASS | reports 1 missing that are not: the slack in the query is needed |
| reportid-gaps | the last 100 events of a session lost | blind | BLIND | no hole to see: a lost tail is only visible as silence (sensor-silence) or when later events arrive |
| sensor-silence | stopped with SIGTERM | positive | PASS | LastReason stop (expected stop) |
| sensor-silence | daemon killed with SIGKILL | positive | PASS | LastReason interval (expected interval or start) |
| sensor-silence | cw-kern killed with SIGKILL | positive | PASS | LastReason kern_exit (expected kern_exit) |
| sensor-silence | a sensor that could not start (--strict, a program missing) | positive | PASS | exit code 12; LastReason kern_exit, KernExitCode 12, KernError '--strict: 1 program(s) asked for cannot run on this kernel (see above)' |
| sensor-silence | an orderly stop carries no loader error | negative | PASS | KernExitCode None, KernError '' |
| sensor-silence | sensor running | negative | PASS | 0 row(s) 5 s after its last event, 0 after 14 minutes |
| sensor-silence | the same sensor 16 minutes after its last heartbeat | control | PASS | 1 row(s), LastReason interval |
| sensor-silence | host clock set 20 hours ahead, then the daemon killed | variation | PASS | 1 row(s) 16 minutes after the kill: silence is decided on arrival time |
| sensor-silence | the same decided on the sensor's clock | control | PASS | 0 row(s): the host would look alive for 20 hours, which is why the query uses ingestion_time() |
| sensor-silence | stopped and started again | negative | PASS | 2 sessions, 1 stop heartbeat, 0 row(s): the newest heartbeat counts, whichever session wrote it |
| sensor-integrity | ordinary admin, backup and build activity | negative | PASS | 0 row(s) over 361 events (210 file creations and process starts) |
| sensor-integrity | one process floods file events | negative | PASS | 0 row(s) over 2100 events (1054 file creations and process starts) |
| sensor-integrity | idle sensor | negative | PASS | 0 row(s) over 22 events (7 file creations and process starts) |
| sensor-integrity | go build, cold cache (multi-threaded file creation) | negative | PASS | 0 row(s) over 1750 events (1242 file creations and process starts) |
| sensor-integrity | descriptor swapped by a second thread | positive | PASS | 530 object_mismatch report(s) in 1 row(s), process ['cw-acts'] |
| sensor-integrity | seccomp-faked syscalls, default sensor | blind | BLIND | no row: without --verify-entry the forged events are written, 2 of them marked SyscallFiltered |
| sensor-integrity | seccomp-faked syscalls, --verify-entry | positive | PASS | 2 syscall_skipped report(s) about ['ptrace', 'unlink'], process ['cw-acts'] |
| sensor-integrity | another process reads the ring buffer | positive | PASS | the reader took 921 records; reported unaccounted: 921; reasons ['selfcheck_failed', 'unaccounted'] |
| sensor-integrity | host clock set 30 hours back, then the ring read | variation | PASS | reasons ['selfcheck_failed', 'unaccounted']: the window is on arrival time |
| sensor-integrity | the same windowed on the sensor's clock | control | PASS | 0 row(s): a one-hour window on TimeGenerated never sees them, which is why the query uses ingestion_time() |
| sensor-integrity | the sensor's own test events are held back | positive | PASS | 2 failed self-check(s) reported; reasons ['selfcheck_failed'] |
| sensor-loss | ordinary activity | negative | PASS | 0 row(s) |
| sensor-loss | descriptor swap and faked syscalls | negative | PASS | 0 row(s) |
| sensor-loss | idle sensor | negative | PASS | 0 row(s) |
| sensor-loss | one process floods file events | positive | PASS | 2070 written + 37930 reported lost = 40000; the process did 40000; heartbeat counter 37930 |
| sensor-rate-limited | one process floods file events | positive | PASS | [('cw-acts', 2273, ['FileCreated'])], flooder pid 2273 |
| sensor-rate-limited | ordinary activity | negative | PASS | 0 row(s) |
| sensor-rate-limited | go build, cold cache | info | INFO | 1058 FileCreated; rate limit reached by nobody; lost nothing |
| sensor-health | ordinary activity | negative | PASS | Attention '', SelfCheck file:ok, Snapshot full, VerifyEntry False, ring peak 0.3%, ProgramsMissing '' |
| sensor-health | a kernel program that cannot load (the syscall program, forced) | positive | PASS | Attention 'runs degraded, cannot send: FileCreated,FileDeleted,FileRenamed,FileMo...', ModulesMissing 'file,kernel', ProgramsMissing 'cw_sys_exit'; the run has 57 ProcessCreated and 0 file events |
| sensor-health | heartbeats of a sensor before ref-0.4.0 (no such fields) | variation | PASS | Attention '', Snapshot 'full' taken from the loader's own report |
| sensor-health | a sensor in a PID namespace of its own (a container started without the host's) | positive | PASS | Attention 'runs in a PID namespace of its own: programs of the host tha...', PidNamespace own, ProcLookups off, SelfCheck file:ok |
| sensor-health | the same with the host's /proc given to the sensor (--procfs) | variation | PASS | Attention '': names are looked up in the host's /proc, nothing to attend to |
| sensor-health | a sensor whose own log is not being written (journald was stopped and started) | positive | PASS | Attention 'its own log is not being written: restart the service to reconnect it', LogLinesDropped 21 |
| sensor-health | log lines were dropped earlier, the log works again | negative | PASS | Attention '', LogLinesDropped 21: a count to look at, not a state to attend to |
| sensor-health | heartbeats of a sensor before ref-0.5.0 (no such fields) | variation | PASS | Attention '', PidNamespace '', LogBroken None |
| sensor-health | one process floods file events | negative | PASS | Attention '', RateLimited 37930: the rate limit doing its job needs no attention |
| sensor-health | --verify-entry and faked syscalls | positive | PASS | VerifyEntry True, SyscallsSkipped 2 |
| sensor-health | another process reads the ring buffer | positive | PASS | Attention 'ring buffer read by another process; self-check failed', Unaccounted 921 |
| sensor-health | the sensor's own test events are held back | positive | PASS | Attention 'self-check failed', SelfCheck file:FAILED, SelfChecksFailed 2 |
| LinuxSensorEventsSyslog | every event, through syslog and the parser, equals the file row | positive | PASS | 361 events in the files, 361 rows from syslog: 361 identical in all 44 sensor columns, 0 shortened to fit a message, 0 different |
| LinuxSensorEventsSyslog | messages are plain ASCII, tagged cmdwatch, without a semicolon | positive | PASS | 361 messages |
| LinuxSensorEventsSyslog | events with a semicolon exist in the run | control | PASS | 11 event(s), for example 'sh -c echo alpha; echo "beta gamma"' |
| LinuxSensorEventsSyslog | the same event sent without the sensor's \u003b escaping | control | PASS | arrives changed: Log Analytics removes semicolons from syslog messages, which is why the sensor escapes them |
