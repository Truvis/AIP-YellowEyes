PASS  reportid-gaps: intact session [negative] 480 events, ids 1 to 480: 0 row(s)
PASS  reportid-gaps: 37 scattered events removed [positive] reported 37
PASS  reportid-gaps: 96 consecutive events removed [positive] reported 96
PASS  reportid-gaps-locate: the removed block is located [positive] [(161, 256)], removed 161 to 256
PASS  reportid-gaps-locate: intact session [negative] 0 run(s)
PASS  reportid-gaps: 50 events delivered twice [negative] 0 row(s): a duplicate is not a hole
PASS  reportid-gaps: 10 removed and 10 others delivered twice [variation] MissingEvents 10, DuplicateRows 10: duplicates do not hide holes
PASS  reportid-gaps: two sessions of one host, holes in one [variation] [('d679710f', 12)]: ReportId restarts with each session and is compared per session
PASS  reportid-gaps: window starts in the middle of a session [variation] intact: 0 row(s); 5 holes before the window and 7 inside: reported 7 (slack 137 ms)
PASS  reportid-gaps: holes in the newest 15 minutes [negative] 0 row(s) 5 minutes after the last event (late arrivals are not reported); 37 once the window covers them
PASS  reportid-gaps: window ends between two events written out of time order [variation] ids 241 and 242 (made by swapping the times of two neighbours), 1.000 ms apart: 0 row(s)
PASS  reportid-gaps: the same without the slack [control] reports 1 missing that are not: the slack in the query is needed
BLIND reportid-gaps: the last 100 events of a session lost [blind] no hole to see: a lost tail is only visible as silence (sensor-silence) or when later events arrive
PASS  reportid-gaps: the first 20 events of a session lost [positive] reported 20: the time the sensor has been running gives the beginning away
PASS  reportid-gaps-locate: the lost beginning is located [positive] [(1, 20)]
PASS  reportid-gaps: the host was suspended for 26 hours in the middle of the session [negative] 0 row(s): a heartbeat outside of the window shows that the session is older than it says
PASS  reportid-gaps: the host's clock was 5 hours ahead until the middle of the session [negative] 0 row(s): a heartbeat outside of the window shows that the session is older than it says
PASS  sensor-silence: stopped with SIGTERM [positive] LastReason stop (expected stop)
PASS  sensor-silence: daemon killed with SIGKILL [positive] LastReason interval (expected interval or start)
PASS  sensor-silence: ye-kern killed with SIGKILL [positive] LastReason kern_exit (expected kern_exit)
PASS  sensor-silence: a sensor that could not start (--strict, a program missing) [positive] exit code 12; LastReason kern_exit, KernExitCode 12, KernError '--strict: 4 program(s) asked for cannot run on this kernel (see above)'
PASS  sensor-silence: an orderly stop carries no loader error [negative] KernExitCode None, KernError ''
PASS  sensor-silence: sensor running [negative] 0 row(s) 5 s after its last event, 0 after 14 minutes
PASS  sensor-silence: the same sensor 16 minutes after its last heartbeat [control] 1 row(s), LastReason interval
PASS  sensor-silence: host clock set 20 hours ahead, then the daemon killed [variation] 1 row(s) 16 minutes after the kill: silence is decided on arrival time
PASS  sensor-silence: the same decided on the sensor's clock [control] 0 row(s): the host would look alive for 20 hours, which is why the query uses ingestion_time()
PASS  sensor-silence: stopped and started again [negative] 2 sessions, 1 stop heartbeat, 0 row(s): the newest heartbeat counts, whichever session wrote it
PASS  sensor-integrity: ordinary admin, backup and build activity [negative] 0 row(s) over 480 events (212 file creations and process starts)
PASS  sensor-integrity: one process floods file events [negative] 0 row(s) over 2079 events (1040 file creations and process starts)
PASS  sensor-integrity: idle sensor [negative] 0 row(s) over 24 events (7 file creations and process starts)
PASS  sensor-integrity: go build, cold cache (multi-threaded file creation) [negative] 0 row(s) over 4243 events (1436 file creations and process starts)
PASS  sensor-integrity: descriptor swapped by a second thread [positive] 57 object_mismatch report(s) in 1 row(s), process ['ye-acts']
BLIND sensor-integrity: seccomp-faked syscalls, default sensor [blind] no row: without --verify-entry the forged events are written, 2 of them marked SyscallFiltered
PASS  sensor-integrity: seccomp-faked syscalls, --verify-entry [positive] 2 syscall_skipped report(s) about ['ptrace', 'unlink'], process ['ye-acts']
PASS  sensor-integrity: another process reads the ring buffer [positive] the reader took 927 records; reported unaccounted: 927; reasons ['selfcheck_failed', 'unaccounted']
PASS  sensor-integrity: host clock set 30 hours back, then the ring read [variation] reasons ['selfcheck_failed', 'unaccounted']: the window is on arrival time
PASS  sensor-integrity: the same windowed on the sensor's clock [control] 0 row(s): a one-hour window on TimeGenerated never sees them, which is why the query uses ingestion_time()
PASS  sensor-integrity: the sensor's own test events are held back [positive] 2 failed self-check(s) reported; reasons ['selfcheck_failed']
PASS  sensor-loss: ordinary activity [negative] 0 row(s)
PASS  sensor-loss: descriptor swap and faked syscalls [negative] 0 row(s)
PASS  sensor-loss: idle sensor [negative] 0 row(s)
PASS  sensor-loss: one process floods file events [positive] 2045 written + 37955 reported lost = 40000; the process did 40000; heartbeat counter 37955
PASS  sensor-rate-limited: one process floods file events [positive] [('ye-acts', 12835, ['FileDeleted'])], flooder pid 12835
PASS  sensor-rate-limited: ordinary activity [negative] 0 row(s)
INFO  sensor-rate-limited: go build, cold cache [info] 1224 FileCreated; rate limit reached by nobody; lost nothing
PASS  sensor-health: ordinary activity [negative] Attention '', SelfCheck file:ok, Snapshot full, VerifyEntry False, ring peak 0.0%, ProgramsMissing ''
PASS  sensor-health: a kernel program that cannot load (the syscall program, forced) [positive] Attention 'runs degraded, cannot send: FileCreated,FileModified,FileDeleted,FileR...', ModulesMissing 'file,kernel', ProgramsMissing 'ye_sys_exit'; the run has 62 ProcessCreated and 0 file events
PASS  sensor-health: heartbeats of a sensor before ref-0.4.0 (no such fields) [variation] Attention '', Snapshot 'full' taken from the loader's own report
PASS  sensor-health: a sensor in a PID namespace of its own (a container started without the host's) [positive] Attention 'runs in a PID namespace of its own: programs of the host tha...', PidNamespace own, ProcLookups off, SelfCheck file:ok
PASS  sensor-health: the same with the host's /proc given to the sensor (--procfs) [variation] Attention '': names are looked up in the host's /proc, nothing to attend to
PASS  sensor-health: a kernel that cannot run ye_audit, and no message of the audit system so far [positive] Attention 'nothing from the audit system yet; if auditing is off on the host, these cannot arrive: LogonFailed,UserAccountCreated'
PASS  sensor-health: the same with auditing on [negative] Attention '': everything arrives
PASS  sensor-health: a sensor whose own log is not being written (journald was stopped and started) [positive] Attention 'its own log is not being written: restart the service to reconnect it', LogLinesDropped 21
PASS  sensor-health: log lines were dropped earlier, the log works again [negative] Attention '', LogLinesDropped 21: a count to look at, not a state to attend to
PASS  sensor-health: heartbeats of a sensor before ref-0.5.0 (no such fields) [variation] Attention '', PidNamespace '', LogBroken None
PASS  sensor-health: one process floods file events [negative] Attention '', RateLimited 37955: the rate limit doing its job needs no attention
PASS  sensor-health: --verify-entry and faked syscalls [positive] VerifyEntry True, SyscallsSkipped 2
PASS  sensor-health: another process reads the ring buffer [positive] Attention 'ring buffer read by another process; self-check failed', Unaccounted 927
PASS  sensor-health: the sensor's own test events are held back [positive] Attention 'self-check failed', SelfCheck file:FAILED, SelfChecksFailed 2
PASS  LinuxSensorEventsSyslog: every event, through syslog and the parser, equals the file row [positive] 480 events in the files, 480 rows from syslog: 480 identical in all 48 sensor columns, 0 shortened to fit a message, 0 different
PASS  LinuxSensorEventsSyslog: messages are plain ASCII, tagged yelloweye, without a semicolon [positive] 480 messages
PASS  LinuxSensorEventsSyslog: events with a semicolon exist in the run [control] 11 event(s), for example 'sh -c echo alpha; echo "beta gamma"'
PASS  LinuxSensorEventsSyslog: the same event sent without the sensor's \u003b escaping [control] arrives changed: Log Analytics removes semicolons from syslog messages, which is why the sensor escapes them

63 checks: 60 pass, 0 fail, 2 blind by design, 1 informational
