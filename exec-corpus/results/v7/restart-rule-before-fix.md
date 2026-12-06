Finding 1. Kit v6 as delivered (its install.sh, its unit, its binaries), installed under the systemd 255 the test starts in namespaces of its own, then the daemon frozen.
The same case on the final build is the watchdog row of sensor-systemd.md, where the service comes back.

```
kit v6 as delivered (sensor/install.sh --enable --force: the doctor of v6 fails its network test in the guest's PID namespace, finding 3):
install:   Started cmdwatchd.service - cmdwatch reference sensor (Linux telemetry for Sentinel).
install: cmdwatchd is running. Events are written to /var/log/cmdwatch/events-YYYYMMDDHH.json; '/usr/local/lib/cmdwatch/cmdwatchd --doctor' as root tests it end to end.
unit: Restart=always RestartPreventExitStatus=2 10 11 12 13 WatchdogSec=30s 
sensor: cmdwatchd ref-0.4.0 abi 2
before: active, main pid 254, restarts 0
daemon frozen with SIGSTOP at 01:08:42
20 s later: failed/failed, result watchdog, exit status 2, restarts 0, main pid 0
cmdwatchd.service: Watchdog timeout (limit 4s)!
cmdwatchd.service: Main process exited, code=exited, status=2/INVALIDARGUMENT
cmdwatchd.service: Failed with result 'watchdog'.
40 s later: failed/failed, restarts 0; sensor processes: 0
```
