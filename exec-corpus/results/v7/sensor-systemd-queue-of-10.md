# The syslog rows of the systemd test with the kernel's own queue length

Until 2026-11-24 the test's guest had `net.unix.max_dgram_qlen` at 10: the kernel's value, which every new network namespace starts with. A host booted by systemd has 512. These are the syslog rows of two runs from before the guest was given 512. They stand for a container with a network namespace of its own in which systemd may not write the sysctl. The run on the final build, with 512, is `sensor-systemd.md`.

Run of 04:33Z (the first row fails: 10 of 56 events of a quiet run are not in rsyslog's file; seen once in about eight runs):

| Check | Result | Detail |
|---|---|---|
| --syslog unixgram:/dev/log in the unit as shipped: the sandbox reaches journald, every event is in the journal under the unit as program cmdwatch at local0.info, and journald hands every one on to rsyslog | FAIL | events in the file 56; in the journal 56 (0 not filed as expected); in /var/log/syslog 46; journald's setting: ForwardToSyslog=yes from /usr/lib/systemd/journald.conf.d/syslog.conf |
| a burst of 60,000 events through /dev/log: the file has all of them; what the journal and rsyslog did not get is lost past the sensor, which is told nothing, and journald's own log gives the number it could not hand to rsyslog | PASS | events in the file 60085; kept in the journal 27440; in /var/log/syslog 47016; journald: 'Forwarding to syslog missed 13078 messages'; the sensor's count of what it could not hand over: 0 |
| journald's limit per service applies to these messages. LogRateLimitIntervalSec=0 in the unit does not lift it (systemd reads 0 as 'not set'); a very large LogRateLimitBurst= does | FAIL | kept in the journal: 27440 of 60085 with the unit as shipped, 27499 of 60084 with LogRateLimitIntervalSec=0, 60136 of 60138 with LogRateLimitBurst=1000000000 |
| the same burst to a socket rsyslog reads itself (one imuxsock input line), past journald: nothing is missing that the sensor did not count | PASS | events in the file 60080; in /var/log/syslog 60080; the sensor counted 0 it could not hand over; in the journal 0 |
| the same burst over TCP to rsyslog on the loopback address, with the unit's network sandbox opened for localhost only: nothing is missing that the sensor did not count | PASS | events in the file 60102; in /var/log/syslog 60102; the sensor counted 0 it could not hand over |

Run of 04:47Z (the quiet row passes this time; the burst rows show the loss):

| Check | Result | Detail |
|---|---|---|
| --syslog unixgram:/dev/log in the unit as shipped: the sandbox reaches journald, every event is in the journal under the unit as program cmdwatch at local0.info, and journald hands every one on to rsyslog | PASS | events in the file 35; in the journal 35 (0 not filed as expected); in /var/log/syslog 35 (35 at the first look); journald's setting: ForwardToSyslog=yes from /usr/lib/systemd/journald.conf.d/syslog.conf |
| a burst of 60,000 events through /dev/log: the file has all of them; what the journal and rsyslog did not get is lost past the sensor, which is told nothing, and journald's own log gives the number it could not hand to rsyslog | PASS | events in the file 60083; kept in the journal 27461; in /var/log/syslog 47028; journald: 'Forwarding to syslog missed 13055 messages'; the sensor's count of what it could not hand over: 0 |
| journald's limit per service applies to these messages. LogRateLimitIntervalSec=0 in the unit does not lift it (systemd reads 0 as 'not set'); a very large LogRateLimitBurst= does | PASS | kept in the journal: 27461 of 60083 with the unit as shipped, 27499 of 60086 with LogRateLimitIntervalSec=0, 60088 of 60088 with LogRateLimitBurst=1000000000 |
| the same burst to a socket rsyslog reads itself (one imuxsock input line), past journald: nothing is missing that the sensor did not count | PASS | events in the file 60080; in /var/log/syslog 60080; the sensor counted 0 it could not hand over; in the journal 0 |
| the same burst over TCP to rsyslog on the loopback address, with the unit's network sandbox opened for localhost only: nothing is missing that the sensor did not count | PASS | events in the file 60084; in /var/log/syslog 60084; the sensor counted 0 it could not hand over |

What that run did not find in rsyslog's file, per burst run (first lines of the test's own notes):

```
35 events in the sensor's file; 35 of them in /var/log/syslog at the first look, 35 once the file had stopped growing (1 s); 0 cmdwatch lines there hold no whole event; journald: forwards missed 0
60083 events in the sensor's file; 47028 of them in /var/log/syslog at the first look, 47028 once the file had stopped growing (1 s); 0 cmdwatch lines there hold no whole event; journald: forwards missed 13055
60086 events in the sensor's file; 45635 of them in /var/log/syslog at the first look, 45635 once the file had stopped growing (1 s); 0 cmdwatch lines there hold no whole event; journald: forwards missed 0
60088 events in the sensor's file; 58585 of them in /var/log/syslog at the first look, 58585 once the file had stopped growing (1 s); 0 cmdwatch lines there hold no whole event; journald: forwards missed 14460
```
