# What auditd sees and what the sensor sees, kit v12 (2026-12-25)

Made with `exec-corpus/auditd/compare.py`: auditd with a set of rules and the sensor with the configuration that `yelloweyed --from-audit` makes from the same file record the same acts at the same time. Every act runs in a process of its own with a login id. The rules are the examples that the audit project ships. "known": a key only auditd has, for the reason given. "MISSING": the same without one.

```text
known    adjtimex_read: key time-change: adjtimex that only asks: SystemTimeChanged is for a clock that is moved
30-stig: 35 rules (1 that auditctl does not take here), 70 acts: auditd has keys on 34 (lost 0), the sensor events on 68; keys on both 34, only auditd 1 known, only the sensor 10; written 144734 and 453559 bytes
30-ospp-v42: 34 rules (1 that auditctl does not take here), 70 acts: auditd has keys on 27 (lost 0), the sensor events on 68; keys on both 27, only auditd 0 known, only the sensor 1; written 145532 and 388351 bytes
  known    adjtimex_read: key 10.4.2b-time-change: adjtimex that only asks: SystemTimeChanged is for a clock that is moved
30-pci-dss-v31: 25 rules (2 that auditctl does not take here), 70 acts: auditd has keys on 25 (lost 0), the sensor events on 68; keys on both 25, only auditd 1 known, only the sensor 3; written 126428 and 363668 bytes
  known    adjtimex_read: key time-change: adjtimex that only asks: SystemTimeChanged is for a clock that is moved
30-nispom: 35 rules (2 that auditctl does not take here), 70 acts: auditd has keys on 21 (lost 0), the sensor events on 68; keys on both 20, only auditd 1 known, only the sensor 7; written 129458 and 401513 bytes
32-power-abuse: 1 rules (0 that auditctl does not take here), 70 acts: auditd has keys on 0 (lost 0), the sensor events on 68; keys on both 0, only auditd 0 known, only the sensor 0; written 54554 and 246107 bytes
41-containers: 4 rules (0 that auditctl does not take here), 70 acts: auditd has keys on 5 (lost 0), the sensor events on 68; keys on both 5, only auditd 0 known, only the sensor 5; written 58698 and 260109 bytes
42-injection: 7 rules (0 that auditctl does not take here), 70 acts: auditd has keys on 2 (lost 0), the sensor events on 68; keys on both 2, only auditd 0 known, only the sensor 6; written 63083 and 275562 bytes
43-module-load: 4 rules (0 that auditctl does not take here), 70 acts: auditd has keys on 0 (lost 0), the sensor events on 68; keys on both 0, only auditd 0 known, only the sensor 0; written 55565 and 259882 bytes
  known    run /usr/bin/sudo: key external-access: a connection to a unix socket that is not one of watch.sockets
  known    run as a user /usr/bin/sudo: key external-access: a connection to a unix socket that is not one of watch.sockets
  known    run /usr/bin/newgrp: key external-access: a connection to a unix socket that is not one of watch.sockets
  known    run as a user /usr/bin/newgrp: key external-access: a connection to a unix socket that is not one of watch.sockets
  known    run /usr/bin/gpasswd: key external-access: a connection to a unix socket that is not one of watch.sockets
  known    run as a user /usr/bin/gpasswd: key external-access: a connection to a unix socket that is not one of watch.sockets
71-networking: 1 rules (0 that auditctl does not take here), 70 acts: auditd has keys on 7 (lost 0), the sensor events on 68; keys on both 1, only auditd 6 known, only the sensor 0; written 70104 and 246743 bytes
compare: nothing missing
```
