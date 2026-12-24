# The one-line installer and the shipper under a real systemd

Host: 6.18.44-fc-v5705, systemd 255 (255.4-1ubuntu8.19). Sensor: yelloweyed ref-0.7.0 abi 3.

| Check | Result | Detail |
|---|---|---|
| get.sh: 25 wrong uses each say what is wrong, exit 1, and leave nothing behind | PASS | all of them |
| a download that breaks off runs nothing | PASS | exit 2 |
| nor does one that breaks off in the last line, wherever | PASS | 69 places, silent in all of them |
| not as root | PASS | exit 1: yelloweye: run this as root: curl ... / sudo bash |
| --check looks at the whole host and changes nothing | PASS | exit 0; result: can run, with the warnings above (0 failed, 2 warnings); yelloweye: nothing was changed. |
| curl ... | bash installs, enables and starts the sensor | PASS | exit 0; yelloweye: done. Look at the events:   sudo sh -c 'tail -f /var/log/yelloweye/events-*.json' |
| with what was asked for: profile minimal, 100 hours | PASS | {"profile": "minimal", "events": {}, "filters": [], "profile_filters": true, "repeats": {"DnsQuery": "10m", "SensitiveFileRead": "10m"}, "watch": {"read": ["default"], "write": ["default"]}, "output": |
| the kit belongs to root and nobody else can write to it | PASS | root:root 755 |
| nothing of the installation is left lying about | PASS |  |
| the installer says that the destination has confirmed events | PASS | ship: delivered: the destination has confirmed the first 239501 bytes of events |
| every event of the files is at the destination | PASS | missing, there, twice: 0 256 0 |
| the shipper has an account of its own and no capability | PASS | yelloweye-ship CapInh: 0000000000000000 CapPrm: 0000000000000000 CapEff: 0000000000000000 CapBnd: 0000000000000000 CapAmb: 0000000000000000  |
| the secret is in one file, for root and that account, and nowhere else | PASS | /etc/yelloweye/ship/http.secrets/HTTP_AUTH_VALUE root:yelloweye-ship 640  |
| the account can read the events and not write them, and not read the configuration of the sensor's neighbours | PASS |  |
| --status says that it runs and how far it is | PASS | exit 0; ship: http: active, 59 MiB of memory ship: http: 239501 of 591168 bytes in the event files confirmed by the destination  |
| a second run updates and restarts, and leaves the configuration alone | PASS | exit 0 |
| the shipper goes on across it | PASS | missing, there, twice: 0 1402 0 |
| a password in the address of the kit is not written down | PASS | Made by get.sh from http://127.0.0.1:8900/kit.tar.gz. It is replaced as a whole by the next run. |
| install.sh --as-root: the event files go to the account of the service, which goes on writing them | PASS | exit 0; root:yelloweye-logreaders  |
| install.sh without --as-root: the event files go to the account of the service, which goes on writing them | PASS | exit 0; yelloweye:yelloweye-logreaders  |
| --replace-config --config: the new one is used and the old one is kept beside it | PASS | exit 0; ship yelloweyed.json yelloweyed.json.bak-20261224T193703Z yelloweyed.json.new  |
| a kit that somebody put there by hand is kept under another name | PASS | /opt/yelloweye.before-20261224T193702Z |
| set up a second time: it waits for a confirmation of its own | PASS | exit 0; ship: delivered: the destination goes on confirming events, 2987248 bytes by now |
| settings that Vector does not take leave the shipper that works alone | PASS | exit 1; ship: Vector does not take the configuration (above). The one that was there stays as it is |
| get.sh: the sensor is installed and the shipper is not: exit 3, and what is missing | PASS | exit 3; yelloweye: the sensor is installed and runs, but the shipper is not set up (above). When that is put right: sudo bash /opt/yelloweye/shipping/setup.sh file ... |
| the account cannot put anything where root works | PASS | /var/lib/yelloweye-ship root:root 755 /etc/yelloweye/ship root:yelloweye-ship 750  |
| a destination that answers 403: --status says so | PASS | exit 3; reason=Custom retry strategy: Forbidden |
| and once it takes events again, every one is there | PASS | missing, there, twice: 0 4803 0 |
| the shipper killed with SIGKILL: systemd starts it again, every event is there | PASS | missing, there, twice: 0 4803 0 |
| a second destination beside it: a directory | PASS | exit 0; missing, there, twice: 0 5059 0; dt=2026-12-24/hour=19/vm.json |
| a directory the account cannot write to is refused, with what to do | PASS | ship: the account yelloweye-ship cannot write to /root. For example: chgrp yelloweye-ship /root && chmod 2770 /root |
| --receive: a sensor sends syslog to a shipper, which sends it on | PASS | exit 0; 441 of 441 events, as the sensor wrote them |
| and nothing in them has changed | PASS | 0 differ |
| --remove: that one is gone, the others run | PASS | exit 0 |
| --uninstall takes programs, units, kit, shippers and their secrets away | PASS | exit 0; left: /etc/yelloweye /opt/yelloweye.before-20261224T193702Z uid=996(yelloweye) gid=995(yelloweye) groups=995(yelloweye) |
| and leaves the configuration and the events | PASS |  |
| the host itself has nothing of it | PASS |  |

Failures: 0. Skipped: 0.
