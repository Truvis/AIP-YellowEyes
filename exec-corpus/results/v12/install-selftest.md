# Installer self-test (stand-in systemctl)

| Check | Result | Detail |
|---|---|---|
| a host without systemd: says so and how to start the sensor without it | PASS | exit 1; install: this host does not run systemd, and this installer only knows systemd. The sensor itself does not need it: copy |
| not root: refused | PASS | exit 1; install: run as root |
| an unknown argument: refused before anything is done | PASS | exit 1; install: unknown argument '--frobnicate' (--enable, --dry-run, --uninstall, --force, --as-root, --profile, --k |
| --dry-run: the doctor runs with its live test, nothing is installed, systemd is not touched | PASS | exit 0; 20 doctor lines; install: dry run, nothing was changed. It would: create group yelloweye-logreaders and use; INSTALLED:  |
| --enable, the service starts: both binaries, the unit and the configuration (0640, for the sensor's group) installed, enabled, started, reported as running | PASS | exit 0; INSTALLED: ye-kern yelloweyed yelloweyed.service ; CONFIG: yelloweyed.json:0:64990:640 ; install: yelloweyed is running. Events are written to /var/log/yellowe |
| SELinux: restorecon for the unit and the programs, and then daemon-reload | PASS | 3 calls |
| over an installation of v10: the programs move, the old path is a link to the new one, --uninstall takes both away | PASS | exit 0; LINK: /usr/local/libexec/yelloweye 5013664:755 AGAIN: /usr/local/libexec/yelloweye ye-kern yelloweyed  LEFT: /usr/local/lib:  /usr/local/libexec:   |
| a configuration of the host's own: not touched, the default of this version is next to it | PASS | exit 0; KEPT: {"profile": "minimal"}; CONFIG: yelloweyed.json:0:0:600 yelloweyed.json.new:0:64990:640  |
| --profile and --keep-hours: both are in the configuration that is installed | PASS | exit 0; CONFIG: yelloweyed.json:0:64990:640   |
| --profile where there is a configuration already: that one stays, and it says how to replace it | PASS | exit 0; install: kept /etc/yelloweye/yelloweyed.json as it is: --config, --profile and --keep-hours are for a host without one. --replace-config puts the new   |
| --replace-config: the new one is in its place, the old one is kept beside it | PASS | exit 0; install: the configuration that was there is now /etc/yelloweye/yelloweyed.json.bak-20261225T124240Z  |
| --config: that file is installed, for the sensor's group | PASS | exit 0; CONFIG: yelloweyed.json:0:64990:640   |
| --config with a mistake in it: nothing is installed, and the configuration that was there stays | PASS | exit 1; install:   yelloweyed: configuration: /run/yelloweye-install.1oSE7L/yelloweyed.json: output.files: format ecs has its own names: columns, drop, rename install: the configuration has a mistake (above). Nothing was installed.  |
| five wrong uses of these options: refused before anything is done | PASS | accepted: none |
| installed again: no yelloweyed.json.new while the default is the one the configuration was made from | PASS | exit 0; FIRST: yelloweyed.json  SECOND: yelloweyed.json yelloweyed.json.new   |
| --profile minimal, with a default file that says balanced and one that says verbose: minimal is installed | PASS | wrong with: none |
| an update on a full disk: it fails and says so, and the programs that were there are whole | PASS | exit 1; install: cannot write to /usr/local/libexec/yelloweye. What was there is untouched. WHOLE: ye-kern yelloweyed   |
| replace-auditd.sh: --show changes nothing; the sensor has the rule's key and its hours before auditd stops; a second time changes nothing | PASS | exit 0; SHOWN: 0 /var/lib/exec-corpus/install/audit/../stubs/auditd TAKEN: 2 1 auditd.service   |
| --uninstall of a sensor in auditd's place: auditd runs again before the sensor stops | PASS | exit 0; LEFT: /etc/systemd/system:  /etc/yelloweye: from-audit.sum yelloweyed.json yelloweyed.json.bak-20261225T124319Z   |
| replace-auditd.sh on a host with -f 2: it is told, the unit sets -f 1, and --undo puts it back, with the rules, although auditd never stopped | PASS | exit 0; SHOWN: 2 ExecStart=/var/lib/exec-corpus/install/audit/auditctl -f 1  |
| --uninstall where auditd does not start any more: the sensor stays, and the reason is given | PASS | exit 1; install: auditd does not run again (above), so the sensor stays. Without either: rm /etc/yelloweye/auditd-before, then this once more  |
| replace-auditd.sh where auditd's unit switches auditing off after auditd: it is on again, with the one rule | PASS | exit 0: exit 0; LEFT: -a never,task  |
| replace-auditd.sh where auditd cannot be disabled: it says so, and does not say done | PASS | exit 2: exit 2; replace-auditd: still started with this host: auditd.service. 'systemctl disable auditd.service' says why  |
| replace-auditd.sh where a plugin of auditd is active: refused, except for the one of setroubleshoot, about which it tells | PASS | exit 1: exit 1; replace-auditd: setroubleshoot gets SELinux's denials from auditd and will not explain new ones. They are events of the sensor: SecurityPolicyDenied replace-auditd: setroubleshoot gets SELinux's denials from auditd and will not explain new ones. They are events of the sensor: SecurityPolicyDenied  |
| replace-auditd.sh refuses, and auditd and the configuration stay: a rule that is not covered or not understood, settings of one's own, a sensor that does not run even with --force | PASS | not refused: none |
| replace-auditd.sh where auditd runs and auditctl is not installed: auditd stops, the reader is told what is missing, and --undo starts it again | PASS | exit 0; replace-auditd: done: auditd is stopped and disabled. There is no auditctl on this host, so nothing keeps auditing on from the next start of the host  TAKEN:  yelloweyed.service   |
| replace-auditd.sh on a host without auditd: nothing to do, and no error | PASS | exit 0 |
| a kernel with kprobes for some programs, perf_event_paranoid 4: the service starts as root, and it says why | PASS | exit 0; install: note: this kernel gives kprobes to root only (kernel.perf_event_paranoid is 4), and three of the programs are kprobes here: DNS queries, UDP  DROPINS: 10-as-root.conf   |
| the same with perf_event_paranoid 2: the service has its own account | PASS | exit 0; DROPINS:   |
| the same on Linux 4.18: the service starts as root, and it says why | PASS | exit 0; install: note: this kernel gives kprobes to root only, as all before Linux 5.8 do, and those that report file creations are kprobes here. The service  DROPINS: 10-as-root.conf   |
| over a running service: every program is loaded once, the live test through the old sensor is left out | PASS | exit 0; install: the service is running and will be updated, so there is no live test here
install:     skip  live test              not asked for (--no-live) |
| --enable, the service ends with exit code 10: says what that means and shows the sensor's own words | PASS | exit 1; install: the capabilities did not reach the sensor (CAP_BPF, CAP_PERFMON and CAP_AUDIT_READ, or CAP_SYS_ADMIN and CAP_AU |
| --enable, the service ends with exit code 11: says what that means and shows the sensor's own words | PASS | exit 1; install: this kernel has no BTF (/sys/kernel/btf/vmlinux). TROUBLESHOOTING.md lists the causes by exit code; '/usr/local |
| --enable, the service ends with exit code 12: says what that means and shows the sensor's own words | PASS | exit 1; install: this kernel lacks something the sensor cannot do without. TROUBLESHOOTING.md lists the causes by exit code; '/u |
| --enable, the service ends with exit code 13: says what that means and shows the sensor's own words | PASS | exit 1; install: this kernel's verifier rejected the programs. TROUBLESHOOTING.md lists the causes by exit code; '/usr/local/lib |
| --enable, the service ends with exit code 64: says what that means and shows the sensor's own words | PASS | exit 1; install: a mistake in /etc/yelloweye/yelloweyed.json or in the ExecStart= arguments of /etc/systemd/system/yelloweyed.se |
| --enable, the service ends with exit code 2: says what that means and shows the sensor's own words | PASS | exit 1; install: the sensor crashed (the lines above have the Go runtime's report); systemd starts it again. TROUBLESHOOTING.md  |
| systemd 245 that does not know the two capabilities, --dry-run: says that the service will run as root and why, installs nothing | PASS | exit 0; install: note: systemd 245 cannot give an account CAP_BPF and CAP_PERFMON (it is older than 246 and does not know them). The service will st |
| the same, --enable: the drop-in is installed (root, CAP_SYS_ADMIN and CAP_AUDIT_READ as the only capabilities, ambient set and secure bits cleared) | PASS | exit 0; INSTALLED: ye-kern yelloweyed yelloweyed.service yelloweyed.service.d ; DROPINS: 10-as-root.conf 
DROPIN: [Service] User=root SecureBits= AmbientCapabilities= CapabilityBoundingSet= CapabilityBoundingSet=CAP_SYS_ADMIN CAP_AUDIT_READ  |
| systemd 245 whose library knows the two (rebuilt with newer headers): the account yelloweye as usual, and the note on ignored settings | PASS | exit 0; INSTALLED: ye-kern yelloweyed yelloweyed.service ; 0 line(s) about capabilities |
| the same, but it cannot give an account CAP_AUDIT_READ: the service starts as root, and it says why | PASS | exit 0; DROPINS: 10-as-root.conf  |
| systemd 219: the drop-in for old versions is installed as well, and the installer makes the log directory | PASS | exit 0; DROPINS: 05-old-systemd.conf 10-as-root.conf ; LOG: 0:64990:750 |
| systemd 255: no drop-in and no note | PASS | exit 0; INSTALLED: ye-kern yelloweyed yelloweyed.service  |
| --as-root on a current systemd installs the drop-in; installing again without it removes the drop-in and says so; --uninstall leaves neither | PASS | exit 0; FIRST: yelloweyed.service yelloweyed.service.d  SECOND: yelloweyed.service  THIRD:  ; 1 removal line |
| a kernel without BTF: the drop-in for the fallback is installed, and the installer says what will be missing | PASS | exit 0; DROPINS: 20-fallback.conf ; install: note: this kernel (6.18.44-fc-v5705) cannot run the BPF programs. The sensor will report processes and logons o |
| the check finds a reason the sensor cannot run: nothing is installed, and it says why | PASS | exit 1; install:     FAIL  loader                 /var/lib/exec-corpus/install/cannot/bin/ye-kern ; install: the check found a reason the sensor cannot run here (above). Nothing was installed. TROUBLESHOOTING.m; INSTALLED:  |
| --force installs anyway, and the failed start is reported | PASS | exit 1; INSTALLED: ye-kern yelloweyed yelloweyed.service  |
| a kit another account unpacked, --dry-run: not refused; installer and doctor both say whose files these are | PASS | exit 0; install: note: /var/lib/exec-corpus/install/userkit/bin/ye-kern is not; info  loader owner           ye-kern and this yelloweyed belong to uid 65534, no; install: dry run, nothing was changed. It would: create grou |
| installed from that kit: both programs and the unit belong to root, whoever owned the copies | PASS | exit 0; INSTALLED: ye-kern yelloweyed yelloweyed.service ; OWNERS: 0:0:755 0:0:755 0:0:644  |
| the host itself is unchanged: no unit, no binaries, no sensor left running | PASS | unit: absent, sensors: '' |

Failures: 0
