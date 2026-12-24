# Installer self-test (stand-in systemctl)

| Check | Result | Detail |
|---|---|---|
| a host without systemd: says so and how to start the sensor without it | PASS | exit 1; install: this host does not run systemd, and this installer only knows systemd. The sensor itself does not need it: copy |
| not root: refused | PASS | exit 1; install: run as root |
| an unknown argument: refused before anything is done | PASS | exit 1; install: unknown argument '--frobnicate' (--enable, --dry-run, --uninstall, --force, --as-root) |
| --dry-run: the doctor runs with its live test, nothing is installed, systemd is not touched | PASS | exit 0; 17 doctor lines; install: dry run, nothing was changed. It would: create group yelloweye-logreaders and use; INSTALLED:  |
| --enable, the service starts: both binaries, the unit and the configuration (0640, for the sensor's group) installed, enabled, started, reported as running | PASS | exit 0; INSTALLED: ye-kern yelloweyed yelloweyed.service ; CONFIG: yelloweyed.json:0:64990:640 ; install: yelloweyed is running. Events are written to /var/log/yellowe |
| a configuration of the host's own: not touched, the default of this version is next to it | PASS | exit 0; KEPT: {"profile": "minimal"}; CONFIG: yelloweyed.json:0:0:600 yelloweyed.json.new:0:64990:640  |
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
