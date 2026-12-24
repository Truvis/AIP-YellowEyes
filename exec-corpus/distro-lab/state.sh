#!/bin/bash
# state.sh: facts about a guest for run.py, one "name=value" in a line. As root.
main() {
p() { printf '%s=%s\n' "$1" "$(tr '\n' ' ' <<<"$2" | sed 's/ *$//')"; }
. /etc/os-release
p os "$PRETTY_NAME"; p kernel "$(uname -r)"; p systemd "$(systemctl --version | awk 'NR==1{print $2}')"
p active "$(systemctl is-active yelloweyed)"; p enabled "$(systemctl is-enabled yelloweyed)"
p restarts "$(systemctl show -p NRestarts yelloweyed | cut -d= -f2)"
M=$(systemctl show -p MainPID yelloweyed | cut -d= -f2); K=$(pgrep -x ye-kern | head -n1)
p user "$(ps -o user= -p "$M") $(ps -o user= -p "$K")"
p caps "$(awk '/^CapEff/{print $2}' "/proc/$M/status") $(awk '/^CapEff/{print $2}' "/proc/$K/status")"
p dropins "$(cd /etc/systemd/system/yelloweyed.service.d && ls)"
p selinux "$(getenforce || echo none)"; p context "$(ps -o label= -p "$M") $(ps -o label= -p "$K")"
p apparmor "$(cat /sys/module/apparmor/parameters/enabled)"; p lockdown "$(cat /sys/kernel/security/lockdown)"
p denials "$( (ausearch -m avc,user_avc -ts boot || journalctl -b --no-pager -o cat | grep -E 'avc: +denied') | grep -Ec 'yelloweye|ye-kern|yelloweyed' )"
p denial "$( (ausearch -m avc -ts boot || journalctl -b --no-pager -o cat | grep -E 'avc: +denied') | grep -E 'yelloweye|ye-kern|yelloweyed' | head -n 2)"
p audit "$(auditctl -s | awk '/^enabled/{print $2}')"; p auditd "$(systemctl is-active auditd)"
p journal "$(journalctl -u yelloweyed -b --no-pager -o cat | grep -vE 'started:|Start|stopped after' | cut -c1-300 | head -n 6 | tr '\n' '|')"
p logdir "$(stat -c '%a %U:%G' /var/log/yelloweye)"; p logfile "$(stat -c '%a %U:%G' "$(ls -t /var/log/yelloweye/events-*.json | head -n 1)")"
p conf "$(stat -c '%a %U:%G' /etc/yelloweye/yelloweyed.json)"; p keep "$(grep -o '"keep-hours": [0-9]*' /etc/yelloweye/yelloweyed.json | tail -n 1)"
p chpasswd_pam "$(ldd "$(command -v chpasswd)" | grep -c libpam)"
p kit "$(ls -d /opt/yelloweye*)"; p boot "$(cat /proc/sys/kernel/random/boot_id)"
p rss "$(awk '/^VmRSS/{print $2}' "/proc/$M/status") $(awk '/^VmRSS/{print $2}' "/proc/$K/status")"
}
# The script comes in on stdin: it is read to the end before the first program starts.
main "$@" 2>/dev/null </dev/null
