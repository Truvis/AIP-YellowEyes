#!/bin/bash
# syslog.sh: the sensor's own syslog output, by the two ways the documentation has: rsyslog on a
# socket of its own, and TCP to this host with the drop-in that opens the sandbox for it. SELinux
# and AppArmor have a say in both. Runs in a guest of the lab, as root, and puts everything back.
#     sudo bash syslog.sh        prints "tcp N of 3" and "rsyslog N of 3", or "rsyslog absent"
C=/etc/yelloweye/yelloweyed.json; D=/etc/systemd/system/yelloweyed.service.d/50-lab.conf; R=/etc/rsyslog.d/20-yelloweye.conf; A=/etc/apparmor.d
W=$(mktemp -d); cp "$C" "$W/config"
there=$(ls -d "$(dirname "$D")" 2>/dev/null)
PY=$(command -v python3 || command -v python2 || command -v python || echo /usr/libexec/platform-python)

target() {  # target <address>: the options line of the default configuration, with this output
  sed 's#^  "options": {.*},$#  "options": { "keep-hours": 72, "syslog": "'"$1"'" },#' "$W/config" > "$C"
  systemctl restart yelloweyed; sleep 3
}
# A program that is still there when the fallback looks into /proc.
act() { for i in 1 2 3; do sh -c "sleep 0.5; : lab-$1-$i"; done; }
seen() { for i in 1 2 3; do grep -aqs "ProcessCreated.*lab-$1-$i" "${@:2}" && echo; done | wc -l; }
until_seen() { for _ in $(seq 30); do [[ $(seen "$@") -lt 3 ]] || break; sleep 1; done; echo "$(seen "$@") of 3"; }

cat > "$W/listen.py" <<'X'
import socket, sys, threading, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", 5514)); s.listen(5)
o = open(sys.argv[1], "ab", 0)
def take(c):
    while True:
        d = c.recv(65536)
        if not d: return
        o.write(d)
while True:
    t = threading.Thread(target=take, args=(s.accept()[0],)); t.daemon = True; t.start()
X
"$PY" "$W/listen.py" "$W/tcp" </dev/null >/dev/null 2>&1 & L=$!
for _ in $(seq 20); do [[ ! -e $W/tcp ]] || break; sleep 1; done
mkdir -p "$(dirname "$D")"
printf '[Service]\nIPAddressDeny=\nIPAddressAllow=localhost\nRestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6\n' > "$D"
systemctl daemon-reload
target tcp:127.0.0.1:5514; act tcp; echo "tcp $(until_seen tcp "$W/tcp")"
rm -f "$D"; [[ -n $there ]] || rmdir "$(dirname "$D")"; systemctl daemon-reload

if command -v rsyslogd >/dev/null && systemctl is-active -q rsyslog; then
  echo 'input(type="imuxsock" Socket="/run/yelloweye-syslog.sock")' > "$R"
  if [[ -d $A/rsyslog.d ]]; then echo '/run/yelloweye-syslog.sock rwl,' > "$A/rsyslog.d/yelloweye"; apparmor_parser -r "$A/usr.sbin.rsyslogd"; fi
  systemctl restart rsyslog; sleep 2
  target unixgram:/run/yelloweye-syslog.sock; act rsyslog; echo "rsyslog $(until_seen rsyslog /var/log/messages /var/log/syslog)"
  rm -f "$R"
  if [[ -d $A/rsyslog.d ]]; then rm -f "$A/rsyslog.d/yelloweye"; apparmor_parser -r "$A/usr.sbin.rsyslogd"; fi
  systemctl restart rsyslog
else echo "rsyslog absent"; fi
kill "$L"; wait "$L" 2>/dev/null; cat "$W/config" > "$C"; systemctl restart yelloweyed; rm -rf "${W:?}"
