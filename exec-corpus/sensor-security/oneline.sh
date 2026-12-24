#!/usr/bin/env bash
# oneline.sh: get.sh and shipping/setup.sh under a real systemd.
#
# LAB VM ONLY: root, python3, util-linux (unshare, nsenter), curl and the systemd package;
# see lib/sdguest.sh for the guest it starts. Nothing on the host changes.
#
#   sudo ./sensor-security/oneline.sh [VECTOR.tar.gz] > oneline.md      about a minute and a half
#
# VECTOR.tar.gz is the archive of Vector that setup.sh would fetch (its name and address are in there).
# Without it everything about shipping is SKIPPED.
#
#   1 refusals     every wrong use says what is wrong and leaves the host as it was: options, values,
#                  archives that are damaged, foreign or changed, a download that broke off
#   2 --check      looks at everything and changes nothing
#   3 the line     curl ... | bash from a web server, with a profile and a destination
#   4 again        updates and keeps what is the host's own; --replace-config; a kit put there by hand
#   5 shipping     a destination that refuses for a while; a second destination; events from other
#                  sensors by syslog; the secrets; --status, --remove
#   6 --uninstall  what goes and what stays
set -uo pipefail
umask 077
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=../lib/xcbase.sh
. "$HERE/../lib/xcbase.sh"
[[ $(id -u) -eq 0 ]] || xc_die "run as root on a lab VM"
xc_kit_check "$HERE/.."
xc_secure_base create
xc_require_no_sensor
T=$(xc_fresh_dir "$XC_BASE/oneline")
KIT=$(cd "$HERE/../.." && pwd)
VECTOR=${1:-}; [[ -z $VECTOR ]] || VECTOR=$(readlink -f "$VECTOR")
export LOGNAME_=oneline
# shellcheck source=../lib/sdguest.sh
. "$HERE/../lib/sdguest.sh"
trap cleanup EXIT
trap 'exit 130' INT TERM

# check <what> <detail> <command...>: PASS if the command succeeds
check() { local w=$1 d=$2; shift 2; if "$@"; then row PASS "$w" "$d"; else row FAIL "$w" "$d"; fi; }
# state: what an installation would leave behind, as one line. Empty: nothing.
state() { gin sh -c 'ls -d /opt/yelloweye* /usr/local/libexec/yelloweye* /etc/yelloweye /etc/systemd/system/yelloweye* 2>/dev/null | tr "\n" " "; id yelloweye 2>/dev/null; true'; }
active() { [[ $(gin systemctl is-active "$1" 2>/dev/null) == active ]]; }
waitfor() { local n=$(($1 * 5)); shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 0.2; done; return 1; }
conf() { gin python3 -I -c 'import re,json,sys; t=open(sys.argv[1]).read(); print(json.dumps(json.loads(re.sub(r",(\s*[}\]])", r"\1", re.sub(r"(?m)^\s*//.*$", "", t)))))' "${1:-/etc/yelloweye/yelloweyed.json}"; }

echo "# The one-line installer and the shipper under a real systemd"
echo
echo "Host: $(uname -r), $(/usr/lib/systemd/systemd --version 2>/dev/null | head -n 1). Sensor: $("$KIT/sensor/bin/yelloweyed" --version 2>/dev/null)."
echo
echo "| Check | Result | Detail |"
echo "|---|---|---|"
if ! guest_boot; then row SKIPPED "the installer under a real systemd" "$WHY"; echo; echo "Failures: $FAILS. Skipped: $SKIPS."; exit 0; fi
log "guest systemd is up"

# What the web server in the guest hands out, and the collector next to it. The collector takes
# POSTs of JSON lines with the right token and keeps each line; while the file "refuse" is there it
# answers 403, as a destination whose token has run out does.
W=/run/yelab
SECRET=lab-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')
gin mkdir -m 0755 "$W" "$W/www"
gin tee "$W/token" <<<"$SECRET" >/dev/null
gin tee "$W/web.py" >/dev/null <<'PY'
import functools, gzip, http.server, os, sys, threading
W = sys.argv[1]
class Get(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a): pass
class Post(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_POST(self):
        b = self.rfile.read(int(self.headers["Content-Length"]))
        ok = self.headers.get("Authorization") == "Bearer " + open(W + "/token").read().strip() and not os.path.exists(W + "/refuse")
        if ok:
            with open(W + "/got" + self.path.replace("/", "-"), "ab") as f: f.write(gzip.decompress(b))
        self.send_response(200 if ok else 403); self.send_header("Content-Length", "0"); self.end_headers()
threading.Thread(target=http.server.ThreadingHTTPServer(("127.0.0.1", 8900), functools.partial(Get, directory=W + "/www")).serve_forever, daemon=True).start()
http.server.ThreadingHTTPServer(("127.0.0.1", 8901), Post).serve_forever()
PY
tar -C "$KIT" --exclude=./.git --exclude=node_modules --exclude=./exec-corpus/results --exclude=./sentinel --transform 's,^\.,AIP-YellowEyes-main,' -czf - . | gin tee "$W/www/kit.tar.gz" >/dev/null
gin cp "$KIT/get.sh" "$W/www/get.sh"
[[ -z $VECTOR ]] || gin tee "$W/www/vector.tgz" < "$VECTOR" > /dev/null        # not cp: the guest has a /tmp of its own
gin chmod -R a+rX "$W"
gin sh -c "setsid python3 -I $W/web.py $W >/dev/null 2>&1 &"
SUM=$(gin sha256sum "$W/www/kit.tar.gz" | cut -d' ' -f1)
URL=http://127.0.0.1:8900
waitfor 10 gin curl -fsS -o /dev/null "$URL/get.sh" || { row FAIL "the web server of the test" "does not answer"; exit 1; }
# ye <options>: the line as a user types it
ye() { gin bash -c 'curl -fsSL "$0/get.sh" | bash -s -- "$@"' "$URL" "$@"; }

log "1 refusals"
# damaged archives and wrong files
gin bash -c "cd $W && echo nonsense > www/no.tar.gz && mkdir -p x/other && echo hi > x/other/f && tar -C x -czf www/foreign.tar.gz other &&
  mkdir y && tar -C y -xzf www/kit.tar.gz && printf x >> y/AIP-YellowEyes-main/sensor/bin/yelloweyed && tar -C y -czf www/changed.tar.gz AIP-YellowEyes-main && head -c 3000000 www/kit.tar.gz > www/half.tar.gz && rm -rf x y &&
  echo '{\"profile\": \"loud\"}' > bad.json && echo '{\"profile\": \"minimal\", \"options\": {\"keep-hours\": 5}}' > good.json && echo 'HTTP_AUTH_VALUE=Bearer $SECRET' > secrets.env && echo 'HTTP_NOPE=1' > wrong.env"
BEFORE=$(state)
n=0; bad=""
while IFS='|' read -r want args; do
  n=$((n + 1)); read -ra A <<<"$args"
  out=$(ye "${A[@]}" 2>&1); rc=$?
  if [[ $rc -ne 1 || $out != *"$want"* || $(state) != "$BEFORE" ]]; then bad+="[$args: exit $rc, $(tail -n 1 <<<"$out" | cut -c1-120)] "; fi
done <<END
unknown option '--bogus'|--bogus
--profile needs a value|--profile
--profile|--source $URL/kit.tar.gz --profile loud
keep-hours|--source $URL/kit.tar.gz --keep-hours -5
64 hexadecimal digits|--source $URL/kit.tar.gz --sha256 abc
does not have the checksum|--source $URL/kit.tar.gz --sha256 ${SUM//[0-9]/0}
neither a file, a directory nor a URL|--source /nowhere/kit.tar.gz
is not the kit|--source /usr/share
cannot fetch|--source $URL/missing.tar.gz
is not a .tar.gz|--source $URL/no.tar.gz
is not the kit|--source $URL/foreign.tar.gz
the binaries do not match|--source $URL/changed.tar.gz
is not a .tar.gz|--source $URL/half.tar.gz
is for an archive|--source $KIT --sha256 $SUM
cannot read|--source $URL/kit.tar.gz --config /nowhere.json
loud|--source $URL/kit.tar.gz --config $W/bad.json
leave out --profile|--source $URL/kit.tar.gz --config $W/good.json --profile minimal
say which with --ship|--set A=B
wants NAME=VALUE|--ship http --set nonsense
cannot read|--ship http --env-file /nowhere.env
there is no destination|--source $URL/kit.tar.gz --ship nowhere
needs HTTP_URL|--source $URL/kit.tar.gz --ship http
has no setting HTTP_NOPE|--source $URL/kit.tar.gz --ship http --set HTTP_URL=http://127.0.0.1:1 --env-file $W/wrong.env
begins with https|--source $URL/kit.tar.gz --ship http --set HTTP_URL=ftp://x
is not the name of a branch|--ref ../x;y
END
check "get.sh: $n wrong uses each say what is wrong, exit 1, and leave nothing behind" "${bad:-all of them}" test -z "$bad"
out=$(gin bash -c "head -c \$((\$(wc -c < $W/www/get.sh) * 9 / 10)) $W/www/get.sh | bash" 2>&1); rc=$?
check "a download that breaks off runs nothing" "exit $rc" test "$(state)" = "$BEFORE"
out=$(gin bash -c "for n in \$(seq 2 70); do head -c -\$n $W/www/get.sh | bash -s -- --bogus 2>&1 | grep '^yelloweye:'; done"); n=$(wc -l <<<"$out")
check "nor does one that breaks off in the last line, wherever" "${out:-69 places, silent in all of them}" test -z "$out"
out=$(gin setpriv --reuid 65534 --regid 65534 --clear-groups bash "$W/www/get.sh" 2>&1); rc=$?
check "not as root" "exit $rc: $out" test "$rc" -eq 1

log "2 --check"
ye --check --source "$URL/kit.tar.gz" --sha256 "$SUM" --profile minimal > "$T/check.txt" 2>&1; rc=$?
check "--check looks at the whole host and changes nothing" "exit $rc; $(grep -m1 'result:' "$T/check.txt" | sed 's/^install: *//'); $(tail -n 1 "$T/check.txt")" \
  test "$rc" -eq 0 -a "$(state)" = "$BEFORE" -a "$(grep -c 'live test: .*arrived' "$T/check.txt")" -ge 4

log "3 the line"
SHIP=()
[[ -z $VECTOR ]] || SHIP=(--ship http --set "HTTP_URL=http://127.0.0.1:8901/a" --set "VECTOR_URL=$URL/vector.tgz" --env-file "$W/secrets.env")
ye --source "$URL/kit.tar.gz" --sha256 "$SUM" --profile minimal --keep-hours 100 "${SHIP[@]}" > "$T/install.txt" 2>&1; rc=$?
check "curl ... | bash installs, enables and starts the sensor" "exit $rc; $(tail -n 3 "$T/install.txt" | head -n 1 | cut -c1-100)" test "$rc" -eq 0 -a "$(gin systemctl is-enabled yelloweyed)" = enabled
if ! active yelloweyed; then row FAIL "the service runs" "$(tail -n 5 "$T/install.txt" | tr '\n' ' ' | cut -c1-400)"; echo; echo "Failures: $FAILS. Skipped: $SKIPS."; exit 1; fi
check "with what was asked for: profile minimal, 100 hours" "$(conf | cut -c1-200)" gin sh -c 'grep -q "^  \"profile\": \"minimal\"" /etc/yelloweye/yelloweyed.json && grep -q "\"keep-hours\": 100" /etc/yelloweye/yelloweyed.json'
check "the kit belongs to root and nobody else can write to it" "$(gin stat -c '%U:%G %a' /opt/yelloweye)" test -z "$(gin find /opt/yelloweye \( ! -user root -o -perm /022 \) ! -type l)"
check "nothing of the installation is left lying about" "" test -z "$(gin sh -c 'ls -d /opt/yelloweye.* /tmp/yelloweye* /run/yelloweye-install* 2>/dev/null')"

# arrived <collector's file>: how many of the events in the event files have not arrived, how many have,
# and how many of them more than once. The last three seconds do not count.
arrived() {
  gin python3 -I - "$1" <<'PY'
import collections, datetime, glob, json, os, sys
def key(e): return e["SensorBootId"], e["ReportId"]
end = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(seconds=3)).strftime("%Y-%m-%dT%H:%M:%S")
want = {key(e) for f in glob.glob("/var/log/yelloweye/events-*.json") for l in open(f) if l.endswith("}\n") for e in [json.loads(l)] if e["TimeGenerated"] < end}
got = collections.Counter(key(json.loads(l)) for l in (open(sys.argv[1]) if os.path.exists(sys.argv[1]) else []))
print(len(want - set(got)), len(got), sum(v > 1 for v in got.values()))
PY
}
all_arrived() { local a b c; read -r a b c <<<"$(arrived "$1")"; [[ $a == 0 && $b -gt 0 ]]; }
acts() { gin sh -c "for i in \$(seq 1 $1); do /bin/true yelab-$2-\$i; done"; }
if [[ -z $VECTOR ]]; then row SKIPPED "everything about shipping" "no archive of Vector given"
else
  check "the installer says that the destination has confirmed events" "$(grep '^ship: deliv' "$T/install.txt")" grep -q '^ship: delivered' "$T/install.txt"
  acts 200 first; waitfor 30 all_arrived "$W/got-a"
  check "every event of the files is at the destination" "missing, there, twice: $(arrived "$W/got-a")" all_arrived "$W/got-a"
  P=$(gin systemctl show yelloweye-ship@http -p MainPID --value)
  check "the shipper has an account of its own and no capability" "$(gin sh -c "ps -o user= -p $P; grep Cap /proc/$P/status" | tr '\n\t' '  ')" gin sh -c "[ \"\$(ps -o user:20= -p $P | tr -d ' ')\" = yelloweye-ship ] && ! grep '^Cap' /proc/$P/status | grep -v 0000000000000000"
  where=$(gin sh -c 'read -r s; grep -rlF -- "$s" /etc /opt/yelloweye /usr/local/lib /usr/local/libexec /var/lib/yelloweye-ship 2>/dev/null; ps axww -o args | grep -F -- "$s" | grep -v grep' <<<"$SECRET")
  check "the secret is in one file, for root and that account, and nowhere else" "$(gin stat -c '%n %U:%G %a' $where 2>&1 | tr '\n' ' ')" \
    test "$where" = /etc/yelloweye/ship/http.secrets/HTTP_AUTH_VALUE -a "$(gin stat -c '%U:%G %a' "$where")" = "root:yelloweye-ship 640"
  check "the account can read the events and not write them, and not read the configuration of the sensor's neighbours" "" \
    gin runuser -u yelloweye-ship -- sh -c 'cat /var/log/yelloweye/events-*.json >/dev/null && ! touch /var/log/yelloweye/x 2>/dev/null && ! cat /etc/shadow >/dev/null 2>&1'
  gin /opt/yelloweye/shipping/setup.sh --status > "$T/status.txt" 2>&1; rc=$?
  check "--status says that it runs and how far it is" "exit $rc; $(tr '\n' ' ' < "$T/status.txt")" test "$rc" -eq 0 -a "$(grep -c 'confirmed by the destination' "$T/status.txt")" -eq 1
fi

log "4 again"
H=$(gin sha256sum /etc/yelloweye/yelloweyed.json); B=$(gin systemctl show yelloweyed -p MainPID --value)
ye --source "http://jane:pw-in-url@127.0.0.1:8900/kit.tar.gz?token=pw-in-url" > "$T/again.txt" 2>&1; rc=$?
check "a second run updates and restarts, and leaves the configuration alone" "exit $rc" test "$rc" -eq 0 -a "$(gin sha256sum /etc/yelloweye/yelloweyed.json)" = "$H" -a "$(gin systemctl show yelloweyed -p MainPID --value)" != "$B"
[[ -z $VECTOR ]] || check "the shipper goes on across it" "missing, there, twice: $(waitfor 30 all_arrived "$W/got-a"; arrived "$W/got-a")" all_arrived "$W/got-a"
check "a password in the address of the kit is not written down" "$(gin cat /opt/yelloweye/.from-get.sh)" gin sh -c '! grep -rq pw-in-url /opt/yelloweye --exclude=oneline.sh'
# The service as root and back again: the file of this hour has to be writable for either.
owners() { gin sh -c 'stat -c %U:%G /var/log/yelloweye/events-*.json | sort -u | tr "\n" " "'; }
for as in --as-root ""; do
  gin /opt/yelloweye/sensor/install.sh --enable $as > "$T/owner$as.txt" 2>&1; rc=$?
  gin /bin/true "yelab-owner$as"
  check "install.sh ${as:-without --as-root}: the event files go to the account of the service, which goes on writing them" "exit $rc; $(owners)" \
    test "$rc" -eq 0 -a "$(owners)" = "$([[ -n $as ]] && echo root || echo yelloweye):yelloweye-logreaders " -a -n "$(waitfor 10 gin sh -c "grep -q 'yelab-owner$as\"' /var/log/yelloweye/events-*.json" && echo there)"
done
gin sh -c 'rm /opt/yelloweye/.from-get.sh; echo mine > /opt/yelloweye/notes.txt'
ye --source "$KIT" --replace-config --config "$W/good.json" > "$T/replace.txt" 2>&1; rc=$?
check "--replace-config --config: the new one is used and the old one is kept beside it" "exit $rc; $(gin sh -c 'ls /etc/yelloweye' | tr '\n' ' ')" \
  test "$rc" -eq 0 -a "$(conf | tr -d ' ')" = '{"profile":"minimal","options":{"keep-hours":5}}' -a "$(gin sh -c 'cat /etc/yelloweye/yelloweyed.json.bak-* | sha256sum' | cut -d' ' -f1)" = "$(cut -d' ' -f1 <<<"$H")"
check "a kit that somebody put there by hand is kept under another name" "$(gin sh -c 'ls -d /opt/yelloweye.before-*')" gin sh -c 'grep -q mine /opt/yelloweye.before-*/notes.txt && test -f /opt/yelloweye/.from-get.sh'

if [[ -n $VECTOR ]]; then
  log "5 shipping"
  SETUP=/opt/yelloweye/shipping/setup.sh
  AS=(--set HTTP_URL=http://127.0.0.1:8901/a --env-file "$W/secrets.env")
  gin "$SETUP" http "${AS[@]}" > "$T/rerun.txt" 2>&1; rc=$?
  check "set up a second time: it waits for a confirmation of its own" "exit $rc; $(grep '^ship: deliv' "$T/rerun.txt")" test "$rc" -eq 0 -a "$(grep -c 'goes on confirming' "$T/rerun.txt")" -eq 1
  same() { gin sh -c 'cat /etc/yelloweye/ship/http.yaml /etc/yelloweye/ship/http.secrets/* | sha256sum; systemctl show yelloweye-ship@http -p MainPID; ls -A /etc/yelloweye/ship'; }
  H=$(same)
  gin "$SETUP" http "${AS[@]}" --set HTTP_COMPRESSION=nonsense > "$T/broken.txt" 2>&1; rc=$?
  check "settings that Vector does not take leave the shipper that works alone" "exit $rc; $(tail -n 1 "$T/broken.txt")" test "$rc" -eq 1 -a "$(same)" = "$H"
  ye --source "$URL/kit.tar.gz" --ship file --set FILE_DIR=/root > "$T/half.txt" 2>&1; rc=$?
  check "get.sh: the sensor is installed and the shipper is not: exit 3, and what is missing" "exit $rc; $(grep 'shipper is not set up' "$T/half.txt")" test "$rc" -eq 3 -a "$(grep -c 'shipper is not set up' "$T/half.txt")" -eq 1 -a "$(gin systemctl is-active yelloweyed)" = active
  check "the account cannot put anything where root works" "$(gin stat -c '%n %U:%G %a' /var/lib/yelloweye-ship /etc/yelloweye/ship | tr '\n' ' ')" gin runuser -u yelloweye-ship -- sh -c '! ln -s /etc/shadow /var/lib/yelloweye-ship/x 2>/dev/null && ! touch /etc/yelloweye/ship/x 2>/dev/null'
  gin touch "$W/refuse"; acts 300 refused; sleep 14
  gin "$SETUP" --status http > "$T/refused.txt" 2>&1; rc=$?
  check "a destination that answers 403: --status says so" "exit $rc; $(tail -n 1 "$T/refused.txt" | grep -o 'reason=.*')" test "$rc" -eq 3 -a "$(grep -c 'Forbidden\|403' "$T/refused.txt")" -ge 1
  gin rm "$W/refuse"; acts 50 after; waitfor 40 all_arrived "$W/got-a"
  check "and once it takes events again, every one is there" "missing, there, twice: $(arrived "$W/got-a")" all_arrived "$W/got-a"
  gin sh -c "systemctl kill -s KILL yelloweye-ship@http"; acts 50 killed; waitfor 40 all_arrived "$W/got-a"
  check "the shipper killed with SIGKILL: systemd starts it again, every event is there" "missing, there, twice: $(arrived "$W/got-a")" all_arrived "$W/got-a"

  # a second destination of another kind, beside the first
  gin sh -c 'install -d -g yelloweye-ship -m 2770 /srv/staging'
  gin "$SETUP" file --set FILE_DIR=/srv/staging > "$T/file.txt" 2>&1; rc=$?
  staged() { gin sh -c 'cat /srv/staging/dt=*/hour=*/*.json > /run/yelab/got-file 2>/dev/null'; all_arrived "$W/got-file"; }
  waitfor 30 staged
  check "a second destination beside it: a directory" "exit $rc; missing, there, twice: $(arrived "$W/got-file"); $(gin sh -c 'cd /srv/staging && ls -d */*/* | head -n 1')" staged
  gin "$SETUP" file --set FILE_DIR=/root > "$T/wrongdir.txt" 2>&1; rc=$?
  check "a directory the account cannot write to is refused, with what to do" "$(tail -n 1 "$T/wrongdir.txt" | cut -c1-160)" test "$rc" -eq 1

  # a relay: a sensor that sends syslog, and a shipper that takes it
  gin "$SETUP" http --name relay --receive tcp:127.0.0.1:6514 --set HTTP_URL=http://127.0.0.1:8901/relay --env-file "$W/secrets.env" > "$T/relay.txt" 2>&1; rc=$?
  waitfor 10 gin sh -c 'ss -ltn | grep -q 127.0.0.1:6514'
  gin sh -c "echo '{\"options\": {\"syslog\": \"tcp:127.0.0.1:6514\", \"syslog-format\": \"rfc5424\", \"syslog-max\": 65000}}' > /etc/yelloweye/yelloweyed.json; mkdir -p /etc/systemd/system/yelloweyed.service.d
    printf '[Service]\nIPAddressAllow=127.0.0.1\nRestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6\n' > /etc/systemd/system/yelloweyed.service.d/relay.conf; systemctl daemon-reload; systemctl restart yelloweyed"
  sleep 2; acts 200 relay; sleep 2
  relayed() { got=$(gin sh -c "grep -c 'yelab-relay-' $W/got-relay"); had=$(gin sh -c "cat /var/log/yelloweye/events-*.json | grep -c 'yelab-relay-'"); [[ $got -eq $had ]]; }
  waitfor 30 relayed
  check "--receive: a sensor sends syslog to a shipper, which sends it on" "exit $rc; $got of $had events, as the sensor wrote them" test "$rc" -eq 0 -a "$had" -ge 200 -a "$got" -eq "$had"
  same=$(gin python3 -I - <<'PY'
import glob, json
def read(fs): return {(e["SensorBootId"], e["ReportId"]): e for f in fs for l in open(f) if l.endswith("}\n") for e in [json.loads(l)]}
a, b = read(glob.glob("/var/log/yelloweye/events-*.json")), read(["/run/yelab/got-relay"])
print(sum(a.get(k) != v for k, v in b.items()))
PY
)
  check "and nothing in them has changed" "$same differ" test "$same" = 0
  gin "$SETUP" --remove relay > /dev/null 2>&1; rc=$?
  check "--remove: that one is gone, the others run" "exit $rc" test "$rc" -eq 0 -a -z "$(gin sh -c 'ls -d /etc/yelloweye/ship/relay* /var/lib/yelloweye-ship/relay* /etc/systemd/system/yelloweye-ship@relay* 2>/dev/null')" -a "$(gin systemctl is-active yelloweye-ship@http yelloweye-ship@file yelloweye-ship@relay | tr '\n' ' ')" = "active active inactive "
fi

log "6 --uninstall"
gin rm -f /etc/systemd/system/yelloweyed.service.d/relay.conf          # this test's own, and what an administrator adds is left alone
ye --uninstall > "$T/uninstall.txt" 2>&1; rc=$?
check "--uninstall takes programs, units, kit, shippers and their secrets away" "exit $rc; left: $(state)" \
  test "$rc" -eq 0 -a -z "$(gin sh -c 'ls -d /opt/yelloweye /usr/local/libexec/yelloweye* /etc/systemd/system/yelloweye* /etc/systemd/system/multi-user.target.wants/yelloweye* /etc/yelloweye/ship /var/lib/yelloweye-ship 2>/dev/null; pgrep -x "yelloweyed|ye-kern|vector"')"
check "and leaves the configuration and the events" "" gin sh -c 'test -s /etc/yelloweye/yelloweyed.json && ls /var/log/yelloweye/events-*.json >/dev/null'
check "the host itself has nothing of it" "" test ! -e /opt/yelloweye -a ! -e /etc/systemd/system/yelloweyed.service -a -z "$(xc_other_sensor)"
echo; echo "Failures: $FAILS. Skipped: $SKIPS."
[[ $FAILS -eq 0 ]]
