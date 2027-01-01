#!/usr/bin/env bash
# sensor-security/sensor-hardening.sh: is the reference sensor itself hard to misuse, hard to
# blind quietly, and honest when its output fails?
#
#   sudo ./sensor-security/sensor-hardening.sh           (XC_TEST_USER=yelloweye to pick the account)
#
#   1 privilege     after start, neither process holds any capability (root start, and a start
#                   as an unprivileged account with CAP_BPF, CAP_PERFMON and CAP_AUDIT_READ only)
#     memory        command lines pass through both processes before secrets are removed: a
#                   process of the same account cannot read their memory, and a crash leaves
#                   no core file, not even when one is asked for
#   2 maps          root cannot change the sensor's BPF maps (frozen), with one stated exception
#   3 ring theft    root reads the ring buffer behind the sensor's back: every record taken is
#                   reported as "unaccounted"
#   4 crash paths   kill ye-kern: the daemon says so and exits non-zero. Kill the daemon: ye-kern
#                   goes too and no program stays attached.
#   5 output        a symlink planted where the events file goes is not followed; a full disk
#                   loses events, counts every one, and writing resumes when space returns
#   6 unit          every syscall the sensor makes is inside the unit's SystemCallFilter;
#                   systemd-analyze security score of the unit
# LAB VM ONLY: root, gcc, libbpf-dev, python3, util-linux (setpriv); strace and systemd-analyze
# for part 6. Everything lives under $XC_BASE/hard.
# No -e on purpose: every check prints a row, PASS or FAIL, and the script goes on to the
# next. The exit code at the end says whether any row failed. umask 077: the work files hold
# the command lines of the whole host.
set -uo pipefail
umask 077
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=../lib/xcbase.sh
. "$HERE/../lib/xcbase.sh"
[[ $(id -u) -eq 0 ]] || xc_die "run as root on a lab VM"
xc_kit_check "$HERE/.."
xc_secure_base create
# No other sensor may run: the checks read, count and take from the sensor's kernel objects,
# and they find them by name.
xc_require_no_sensor
T=$(xc_fresh_dir "$XC_BASE/hard")
KIT=$(cd "$HERE/../.." && pwd)
SENSOR_BIN=${SENSOR_BIN:-$(xc_sensor "$KIT")}
# UNIT is the unit file whose system-call filter part 6 checks: by default the one the kit
# installs.
UNIT=${UNIT:-$KIT/sensor/yelloweyed.service}
[[ -x $SENSOR_BIN ]] || xc_die "$SENSOR_BIN not found: run sensor/build.sh"
gcc -O2 -Wall -o "$T/maptamper" "$HERE/maptamper.c" -lbpf -lelf -lz || xc_die "cannot build maptamper (libbpf-dev?)"
# TU is the account for the start without root (part 1b). SPID: the sensor that is running.
# PUB: a directory outside the closed base, for the runs as TU. MNT: the small filesystem of
# part 5. FAILS counts the FAIL rows.
TU=${XC_TEST_USER:-yelloweye}
SPID=""; PUB=""; MNT=""; FAILS=0
cleanup() {
  [[ -n $SPID ]] && { kill -TERM "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null; }
  [[ -n $MNT ]] && umount -l "$MNT" 2>/dev/null
  [[ -n $PUB ]] && rm -rf "$PUB"
  return 0
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
# row <PASS|FAIL|INFO> <check> <detail> prints one line of the result table and counts the
# failures.
# started <events dir> waits up to 20 s for the start heartbeat in the sensor's files, and
# gives up at once if the sensor has died.
# caps <pid> prints the user id, the four capability sets and the no_new_privs flag of a
# process, from /proc/PID/status.
row() { local s=$1; shift; printf '| %s | %s | %s |\n' "$1" "$s" "$2"; [[ $s == FAIL ]] && FAILS=$((FAILS + 1)); return 0; }
started() { for _ in $(seq 1 100); do grep -qs '\\"Reason\\":\\"start\\"' "$1"/events-*.json 2>/dev/null && return 0; kill -0 "$SPID" 2>/dev/null || return 1; sleep 0.2; done; return 1; }
caps() {  # caps <pid>: "uid eff prm inh amb nnp"
  awk '/^Uid:/{u=$2} /^CapEff:/{e=$2} /^CapPrm:/{p=$2} /^CapInh:/{i=$2} /^CapAmb:/{a=$2} /^NoNewPrivs:/{n=$2} END{print u, e, p, i, a, n}' "/proc/$1/status"
}
# field <events dir> <key> prints one member of the AdditionalFields of the last heartbeat in
# the files.
field() { python3 -I -c 'import json,sys,glob
last={}
for f in sorted(glob.glob(sys.argv[1]+"/events-*.json")):
    for l in open(f, encoding="utf-8", errors="replace"):
        try: e=json.loads(l)
        except ValueError: continue
        if e.get("ActionType")=="SensorHeartbeat": last=json.loads(e["AdditionalFields"])
print(last.get(sys.argv[2], ""))' "$1" "$2"; }

echo "# Sensor hardening checks"
echo
echo "| Check | Result | Detail |"
echo "|---|---|---|"

# ---- 1 privilege ---------------------------------------------------------------------------
# One sensor for parts 1 to 3, started as root. --heartbeat 1h: no heartbeat falls into the
# test, so the stop heartbeat is the one with the totals. --rate 0: no rate limit, so every
# file made in part 3 is a record in the ring.
"$SENSOR_BIN" --out-dir "$T/ev1" --heartbeat 1h --rate 0 2>"$T/s1.err" & SPID=$!
started "$T/ev1" || xc_die "the sensor did not start: $(head -n3 "$T/s1.err")"
# KPID is ye-kern, the daemon's first child. Once the programs are loaded neither process may
# hold anything: all four capability sets zero, and no_new_privs set.
KPID=$(pgrep -P "$SPID" | head -n1)
for p in "$SPID" "$KPID"; do
  read -r u e pr i a n <<<"$(caps "$p")"
  ok=PASS; [[ $e$pr$i$a =~ ^0+$ && $n == 1 ]] || ok=FAIL
  row $ok "started as root: $(cat "/proc/$p/comm") holds no capability" "uid $u, CapEff $e, CapPrm $pr, CapInh $i, CapAmb $a, NoNewPrivs $n"
done

# ---- 2 maps --------------------------------------------------------------------------------
# maptamper write tries, for every map this ye-kern holds, to update an element and to map the
# map writable. A frozen map refuses both. It does not write to the ring buffer; what another
# reader can do to that is the next check.
"$T/maptamper" write "$KPID" > "$T/maps.txt" 2>&1
accepted=$(grep -c ACCEPTED "$T/maps.txt")
row "$([[ $accepted -eq 0 && -s $T/maps.txt ]] && echo PASS || echo FAIL)" "root cannot update or write-map the sensor's maps" \
  "$(grep -vc 'ring buffer' "$T/maps.txt") maps refused both; accepted: $accepted. The ring buffer cannot be frozen: see the next check"

# ---- 3 ring theft --------------------------------------------------------------------------
# For 3 s maptamper reads the sensor's ring in competition with it, while 400 files are
# created. Every record it gets is one the sensor never sees.
mkdir -m 0700 "$T/w3"
"$T/maptamper" steal 3 "$KPID" > "$T/steal.txt" 2>&1 & TH=$!
sleep 0.5
for i in $(seq 1 400); do : > "$T/w3/f$i"; done
# 2.5 s for the sensor to see the difference between what its kernel programs submitted and
# what arrived: it compares the two with every statistics frame. Then the sensor is stopped.
# Its stop heartbeat has the final count, which has to be what the reader says it took.
wait "$TH"; sleep 2.5
took=$(grep -oE 'took [0-9]+' "$T/steal.txt" | awk '{print $2}')
kill -TERM "$SPID"; wait "$SPID" 2>/dev/null; SPID=""
un=$(field "$T/ev1" Unaccounted)
row "$([[ -n $took && $took -gt 0 && $un == "$took" ]] && echo PASS || echo FAIL)" "records taken from the ring by another process are reported" \
  "the other process took ${took:-?} records; the sensor reported Unaccounted=$un"

# ---- 1b privilege, unprivileged account ----------------------------------------------------
# The start the unit makes: an account that is not root, with CAP_BPF, CAP_PERFMON and CAP_AUDIT_READ as its
# only capabilities. Without the account or without setpriv this is one INFO row.
if id "$TU" >/dev/null 2>&1 && setpriv --list-caps 2>/dev/null | grep -qx bpf; then
  # PUB can be entered by everybody and listed by root only (0711); the events directory in it
  # belongs to the account. The base directory of the tests is closed to the account, so the
  # sensor could not write there.
  PUB=$(mktemp -d /var/tmp/ye-hard.XXXXXX); chmod 0711 "$PUB"; mkdir -m 0750 "$PUB/ev"; chown "$TU" "$PUB/ev"
  setpriv --reuid "$TU" --regid "$(id -g "$TU")" --clear-groups --inh-caps +bpf,+perfmon,+audit_read --ambient-caps +bpf,+perfmon,+audit_read \
    --bounding-set -all,+bpf,+perfmon,+audit_read --no-new-privs "$SENSOR_BIN" --out-dir "$PUB/ev" --heartbeat 3s 2>"$T/s1b.err" & SPID=$!
  if started "$PUB/ev"; then
    KPID=$(pgrep -P "$SPID" | head -n1)
    for p in "$SPID" "$KPID"; do
      read -r u e pr i a n <<<"$(caps "$p")"
      ok=PASS; [[ $e$pr$i$a =~ ^0+$ && $n == 1 && $u == "$(id -u "$TU")" ]] || ok=FAIL
      row $ok "started as $TU with CAP_BPF, CAP_PERFMON and CAP_AUDIT_READ: $(cat "/proc/$p/comm") holds no capability" "uid $u, CapEff $e, CapPrm $pr, CapInh $i, CapAmb $a, NoNewPrivs $n"
    done
    sleep 8   # two heartbeats: the self-check runs after the first and is reported in the next
    row "$([[ $(field "$PUB/ev" SelfCheck) == file:ok ]] && echo PASS || echo FAIL)" "and it sees events (self-check)" "SelfCheck=$(field "$PUB/ev" SelfCheck), Uid=$(field "$PUB/ev" Uid)"
    # ---- memory: what another process of the same account can get at ----------------------
    # Five programs run with an argument that looks like a secret. The event file has it
    # removed; the daemon's memory has it as the kernel saw it. Then a process of the sensor's
    # own account tries to read the writable memory of both programs.
    # The marker reaches the helpers through the environment, which the sensor does not record:
    # on a command line of the test's own it would be in the event file for that reason alone.
    export YE_MARK=YEHARD-$RANDOM$RANDOM
    marked() { python3 -I -c 'import os, sys; m = os.environ["YE_MARK"].encode(); print(sum(open(f, "rb").read().count(m) for f in sys.argv[1:]))' "$@" 2>/dev/null; }
    for i in 1 2 3 4 5; do /bin/true "--password=$YE_MARK-$i"; done
    sleep 1.5
    setpriv --reuid "$TU" --regid "$(id -g "$TU")" --clear-groups python3 -I - "$SPID" "$KPID" > "$T/memread.txt" 2>&1 <<'PY'
import os, re, sys
mark = os.environ["YE_MARK"].encode()
for pid in sys.argv[1:]:
    name = open(f"/proc/{pid}/comm").read().strip()
    try:
        maps = open(f"/proc/{pid}/maps").read()
        found = got = 0
        with open(f"/proc/{pid}/mem", "rb", buffering=0) as mem:
            for line in maps.splitlines():
                m = re.match(r"([0-9a-f]+)-([0-9a-f]+) rw", line)
                if not m or int(m.group(2), 16) - int(m.group(1), 16) > 256 << 20:
                    continue
                try:
                    mem.seek(int(m.group(1), 16))
                    data = mem.read(int(m.group(2), 16) - int(m.group(1), 16))
                except OSError:
                    continue
                got += len(data)
                found += data.count(mark)
        print(f"{name}: READ {got >> 10} KiB, the marker {found} time(s)")
    except OSError as e:
        print(f"{name}: refused ({e.strerror})")
PY
    # Three things have to hold. The reader was refused for both programs. /proc/PID/mem of both
    # belongs to root although the processes run as the account: that is how the kernel shows a
    # process that has made itself undumpable. And the event file has the five command lines with
    # the value removed and the marker nowhere.
    owners="$(stat -c %U "/proc/$SPID/mem" 2>/dev/null) $(stat -c %U "/proc/$KPID/mem" 2>/dev/null)"
    infile=$(marked "$PUB"/ev/events-*.json); redacted=$(grep -c -- '--password=\[REDACTED\]' "$PUB"/ev/events-*.json)
    row "$([[ $(grep -c ': refused' "$T/memread.txt") -eq 2 && $owners == "root root" && $infile == 0 && $redacted -ge 5 ]] && ! grep -q READ "$T/memread.txt" && echo PASS || echo FAIL)" \
      "a process of the sensor's own account cannot read the memory of either program, where command lines are before secrets are removed" \
      "as $TU: $(tr '\n' ';' < "$T/memread.txt" | cut -c1-160) /proc/PID/mem belongs to: $owners; the marker in the event file: $infile time(s), $redacted command lines with the value removed"
  else
    row FAIL "the sensor starts as $TU with CAP_BPF, CAP_PERFMON and CAP_AUDIT_READ only" "$(head -n2 "$T/s1b.err" | tr '\n' ' ')"
  fi
  kill -TERM "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null; SPID=""
  # ---- memory: a crash must not write the same to disk --------------------------------------
  # Started with no limit on core files, in a directory the account can write, and with the Go
  # runtime told to leave a core (GOTRACEBACK=crash, as someone chasing a crash would set it).
  # The loader is ended with SIGSEGV; in a second start the daemon with SIGABRT, the signal of
  # systemd's watchdog. Only where the kernel writes cores to a file can the test look for one.
  if [[ $(cat /proc/sys/kernel/core_pattern) != \|* ]]; then
    mkdir -m 0700 "$PUB/cwd"; chown "$TU" "$PUB/cwd"; cores=""; ends=""
    for victim in loader daemon; do
      mkdir -m 0750 "$PUB/ev-$victim"; chown "$TU" "$PUB/ev-$victim"
      ( cd "$PUB/cwd" && ulimit -c unlimited && GOTRACEBACK=crash exec setpriv --reuid "$TU" --regid "$(id -g "$TU")" --clear-groups --inh-caps +bpf,+perfmon,+audit_read --ambient-caps +bpf,+perfmon,+audit_read \
          --bounding-set -all,+bpf,+perfmon,+audit_read --no-new-privs "$SENSOR_BIN" --out-dir "$PUB/ev-$victim" --heartbeat 3s ) 2>"$T/core-$victim.err" & SPID=$!
      started "$PUB/ev-$victim" || { ends+="$victim: did not start; "; continue; }
      for i in 1 2 3 4 5; do /bin/true "--password=$YE_MARK-core-$i"; done
      sleep 1
      if [[ $victim == loader ]]; then kill -SEGV "$(pgrep -P "$SPID" | head -n1)"; else kill -ABRT "$SPID"; fi
      wait "$SPID" 2>/dev/null; ends+="$victim ended, the sensor's exit status $?; "; SPID=""
      # A loader that outlived its daemon is ended here, so that it cannot disturb the next start.
      # Then the directory the sensor ran in is searched for core files.
      sleep 0.5; pkill -KILL -x ye-kern 2>/dev/null
      for c in "$PUB"/cwd/core*; do [[ -e $c ]] && cores+="$(basename "$c") after the $victim ($(( $(stat -c %s "$c") >> 10 )) KiB, the marker $(marked "$c") time(s)) " && rm -f "$c"; done
    done
    row "$([[ -z $cores && $ends != *"did not start"* ]] && echo PASS || echo FAIL)" \
      "a crash leaves no core file, although core files were allowed and asked for: the loader ended by SIGSEGV, the daemon by SIGABRT" \
      "$ends core files: ${cores:-none} (kernel.core_pattern '$(cat /proc/sys/kernel/core_pattern)')"
  else
    row INFO "a crash leaves no core file" "not observable here: kernel.core_pattern hands cores to a program ($(cut -c1-60 /proc/sys/kernel/core_pattern))"
  fi
  # neither capability alone is enough
  # ye-kern --probe loads and attaches as a run would and then exits. With one capability of the
  # two it has to fail.
  for one in bpf perfmon; do
    if setpriv --reuid "$TU" --regid "$(id -g "$TU")" --clear-groups --inh-caps "+$one" --ambient-caps "+$one" --bounding-set "-all,+$one" \
      "$(dirname "$SENSOR_BIN")/ye-kern" --probe >/dev/null 2>&1; then alone=FAIL; else alone=PASS; fi
    row $alone "CAP_${one^^} alone does not load the programs" ""
  done
else
  row INFO "unprivileged start" "skipped: no user $TU (useradd --system --shell /usr/sbin/nologin $TU), or no setpriv that knows CAP_BPF (util-linux of Ubuntu 22.04 does not)"
fi

# ---- 4 crash paths -------------------------------------------------------------------------
# Each of the two processes is killed in turn with SIGKILL, which neither can catch. First the
# loader: the daemon has to notice, write a last heartbeat with the reason kern_exit and exit
# with an error.
"$SENSOR_BIN" --out-dir "$T/ev4" --heartbeat 1h 2>"$T/s4.err" & SPID=$!
started "$T/ev4" || xc_die "the sensor did not start"
KPID=$(pgrep -P "$SPID" | head -n1)
kill -KILL "$KPID"
wait "$SPID"; rc=$?; SPID=""
row "$([[ $rc -ne 0 && $(field "$T/ev4" Reason) == kern_exit ]] && echo PASS || echo FAIL)" "ye-kern killed: the daemon reports it and exits non-zero" \
  "exit status $rc, last heartbeat Reason=$(field "$T/ev4" Reason)"
# Then the daemon: its loader has to go away by itself (the kernel sends it SIGTERM when its
# parent dies, and a write to the closed pipe would end it too), and with it every program and
# every map.
"$SENSOR_BIN" --out-dir "$T/ev4b" --heartbeat 1h 2>"$T/s4b.err" & SPID=$!
started "$T/ev4b" || xc_die "the sensor did not start"
KPID=$(pgrep -P "$SPID" | head -n1)
kill -KILL "$SPID"; wait "$SPID" 2>/dev/null; SPID=""
# gone: ye-kern has exited within 6 s. left: the number of ye_ maps maptamper still finds in
# the kernel; without a process id it goes through every map there is.
gone=FAIL; for _ in $(seq 1 30); do kill -0 "$KPID" 2>/dev/null || { gone=PASS; break; }; sleep 0.2; done
# A map is given back a moment after its last user has gone, when no program can be looking at it any more:
# on a preemptible kernel that takes some tenths of a second.
for _ in $(seq 1 50); do left=$("$T/maptamper" write 2>&1 | grep -c '^ye_'); [[ $left -eq 0 ]] && break; sleep 0.2; done
row "$([[ $gone == PASS && $left -eq 0 ]] && echo PASS || echo FAIL)" "daemon killed: ye-kern exits and nothing stays loaded" "ye-kern gone: $gone; ye_ maps still in the kernel: $left"

# ---- 5 output ------------------------------------------------------------------------------
# Somebody who can write to the output directory puts a symbolic link where the events file of
# this hour will be created, pointing at a file of root's. The sensor must not write through
# it. Here it writes to stdout as well, to show that the other output goes on working.
mkdir -m 0750 "$T/ev5"; : > "$T/victim"
ln -s "$T/victim" "$T/ev5/events-$(date -u +%Y%m%d%H).json"
"$SENSOR_BIN" --out-dir "$T/ev5" --heartbeat 1h --stdout > "$T/s5.out" 2>"$T/s5.err" & SPID=$!
sleep 4; kill -TERM "$SPID"; wait "$SPID" 2>/dev/null; SPID=""
row "$([[ ! -s $T/victim ]] && grep -q '"SensorHeartbeat"' "$T/s5.out" && echo PASS || echo FAIL)" "a symlink planted as the events file is not followed" \
  "target file size $(stat -c %s "$T/victim") bytes; the other output kept working ($(grep -c . "$T/s5.out") events on stdout)"

# A full disk: a tmpfs of 8 MiB, of which a ballast file takes all but 700 KiB. The sensor
# writes its events there. 1,500 file creations give more events than fit. Then the ballast is
# removed and 50 more files are created. Twice: once until the kernel says that the disk is full, and once
# as the sensor is installed, where it stops by itself while a twentieth of the disk is still free.
for floor in 0 256; do
if mkdir -p -m 0700 "$T/full" && rm -rf "$T/w5" && mkdir -m 0700 "$T/w5" && mount -t tmpfs -o size=8m,mode=0700 yefull "$T/full" 2>/dev/null; then
  MNT=$T/full
  head -c $((7492 * 1024)) /dev/zero > "$T/full/ballast"
  "$SENSOR_BIN" --out-dir "$T/full/ev" --heartbeat 1h --rate 0 --min-free-mb $floor 2>"$T/s5b.err" & SPID=$!
  started "$T/full/ev" || xc_die "the sensor did not start on the small filesystem"
  sleep 1
  for i in $(seq 1 1500); do : > "$T/w5/a$i"; done      # more than the space left can hold
  sleep 3
  full_seen=$(grep -c 'no space left\|free on the file system' "$T/s5b.err")
  left=$(($(stat -f -c '%a * %S / 1024' "$T/full")))    # KiB free at the worst moment
  rm -f "$T/full/ballast"                               # space comes back
  sleep 6                                               # it looks every five seconds
  for i in $(seq 1 50); do : > "$T/w5/b$i"; done
  sleep 3
  kill -TERM "$SPID"; wait "$SPID" 2>/dev/null; SPID=""
  # The Python part reads the events file on the small filesystem and prints five numbers: the
  # highest ReportId; the number of events that are there; OutputErrors of the last heartbeat,
  # which is the sensor's count of what it could not write; the number of lines that are not
  # JSON (a line cut off when the disk filled); and how many of the 50 files made after space
  # came back have their event.
  python3 -I - "$T/full/ev" > "$T/full.txt" <<'PY'
import glob, json, sys
ids, torn, after, hb = set(), 0, 0, {}
for f in sorted(glob.glob(sys.argv[1] + "/events-*.json")):
    for line in open(f, "rb").read().split(b"\n"):
        if not line.strip():
            continue
        try:
            e = json.loads(line)
        except ValueError:
            torn += 1
            continue
        ids.add(e["ReportId"])
        name = e.get("FolderPath", "").rsplit("/", 1)[-1]
        after += e["ActionType"] == "FileCreated" and name[:1] == "b" and name[1:].isdigit()
        if e["ActionType"] == "SensorHeartbeat":
            hb = json.loads(e["AdditionalFields"])
lost = hb.get("OutputErrors", -1)
print(max(ids), len(ids), lost, torn, after)
PY
  read -r maxid have lost torn after < "$T/full.txt"
  # the final heartbeat is itself the highest ReportId, so nothing after it can be missing
  row "$([[ $lost -gt 0 && $((have + lost)) -eq $maxid && $after -eq 50 && $full_seen -gt 0 && ( $floor -eq 0 || $left -ge 200 ) ]] && echo PASS || echo FAIL)" \
    "$([[ $floor -eq 0 ]] && echo 'full disk' || echo 'nearly full disk, which is not filled any further'): every lost event is counted, and writing resumes" \
    "$left KiB were left free; $have events in the file + $lost counted lost = $((have + lost)); highest ReportId $maxid; torn lines $torn; all 50 events after space returned are there: $([[ $after -eq 50 ]] && echo yes || echo "no ($after)"); stderr said why $full_seen time(s)"
  umount -l "$T/full"; MNT=""
else
  row INFO "full disk" "skipped: cannot mount a small tmpfs here"
fi
done

# ---- 6 unit --------------------------------------------------------------------------------
# The sensor runs under strace, with a syslog target, so that the system calls of that output
# are in the trace too. The calls it made are compared with the SystemCallFilter of the unit:
# a call outside the filter would be refused when the sensor runs under the unit.
if command -v strace >/dev/null && command -v systemd-analyze >/dev/null && [[ -f $UNIT ]]; then
  # with a syslog target, so the calls of the syslog writer are in the trace as well
  python3 -I "$HERE/../telemetry/syslog_recv.py" "$T/devlog6" "$T/syslog6.log" & RPID6=$!
  for _ in $(seq 1 50); do [[ -S $T/devlog6 ]] && break; sleep 0.1; done
  strace -f -qq -o "$T/strace.txt" "$SENSOR_BIN" --out-dir "$T/ev6" --heartbeat 2s --syslog "unixgram:$T/devlog6" 2>/dev/null & SPID=$!
  started "$T/ev6"; sleep 5
  # SPID is strace here and the daemon is its child. The daemon gets the SIGTERM, so the stop is
  # the orderly one and its calls are in the trace as well.
  kill -TERM "$(pgrep -P "$SPID" -x yelloweyed | head -n1)" 2>/dev/null || kill -TERM "$SPID"
  wait "$SPID" 2>/dev/null; SPID=""
  kill -TERM "$RPID6" 2>/dev/null; wait "$RPID6" 2>/dev/null
  # The filter line of the unit, word by word. The Python part expands the groups (a word that
  # begins with @) with systemd-analyze syscall-filter, collects the names of the calls in the
  # trace, and prints how many calls were used and which of them are outside the filter.
  filter=$(sed -n 's/^SystemCallFilter=//p' "$UNIT")
  # shellcheck disable=SC2086
  python3 -I - "$T/strace.txt" $filter > "$T/filter.txt" <<'PY'
import re, subprocess, sys
allowed, seen = set(), set()
def expand(tok):                       # a group (@name) can contain groups
    if not tok.startswith("@"):
        allowed.add(tok); return
    if tok in seen:
        return
    seen.add(tok)
    out = subprocess.run(["systemd-analyze", "syscall-filter", tok], capture_output=True, text=True, check=False).stdout
    for line in out.splitlines()[1:]:
        w = re.sub(r"\x1b\[[0-9;]*m", "", line).strip()      # the tool colours its output even into a pipe
        if w and not w.startswith("#"):
            expand(w)
for tok in sys.argv[2:]:
    expand(tok)
used = set()
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    m = re.match(r"^\d+\s+([a-z_0-9]+)\(", line)
    if m:
        used.add(m.group(1))
print(len(used), " ".join(sorted(used - allowed)) or "none")
PY
  read -r nused outside < "$T/filter.txt"
  row "$([[ $outside == none && $nused -gt 10 ]] && echo PASS || echo FAIL)" "every syscall the sensor makes is allowed by the unit's SystemCallFilter" \
    "$nused distinct syscalls used; filter '$filter'; outside the filter: $outside"
  # systemd's own exposure score for the unit: the word OK, or a number below 3 of 10.
  score=$(systemd-analyze security --offline=yes --no-pager "$UNIT" 2>/dev/null | tail -n1 | sed 's/^→ //')
  if ! systemd-analyze --help 2>/dev/null | grep -q -- --offline; then row INFO "systemd-analyze security rates the unit" "skipped: systemd before 250 cannot rate a file"
  else row "$([[ $score == *OK* || $score == *" 0."* || $score == *" 1."* || $score == *" 2."* ]] && echo PASS || echo FAIL)" "systemd-analyze security rates the unit" "${score:-no score}"; fi
else
  row INFO "unit checks" "skipped: needs strace, systemd-analyze and sensor/yelloweyed.service"
fi
# The exit code is 1 if any row failed.
echo
echo "Failures: $FAILS"
exit $((FAILS > 0))
