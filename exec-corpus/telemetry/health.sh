#!/usr/bin/env bash
# telemetry/health.sh: do the health queries tell the truth about a sensor?
#
#   sudo ./telemetry/health.sh
#
# Puts the kit's reference sensor through situations with a known outcome and gives its real
# output to the Python models of the queries in sentinel/queries (sentinel/tools/query_model.py;
# no KQL engine runs on a test host). health_score.py checks every query against every
# situation, positives and negatives:
#   benign     ordinary admin, backup and build activity (benign.sh), files and syslog
#   build      a multi-threaded compiler run: go build with a cold cache (skipped without Go)
#   acts       a descriptor swap and seccomp-faked syscalls (ye-acts), default sensor
#   verify     the same with --verify-entry
#   theft      another process reads the sensor's ring buffer (maptamper steal)
#   selfcheck  a rate limit so small that the sensor's own test events are held back
#   flood      one process creates and deletes 20,000 files
#   degraded   a kernel program that cannot load (forced): the sensor runs without it
#   cannot     a sensor that cannot start (--strict and a missing program): one last heartbeat
#   pidns      the sensor in a PID namespace of its own, as in a container without the host's
#   term, killd, killk, running, restart     the ways a sensor stops, for the silence query
# LAB VM ONLY: root, gcc, libbpf-dev, python3. Everything lives under $XC_BASE/health.
# Knobs: XC_BASE, SENSOR_BIN, BUILD=0 (skip the go build), KEEP=1 (keep the work directories).
# No -e on purpose: a situation that cannot be produced on this host is logged and skipped,
# and the scorer runs over what there is. umask 077: the sensor's output holds the command
# lines of the whole host.
set -uo pipefail
umask 077
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=../lib/xcbase.sh
. "$HERE/../lib/xcbase.sh"
# xc_require_no_sensor, not just a warning as in run.sh: this test reads the sensor's ring
# buffer (theft) and looks for ye-kern processes by name (killd). A second sensor on the host
# would be disturbed by the first and would confuse the second.
[[ $(id -u) -eq 0 ]] || xc_die "run as root on a lab VM"
xc_kit_check "$HERE/.."
xc_secure_base create
xc_require_no_sensor
# Every situation gets a directory of its own under T: events/ with the sensor's files, work/
# for what the activity writes, sensor.err with the sensor's stderr. health_score.py finds the
# situations by these names.
T=$(xc_fresh_dir "$XC_BASE/health")
KIT=$(cd "$HERE/../.." && pwd)
SENSOR_BIN=${SENSOR_BIN:-$KIT/sensor/bin/yelloweyed}
# MODEL is the directory with query_model.py, the Python models of the KQL queries.
MODEL=${MODEL:-$KIT/sentinel/tools}
[[ -x $SENSOR_BIN ]] || xc_die "$SENSOR_BIN not found: run sensor/build.sh"
[[ -f $MODEL/query_model.py ]] || xc_die "$MODEL/query_model.py not found (set MODEL to sentinel/tools)"
# Two helpers: ye-acts without io_uring (none of the acts used here needs it), and maptamper
# from the sensor-security tests, which reads the sensor's ring buffer in "theft".
gcc -O2 -Wall -pthread -DNO_URING -o "$T/ye-acts" "$HERE/acts.c" || xc_die "cannot build ye-acts"
gcc -O2 -Wall -o "$T/maptamper" "$HERE/../sensor-security/maptamper.c" -lbpf -lelf -lz || xc_die "cannot build maptamper (libbpf-dev?)"
# SPID is the sensor running at the moment, RPID the syslog receiver of the benign situation,
# D the directory of the situation in progress. start() sets SPID and D.
SPID=""; RPID=""; D=""
log() { printf 'health: %s\n' "$*" >&2; }
# cleanup stops what is still running and removes the work directories unless KEEP is set.
# The events and the results stay: they are the evidence.
cleanup() {
  [[ -n $SPID ]] && { kill -TERM "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null; }
  [[ -n $RPID ]] && { kill -TERM "$RPID" 2>/dev/null; wait "$RPID" 2>/dev/null; }
  [[ -z ${KEEP:-} ]] && rm -rf "$T"/*/work
  return 0
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

# starts counts the start heartbeats in the files of the current situation. start() waits
# until there is one more than before, which also works for a second start into the same
# directory (restart). The backslashes are in the pattern because AdditionalFields is JSON
# text inside a JSON string. The heartbeat interval is an argument of start() because one
# situation needs 2 s; all others use 1 s, so that a run of a few seconds has several.
starts() { cat "$D"/events/events-*.json 2>/dev/null | grep -c '\\"Reason\\":\\"start\\"' || true; }
start() {  # start <name> <heartbeat> <sensor args...>; may be called again for the same name (restart)
  local name=$1 hb=$2 before; shift 2
  D=$T/$name; mkdir -p "$D/work"      # umask 077: both are 0700
  before=$(starts)
  "$SENSOR_BIN" --out-dir "$D/events" --heartbeat "$hb" "$@" 2>>"$D/sensor.err" & SPID=$!
  for _ in $(seq 1 100); do [[ $(starts) -gt $before ]] && break; kill -0 "$SPID" 2>/dev/null || break; sleep 0.2; done
  [[ $(starts) -gt $before ]] || xc_die "the sensor did not start ($name): $(head -n3 "$D/sensor.err")"
  sleep 1
}
# stop waits (default 1 s, so that the activity's last events and a heartbeat are written),
# ends the sensor with SIGTERM, which is the orderly way, and waits for it.
stop() { sleep "${1:-1}"; kill -TERM "$SPID"; wait "$SPID" 2>/dev/null; SPID=""; }
# snapshot copies the event files while the sensor is still running: what a workspace would
# hold at that moment. The silence query is tested on such a copy, because a sensor that was
# stopped afterwards has a stop heartbeat and proves nothing about a running one.
snapshot() { mkdir -p "$D/snapshot"; cp "$D"/events/events-*.json "$D/snapshot/"; }

# benign: the one situation with syslog as well. Its files are the "nothing is wrong" input of
# every query, and its syslog capture is what the parser check compares with the files.
log "benign: ordinary activity, files and syslog"
python3 -I "$HERE/syslog_recv.py" "$T/benign.devlog" "$T/benign-syslog.log" & RPID=$!
for _ in $(seq 1 50); do [[ -S $T/benign.devlog ]] && break; sleep 0.1; done
start benign 1s --syslog "unixgram:$T/benign.devlog"
bash "$HERE/benign.sh" "$D/work"
stop 2
sleep 0.5; kill -TERM "$RPID" 2>/dev/null; wait "$RPID" 2>/dev/null; RPID=""

# build: a compiler that creates many files from many threads in a short time. The integrity
# query must stay quiet on it; whether the rate limit was reached is reported as information.
# The Go cache is put into the work directory, so the build really starts cold.
if [[ ${BUILD:-1} == 1 && -f $KIT/sensor/daemon/go.mod ]] && command -v go >/dev/null; then
  log "build: go build with a cold cache (BUILD=0 skips it)"
  start build 1s
  ( cd "$KIT/sensor/daemon" && GOCACHE="$D/work/gocache" GOFLAGS=-mod=mod GOTOOLCHAIN=local CGO_ENABLED=0 \
      timeout 300 go build -o "$D/work/yelloweyed.test" . ) > "$D/build.out" 2>&1 || log "go build failed (see $D/build.out)"
  stop 3
else
  log "build: skipped (no Go toolchain, or BUILD=0)"
fi

# acts and verify: two ways a process can make a sensor log something that did not happen as
# logged. file_fdswap has a second thread replace a descriptor while the syscall is in flight;
# file_seccomp has a seccomp filter fake a syscall's result. The same two acts run against the
# default sensor and against one with --verify-entry, which is the option that sees the fake.
for name in acts verify; do
  log "$name: descriptor swap and seccomp-faked syscalls$([[ $name == verify ]] && echo ', with --verify-entry')"
  extra=(); [[ $name == verify ]] && extra=(--verify-entry)
  start "$name" 1s "${extra[@]}"
  for a in file_fdswap file_seccomp; do "$T/ye-acts" "$D/work" "$a" > /dev/null 2>> "$D/acts.err" || log "act $a exited with an error"; done
  stop 3
done

# theft: for 3 s maptamper reads the ring buffer of this sensor's ye-kern (the daemon's first
# child, found with pgrep -P) in competition with it and throws the records away, while 300
# programs are run. What it took, it prints (steal.txt); the sensor has to report the same
# number as unaccounted.
log "theft: another process reads the ring buffer"
start theft 1s
"$T/maptamper" steal 3 "$(pgrep -P "$SPID" | head -n1)" > "$D/steal.txt" 2>&1 & TH=$!
sleep 0.5
"$T/ye-acts" "$D/work" flood_exec 300 > /dev/null 2>> "$D/acts.err"
wait "$TH"
stop 3

# selfcheck: with one file event a second and a burst of one, the sensor's own self-check
# cannot get its two test events through. A round counts as failed after 5 s; the 13 s leave
# time for that and for the heartbeat that reports it.
log "selfcheck: a rate limit that holds back the sensor's own test events"
start selfcheck 2s --rate 1 --burst 1
stop 13

# flood: the rate limit at work, with default settings. load.jsonl is created here, by this
# shell, so that the redirection does not add a file creation to the flooding process's count;
# ye-acts prints into it how many files it really created and deleted.
log "flood: one process creates and deletes 20,000 files"
start flood 1s
: > "$D/load.jsonl"
"$T/ye-acts" "$D/work" flood_files 20000 >> "$D/load.jsonl"
stop 3

# degraded: --kern-args hands --test-fail=ye_sys_exit to ye-kern, which then treats that
# program as one the kernel refused. The sensor starts without it and has to say in every
# heartbeat which modules and event types are missing. The activity is the benign one.
log "degraded: the syscall program left out, ordinary activity"
start degraded 1s --kern-args --test-fail=ye_sys_exit
bash "$HERE/benign.sh" "$D/work"
stop 2

# pidns: the sensor inside a PID namespace with a /proc of its own. The events carry the
# host's process ids and that /proc numbers the processes differently, so a lookup there would
# name the wrong process; the sensor has to notice and say so. The first unshare only finds
# out whether this host allows it. Inside, the sensor runs until its first heartbeat and 3 s
# longer, then gets SIGTERM.
log "pidns: the sensor in a PID namespace of its own, as in a container started without the host's"
D=$T/pidns
if unshare --pid --fork --mount-proc true 2>/dev/null; then
  mkdir -p "$D/work"
  # shellcheck disable=SC2016
  unshare --pid --fork --mount-proc bash -c '"$1" --out-dir "$2/events" --heartbeat 1s 2>> "$2/sensor.err" & p=$!
    for _ in $(seq 1 50); do grep -qs SensorHeartbeat "$2"/events/events-*.json && break; sleep 0.2; done
    sleep 3; kill -TERM $p; wait $p' _ "$SENSOR_BIN" "$D"
else
  log "pidns skipped: this host does not let the test create a PID namespace"
fi

# cannot: --strict and one program forced to fail, so the sensor refuses to start. It runs in
# the foreground here; its exit code goes to exit.txt (the scorer expects 12) and the one
# heartbeat it writes before exiting has to carry the loader's exit code and message.
log "cannot: --strict and a program that cannot load"
D=$T/cannot; mkdir -p "$D/work"
"$SENSOR_BIN" --out-dir "$D/events" --heartbeat 1s --strict --kern-args --test-fail=ye_tcp_state 2> "$D/sensor.err"
echo $? > "$D/exit.txt"

# Five endings, for the silence query. term: an orderly stop. killd: the daemon gets SIGKILL
# and cannot write a stop heartbeat; kern-left.txt records whether a ye-kern was still there
# a second later (for the reader; the scorer does not use it). killk: ye-kern gets SIGKILL and
# the daemon has to notice, say so in a last heartbeat and exit by itself. running: a snapshot
# of a sensor that is alive. restart: a stop and a second start into the same directory, with
# the snapshot taken while the second session runs.
log "term, killd, killk, running, restart: the ways a sensor stops"
start term 1s; stop 3
start killd 1s; sleep 3; kill -KILL "$SPID"; wait "$SPID" 2>/dev/null; SPID=""; sleep 1
pgrep -x ye-kern > "$D/kern-left.txt" 2>/dev/null || true
start killk 1s; sleep 3
K=$(pgrep -P "$SPID" | head -n1)
[[ -n $K ]] || xc_die "cannot find ye-kern"
kill -KILL "$K"; wait "$SPID" 2>/dev/null; SPID=""
start running 1s; sleep 3; snapshot; stop 0
start restart 1s; stop 2
start restart 1s; sleep 2; snapshot; stop 0

# The scorer reads every situation under T and decides the exit code.
python3 -I "$HERE/health_score.py" "$T" "$MODEL"
rc=$?
log "results: $T/health-results.md"
exit $rc
