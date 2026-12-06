#!/usr/bin/env bash
# telemetry/stress.sh: when the sensor cannot keep everything, is every lost event accounted
# for, and does it lose the right ones?
#
#   sudo ./telemetry/stress.sh
#
# Four runs of the kit's reference sensor against load with a known size (ye-acts flood_files
# and flood_exec), scored by stress_score.py:
#   rate limit      default settings; one process creates and deletes 50,000 files.
#                   written + rate limited must equal what the process did, exactly, and the
#                   process must be named.
#   stalled reader  1 MiB ring, no rate limit, ye-kern stopped (SIGSTOP) while 20,000 files
#                   are created and deleted and then 100 programs are run. File events must
#                   be dropped and counted; no process event may be lost (the reserve).
#   no reserve      the same with --reserve-pct 0, to show what the reserve is for: the
#                   process events are lost too.
#   swarm           20 file events a second and a burst of 100 per process; 40 short-lived
#                   processes create and delete 300 files each. The books must balance, every
#                   process must have its exit event, and the report says how much more a
#                   swarm gets through than a single process.
# LAB VM ONLY: root, gcc, python3. Everything lives under $XC_BASE/stress.
# No -e on purpose: the scorer runs over whatever the runs produced. umask 077: the sensor's
# output holds the command lines of the whole host.
set -uo pipefail
umask 077
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=../lib/xcbase.sh
. "$HERE/../lib/xcbase.sh"
[[ $(id -u) -eq 0 ]] || xc_die "run as root on a lab VM"
xc_kit_check "$HERE/.."
xc_secure_base create
xc_warn_other_sensor
T=$(xc_fresh_dir "$XC_BASE/stress")
KIT=$(cd "$HERE/../.." && pwd)
SENSOR_BIN=${SENSOR_BIN:-$KIT/sensor/bin/yelloweyed}
[[ -x $SENSOR_BIN ]] || xc_die "$SENSOR_BIN not found: run sensor/build.sh"
gcc -O2 -Wall -pthread -DNO_URING -o "$T/ye-acts" "$HERE/acts.c" || xc_die "cannot build ye-acts"
# SPID is the sensor of the run in progress; start() also sets D, the run's directory.
SPID=""
log() { printf 'stress: %s\n' "$*" >&2; }
# A ye-kern that this test stopped with SIGSTOP is continued first: a stopped process does not
# act on a SIGTERM until it is continued, and the sensor could not shut down in order.
cleanup() {
  [[ -n $SPID ]] && { pkill -CONT -P "$SPID" 2>/dev/null; kill -TERM "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null; }
  [[ -z ${KEEP:-} ]] && rm -rf "$T"/*/work
  return 0
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

# --heartbeat 1h: no heartbeat, and so no self-check, falls into the measured part of a run.
# The start heartbeat and the stop heartbeat are the only ones, and the stop heartbeat carries
# the totals the scorer reads.
start() {  # start <name> <sensor args...>
  local name=$1; shift
  D=$T/$name; mkdir -m 0700 "$D" "$D/work"
  "$SENSOR_BIN" --out-dir "$D/events" --heartbeat 1h "$@" 2>"$D/sensor.err" & SPID=$!
  for _ in $(seq 1 100); do grep -qs '\\"Reason\\":\\"start\\"' "$D"/events/events-*.json 2>/dev/null && break; kill -0 "$SPID" 2>/dev/null || break; sleep 0.2; done
  grep -qs '\\"Reason\\":\\"start\\"' "$D"/events/events-*.json 2>/dev/null || xc_die "the sensor did not start: $(head -n3 "$D/sensor.err")"
  sleep 6     # let the startup self-check finish: its two file events must not be part of the count
}
# stop waits (default 2 s) for the sensor to write what is still on its way, then ends it in
# the orderly way, so that the last loss report and the stop heartbeat are in the files.
stop() { sleep "${1:-2}"; kill -TERM "$SPID"; wait "$SPID" 2>/dev/null; SPID=""; }

# Run 1: nothing is changed but the load. One process does 100,000 file operations; the rate
# limit lets the burst through and then holds it at the rate, and reports what it held back.
log "run 1 of 4: rate limit"
start ratelimit
: > "$D/load.jsonl"       # created here, by this shell: the redirect below must not add a create to the load's own count
"$T/ye-acts" "$D/work" flood_files 50000 >> "$D/load.jsonl"
stop 3

# Runs 2 and 3: no rate limit (--rate 0) and a small ring (1 MiB, where the default is 8), so
# that the ring is what gives way.
for name in stalled noreserve; do
  log "run $([[ $name == stalled ]] && echo 2 || echo 3) of 4: stalled reader$([[ $name == noreserve ]] && echo ', no reserve')"
  extra=(); [[ $name == noreserve ]] && extra=(--reserve-pct 0)
  start "$name" --rate 0 --ring-mb 1 "${extra[@]}"
  # ye-kern is the daemon's first child and the only reader of the ring buffer. While it is
  # stopped the kernel programs go on writing records until the ring is full. File events may
  # use the ring only up to the reserve (25 % stays free by default), so the 100 programs run
  # afterwards still find room; with --reserve-pct 0 they do not.
  KPID=$(pgrep -P "$SPID" | head -n1)
  [[ -n $KPID ]] || xc_die "cannot find ye-kern"
  : > "$D/load.jsonl"
  kill -STOP "$KPID"                       # the reader stalls; the kernel programs keep producing
  "$T/ye-acts" "$D/work" flood_files 20000 >> "$D/load.jsonl"
  "$T/ye-acts" "$D/work" flood_exec 100 >> "$D/load.jsonl"
  kill -CONT "$KPID"
  stop 3
done

# The rate limit is per process. The same flood from many short-lived processes gets one burst
# each: the books must still balance, every process must still have its exit event, and the
# amplification is measured so that nobody has to guess it. Small limits keep the run small.
# Small limits (20 a second, burst 100) keep the numbers of this run small: 40 processes with
# 300 creations and 300 removals each.
log "run 4 of 4: a flood spread over 40 short-lived processes"
start swarm --rate 20 --burst 100
: > "$D/load.jsonl"
"$T/ye-acts" "$D/work" flood_swarm 40 300 >> "$D/load.jsonl"
stop 3

# The scorer reads the four run directories and decides the exit code.
python3 -I "$HERE/stress_score.py" "$T"
rc=$?
log "results: $T/stress-results.md"
exit $rc
