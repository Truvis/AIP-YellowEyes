#!/usr/bin/env bash
# sensor-security/sensor-lifecycle.sh: does the sensor start, die and run for a while cleanly?
#
#   sudo ./sensor-security/sensor-lifecycle.sh
#
# Part 1, chaos: ROUNDS times (default 40) the sensor is started and, after a random 0 to 1.5
# seconds (so some rounds hit it while it is still loading), ended in a random way: TERM, INT,
# HUP or KILL to the daemon, TERM, HUP or KILL to ye-kern, a pause followed by TERM, or the two
# diagnostic signals (USR1, USR2) sent to both processes and then TERM. Programs run
# on the host the whole time. After every round: both processes are gone, no ye_ map is left in
# the kernel, every line written is one JSON object, ReportId has no hole, and an orderly end
# left its goodbye heartbeat.
# Part 2, soak: one sensor under mixed load for SOAK seconds (default 60). Open descriptors and
# memory of both processes are sampled; they must not grow, and the process cache must shrink
# again when the load stops.
# LAB VM ONLY: root, gcc, libbpf-dev, python3. Knobs: ROUNDS, SOAK, SEED (repeats a run), KEEP=1.
# No -e on purpose: a round in which something goes wrong is recorded and scored. It is not a
# reason to stop. umask 077: the work files hold the command lines of the whole host.
set -uo pipefail
# Under nohup every program starts with SIGHUP ignored, and until the sensor asks for it that signal means
# nothing to it: a round that ends with it would hang. A shell cannot take that back, so another program does.
if (( 16#$(awk '/^SigIgn/ {print $2}' /proc/self/status) & 1 )); then
  exec python3 -I -c 'import os, signal, sys; signal.signal(signal.SIGHUP, signal.SIG_DFL); os.execv(sys.argv[1], sys.argv[1:])' "$BASH" "$0" "$@"
fi
umask 077
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=../lib/xcbase.sh
. "$HERE/../lib/xcbase.sh"
[[ $(id -u) -eq 0 ]] || xc_die "run as root on a lab VM"
xc_kit_check "$HERE/.."
xc_secure_base create
# No other sensor may run: after every round the test counts the ye_ maps left in the kernel,
# and another sensor's maps would be counted with them.
xc_require_no_sensor
T=$(xc_fresh_dir "$XC_BASE/lifecycle")
KIT=$(cd "$HERE/../.." && pwd)
SENSOR_BIN=${SENSOR_BIN:-$(xc_sensor "$KIT")}
[[ -x $SENSOR_BIN ]] || xc_die "$SENSOR_BIN not found: run sensor/build.sh"
gcc -O2 -Wall -pthread -DNO_URING -o "$T/ye-acts" "$HERE/../telemetry/acts.c" || xc_die "cannot build ye-acts"
gcc -O2 -Wall -o "$T/maptamper" "$HERE/maptamper.c" -lbpf -lelf -lz || xc_die "cannot build maptamper (libbpf-dev?)"
# On a kernel that refuses a program the loader first looks for the one at fault, and a start takes
# about a second instead of a quarter: too long for rounds that end within 1.5 s.
xc_host_args "$SENSOR_BIN" "$T/host.json"
# RANDOM is seeded, so a run can be repeated: the same SEED gives the same ways of ending and
# the same delays, in the same order.
ROUNDS=${ROUNDS:-40}; SOAK=${SOAK:-60}; SEED=${SEED:-$(( $(date +%s) % 32768 ))}
RANDOM=$SEED
# SPID: the sensor of the round, or of the soak. LPID: the background load.
SPID=""; LPID=""
log() { printf 'lifecycle: %s\n' "$*" >&2; }
cleanup() {
  [[ -n $LPID ]] && { kill -TERM "$LPID" 2>/dev/null; wait "$LPID" 2>/dev/null; }
  [[ -n $SPID ]] && { kill -KILL "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null; }
  [[ -z ${KEEP:-} ]] && rm -rf "$T/work" "$T"/r*/events "$T"/verify/*/events
  return 0
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
mkdir -p "$T/work"
# load: something for the sensor to see while it is started and ended, without a pause: 25
# short programs, then the benign script (files, processes, loopback connections) in a
# directory of its own.
# gone <pid> <tenths>: wait until the process is gone; fails after that many tenths of a second.
# maps_left: the number of ye_ maps in the kernel. Without a process id maptamper goes through
# every map there is.
load() { while :; do "$T/ye-acts" "$T/work" flood_exec 25 > /dev/null 2>&1; bash "$HERE/../telemetry/benign.sh" "$T/work/b$RANDOM" > /dev/null 2>&1; done; }
gone() { local i; for i in $(seq 1 "$2"); do kill -0 "$1" 2>/dev/null || return 0; sleep 0.1; done; return 1; }
maps_left() { "$T/maptamper" write 2>&1 | grep -c '^ye_'; }

log "part 1: $ROUNDS rounds of starting and ending the sensor (SEED=$SEED)"
load & LPID=$!
# The nine ways to end a round. Five are orderly: the daemon gets a signal it handles (term,
# int, hup, a pause followed by term, the two diagnostic signals followed by term). The others
# take one of the two processes away with SIGKILL, or tell the loader to stop.
WAYS=(term int hup kill-daemon term-kern hup-kern kill-kern pause-term usr-term)
: > "$T/rounds.tsv"
for i in $(seq 1 "$ROUNDS"); do
  D=$T/r$i; mkdir -p "$D"
  way=${WAYS[$((RANDOM % ${#WAYS[@]}))]}
  ms=$((RANDOM % 1500))
  # The sensor is ended after a random 0 to 1.5 s. A round may end before ye-kern exists, or
  # before the start heartbeat is written. K is empty in the first case, and the ways that aim
  # at ye-kern then send SIGTERM to the daemon.
  "$SENSOR_BIN" ${HOST[@]+"${HOST[@]}"} --out-dir "$D/events" --heartbeat 1s 2>"$D/sensor.err" & SPID=$!
  sleep "$(printf '%d.%03d' $((ms / 1000)) $((ms % 1000)))"
  K=$(pgrep -P "$SPID" | head -n1)
  case $way in
    term) kill -TERM "$SPID" ;;
    int)  # A shell starts its background jobs with this signal ignored; it means nothing to the sensor before it asks for it.
          for _ in $(seq 1 1000); do
            ign=$(awk '/^SigIgn/ {print $2}' "/proc/$SPID/status" 2>/dev/null); (( 16#${ign:-0} & 2 )) || break; sleep 0.002
          done
          kill -INT "$SPID" ;;
    hup)  kill -HUP "$SPID" ;;
    kill-daemon) kill -KILL "$SPID" ;;
    term-kern) if [[ -n $K ]]; then kill -TERM "$K"; else kill -TERM "$SPID"; fi ;;
    hup-kern) if [[ -n $K ]]; then kill -HUP "$K"; else kill -TERM "$SPID"; fi ;;
    usr-term) kill -USR1 "$SPID" ${K:+"$K"} 2>/dev/null; kill -USR2 "$SPID" ${K:+"$K"} 2>/dev/null; sleep 0.2; kill -TERM "$SPID" ;;
    kill-kern) if [[ -n $K ]]; then kill -KILL "$K"; else kill -TERM "$SPID"; fi ;;
    pause-term) kill -STOP "$SPID"; sleep 0.3; kill -CONT "$SPID"; kill -TERM "$SPID" ;;
  esac
  # After the signal: the daemon has to be gone within 10 s (if not, it is killed and the round
  # is marked), its exit code is taken, ye-kern has to be gone within 5 s more, and no ye_ map
  # may be left.
  exited=yes; gone "$SPID" 100 || { exited=no; kill -KILL "$SPID" 2>/dev/null; }
  { wait "$SPID"; code=$?; } 2>/dev/null       # the braces also swallow the shell's own "Killed" notice
  SPID=""
  kern=yes
  if [[ -n $K ]]; then gone "$K" 50 || { kern=no; kill -KILL "$K" 2>/dev/null; }; fi
  left=$(maps_left)
  [[ $left -eq 0 ]] || { sleep 1; left=$(maps_left); }      # the kernel frees maps a moment after the last holder dies
  # One line per round for the scorer: number, way, delay in ms, whether the daemon ended by
  # itself, whether ye-kern did, maps left, the exit code, and ye-kern's pid or "none".
  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$i" "$way" "$ms" "$exited" "$kern" "$left" "$code" "${K:-none}" >> "$T/rounds.tsv"
done
kill -TERM "$LPID" 2>/dev/null; wait "$LPID" 2>/dev/null; LPID=""

log "part 2: one sensor under load for $SOAK seconds"
# One sensor with a heartbeat every 5 s. The heartbeats carry CacheSize, which the scorer
# follows through the load and after it.
D=$T/soak; mkdir -p "$D"
"$SENSOR_BIN" ${HOST[@]+"${HOST[@]}"} --out-dir "$D/events" --heartbeat 5s 2>"$D/sensor.err" & SPID=$!
sleep 3
K=$(pgrep -P "$SPID" | head -n1)
# sample <label>: one line with the time, the number of open descriptors and the resident
# memory (VmRSS, in kB) of the daemon and of ye-kern.
sample() { printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$(date +%s)" "$(ls "/proc/$SPID/fd" | wc -l)" "$(awk '/^VmRSS/ {print $2}' "/proc/$SPID/status")" \
  "$(ls "/proc/$K/fd" | wc -l)" "$(awk '/^VmRSS/ {print $2}' "/proc/$K/status")" >> "$D/samples.tsv"; }
: > "$D/samples.tsv"
load & LPID=$!
# A sample every 3 s under load for SOAK seconds, then seven more without load, 5 s apart.
end=$(( $(date +%s) + SOAK ))
while [[ $(date +%s) -lt $end ]]; do sample load; sleep 3; done
kill -TERM "$LPID" 2>/dev/null; wait "$LPID" 2>/dev/null; LPID=""
for _ in 1 2 3 4 5 6 7; do sleep 5; sample idle; done        # past the cache's grace period for exited processes
kill -TERM "$SPID"; wait "$SPID" 2>/dev/null; SPID=""

log "part 3: ten stops under --verify-entry, with calls that are checked all the time"
# One process makes and removes a file without a pause. A call that the sensor sees the end of and not the
# beginning is reported as faked, so the program at the beginning has to outlive the other at the stop.
mkdir -p "$T/work/calls"
python3 -I -c 'import os, sys
while True:
    os.close(os.open(sys.argv[1], os.O_CREAT | os.O_WRONLY)); os.unlink(sys.argv[1])' "$T/work/calls/x" & LPID=$!
for i in $(seq 1 10); do
  D=$T/verify/$i; mkdir -p "$D"
  "$SENSOR_BIN" ${HOST[@]+"${HOST[@]}"} --verify-entry --rate 0 --no-snapshot --out-dir "$D/events" 2>"$D/sensor.err" & SPID=$!
  sleep 1.3; kill -TERM "$SPID"; wait "$SPID" 2>/dev/null; SPID=""
done
kill -TERM "$LPID" 2>/dev/null; wait "$LPID" 2>/dev/null; LPID=""

# The scorer reads rounds.tsv, the events of every round and the samples, and decides the exit
# code.
python3 -I "$HERE/lifecycle_score.py" "$T" "$ROUNDS" "$SEED"
rc=$?
log "results: $T/lifecycle-results.md"
exit $rc
