#!/usr/bin/env bash
# telemetry/outage.sh: what does a misbehaving syslog receiver do to the sensor?
#
#   sudo ./telemetry/outage.sh
#
# The file output is the transport that must not lose events; syslog is the convenient one.
# So a syslog receiver that stalls, restarts, comes up late or never answers may cost syslog
# messages, and nothing else: the files stay complete, the heartbeat keeps its rhythm, the
# sensor starts without the receiver, and what syslog did not get is counted.
# UDP is the exception to the last point: a sender is not told what a UDP receiver missed, so
# the sensor's count is a lower bound there and the scenario records how far off it was.
# Each scenario runs the reference sensor with files and syslog against syslog_fault.py while
# a steady stream of programs runs, and outage_score.py checks those four things.
# LAB VM ONLY: root, gcc, python3. Everything lives under $XC_BASE/outage. KEEP=1 keeps work files.
# No -e on purpose: a scenario in which the sensor does not start is a result, not a reason to
# stop. umask 077: the sensor's output holds the command lines of the whole host.
set -uo pipefail
umask 077
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=../lib/xcbase.sh
. "$HERE/../lib/xcbase.sh"
[[ $(id -u) -eq 0 ]] || xc_die "run as root on a lab VM"
xc_kit_check "$HERE/.."
xc_secure_base create
xc_warn_other_sensor
T=$(xc_fresh_dir "$XC_BASE/outage")
KIT=$(cd "$HERE/../.." && pwd)
SENSOR_BIN=${SENSOR_BIN:-$KIT/sensor/bin/yelloweyed}
[[ -x $SENSOR_BIN ]] || xc_die "$SENSOR_BIN not found: run sensor/build.sh"
# ye-acts is only the load generator here (flood_exec), so the io_uring acts are left out.
gcc -O2 -Wall -pthread -DNO_URING -o "$T/ye-acts" "$HERE/acts.c" || xc_die "cannot build ye-acts"
# SPID is the sensor of the scenario in progress, RPID its receiver (empty for "none").
SPID=""; RPID=""
log() { printf 'outage: %s\n' "$*" >&2; }
cleanup() {
  [[ -n $SPID ]] && { kill -TERM "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null; }
  [[ -n $RPID ]] && { kill -TERM "$RPID" 2>/dev/null; wait "$RPID" 2>/dev/null; }
  [[ -z ${KEEP:-} ]] && rm -rf "$T"/*/work
  return 0
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

# scenario <name> <unixgram|tcp|udp|none> <mode> <a> <b> [sensor args...]
# One scenario: start the receiver in its fault mode, start the sensor against it, run a
# steady load, stop both. mode, a and b are syslog_fault.py's: what the receiver does wrong,
# and from when to when, in seconds after the file "go" appears. Left behind in the scenario's
# directory for outage_score.py: events/ (the sensor's files), received.log (what the receiver
# got), meta (whether and how fast the sensor started) and sensor.err.
scenario() {
  local name=$1 kind=$2 mode=$3 a=$4 b=$5; shift 5
  local D=$T/$name target t0 started=no
  mkdir -p "$D/work"
  log "$name"
  # The receiver, and the --syslog target that goes with it.
  case $kind in
    unixgram)
      python3 -I "$HERE/syslog_fault.py" unixgram "$D/devlog" "$D/received.log" "$D/go" "$mode" "$a" "$b" & RPID=$!
      # A "late" receiver has no socket yet, so there is nothing to wait for.
      [[ $mode == late ]] || for _ in $(seq 1 50); do [[ -S $D/devlog ]] && break; sleep 0.1; done
      target="unixgram:$D/devlog" ;;
    tcp|udp)
      python3 -I "$HERE/syslog_fault.py" "$kind" "$D/port" "$D/received.log" "$D/go" "$mode" "$a" "$b" & RPID=$!
      # The receiver binds a free loopback port and writes its number to the port file.
      for _ in $(seq 1 50); do [[ -s $D/port ]] && break; sleep 0.1; done
      target="$kind:127.0.0.1:$(cat "$D/port")" ;;
    none)
      : > "$D/received.log"
      target="tcp:192.0.2.1:514" ;;      # TEST-NET-1 (RFC 5737): nobody answers
  esac
  # The time from here to the start heartbeat is the first check: a sensor must not wait for its
  # syslog receiver. The scorer wants it under 8 s; the loop gives up after 15 s.
  t0=$(date +%s%N)
  "$SENSOR_BIN" --out-dir "$D/events" --heartbeat 1s --syslog "$target" "$@" 2>>"$D/sensor.err" & SPID=$!
  for _ in $(seq 1 75); do
    grep -qs '\\"Reason\\":\\"start\\"' "$D"/events/events-*.json && { started=yes; break; }
    kill -0 "$SPID" 2>/dev/null || break
    sleep 0.2
  done
  printf 'started=%s\nstart_ms=%s\n' "$started" "$(( ($(date +%s%N) - t0) / 1000000 ))" > "$D/meta"
  # "go" is time zero of the receiver's fault. The load is 65 rounds of 12 programs with 0.2 s
  # between rounds, which lasts longer than any fault window (the latest ends 9 s after go), so
  # there are events before, during and after the fault.
  if [[ $started == yes ]]; then
    sleep 1
    touch "$D/go"
    for _ in $(seq 1 65); do "$T/ye-acts" "$D/work" flood_exec 12 > /dev/null 2>&1; sleep 0.2; done
    sleep 1
    kill -TERM "$SPID"; wait "$SPID" 2>/dev/null
  else
    log "  the sensor did not start: $(head -n2 "$D/sensor.err" | tr '\n' ' ')"
    kill -KILL "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null
  fi
  SPID=""
  # The receiver is stopped after the sensor. On SIGTERM it first reads what is still queued.
  if [[ -n $RPID ]]; then sleep 0.5; kill -TERM "$RPID" 2>/dev/null; wait "$RPID" 2>/dev/null; RPID=""; fi
}

# The scenarios. Columns: name, transport, fault mode, a, b, and extra sensor options. A
# queue of 256 messages (--syslog-queue, default 4096) is small enough to overflow during a
# 6 s stall; the default queue is not. "none" points the sensor at an address nobody answers.
scenario ok            unixgram ok      0 0
scenario stall         unixgram stall   3 6
scenario stall-smallq  unixgram stall   3 6 --syslog-queue 256
scenario restart       unixgram restart 3 3
scenario late          unixgram late    4 0
scenario tcp-stall     tcp      stall   3 6 --syslog-queue 256
scenario tcp-restart   tcp      restart 3 3
scenario tcp-deaf      tcp      deaf    0 0
scenario tcp-blackhole none     ok      0 0
scenario udp-ok        udp      ok      0 0
scenario udp-restart   udp      restart 3 3

# The scorer reads every scenario directory and decides the exit code.
python3 -I "$HERE/outage_score.py" "$T"
rc=$?
log "results: $T/outage-results.md"
exit $rc
