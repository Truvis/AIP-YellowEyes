#!/usr/bin/env bash
# telemetry/run.sh: the telemetry acceptance test. Does the sensor log every event type,
# once, with the right fields, on both outputs?
#
#   sudo ./telemetry/run.sh                       start the kit's reference sensor and test it
#   sudo env SENSOR_GLOB='/var/log/yelloweye/events-*.json' ./telemetry/run.sh
#                                                 test a sensor that is already running (yelloweye)
#
# It builds ye-acts, runs each act (file, process, network and kernel activity with known
# ground truth, all harmless), then score_telemetry.py compares. LAB VM ONLY: root, gcc,
# python3; liburing-dev for the io_uring acts. Everything lives under $XC_BASE/telemetry.
# Knobs: XC_BASE, SENSOR_GLOB, SENSOR_WAIT (seconds, default 3), SENSOR_BIN, SENSOR_ARGS,
#        ACTS="file_create net_tcp" (subset), KEEP=1 (keep the work directory),
#        SENSOR_USER=yelloweye  run the reference sensor as that (existing) unprivileged user
#                              with only CAP_BPF, CAP_PERFMON and CAP_AUDIT_READ, the way
#                              the systemd unit does.
# No -e on purpose: an act that fails is noted and the run goes on, because the scorer has to
# get its turn in every case. umask 077: nothing written here is readable by others. The
# sensor's output holds the command lines of the whole host, not only those of the test.
set -uo pipefail
umask 077
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=../lib/xcbase.sh
. "$HERE/../lib/xcbase.sh"
# The checks of lib/xcbase.sh: root, a kit that no other account can change, a private base
# directory, and a note if another sensor on this host will log the acts as well. T is this
# test's directory, made fresh for every run; W inside it is where the acts create their files.
[[ $(id -u) -eq 0 ]] || xc_die "run as root on a lab VM"
command -v gcc >/dev/null || xc_die "gcc is required"
xc_kit_check "$HERE/.."
xc_secure_base create
xc_warn_other_sensor
T=$(xc_fresh_dir "$XC_BASE/telemetry")
W=$T/work; mkdir -m 0700 "$W"
# KIT is the top directory of the kit. VALIDATOR and SENSOR_BIN can be set from outside, to
# score with another copy of the validator or to test another build of the sensor.
KIT=$(cd "$HERE/../.." && pwd)
VALIDATOR=${VALIDATOR:-$KIT/sentinel/tools/validate_events.py}
SENSOR_BIN=${SENSOR_BIN:-$KIT/sensor/bin/yelloweyed}
# SPID is the sensor this script started, RPID its syslog receiver, PUB the directory an
# unprivileged sensor writes to. All three are empty until used, and cleanup looks at them.
SPID=""; RPID=""; PUB=""
log() { printf 'telemetry: %s\n' "$*" >&2; }
# cleanup runs on every exit. It stops the sensor and the receiver, detaches the tmpfs the
# file_mount act may have left mounted under the work directory (mnt-*), and removes the work
# files unless KEEP is set. The results in T stay.
cleanup() {
  [[ -n $SPID ]] && kill -TERM "$SPID" 2>/dev/null && wait "$SPID" 2>/dev/null
  [[ -n $RPID ]] && kill -TERM "$RPID" 2>/dev/null && wait "$RPID" 2>/dev/null
  for m in "$W"/mnt-*; do [[ -d $m ]] && umount -l "$m" 2>/dev/null; done
  [[ -z ${KEEP:-} ]] && rm -rf "$W"
  [[ -n ${PUB:-} && -z ${KEEP:-} ]] && rm -rf "$PUB"
  return 0
}
trap cleanup EXIT
# A signal becomes an ordinary exit, so that the EXIT trap above does the cleaning up.
trap 'exit 130' INT TERM HUP

# ye-acts is built with the io_uring acts if liburing can be linked and without them
# otherwise. Built with -DNO_URING those acts print a "skip" expectation, which the scorer
# lists as SKIPPED, so a missing library shows up in the result and is not mistaken for a pass.
if ! gcc -O2 -Wall -pthread -o "$T/ye-acts" "$HERE/acts.c" -luring 2>"$T/build.err"; then
  log "liburing not usable; building without the io_uring acts"
  gcc -O2 -Wall -pthread -DNO_URING -o "$T/ye-acts" "$HERE/acts.c" || xc_die "cannot build ye-acts"
fi

# Two ways to run. With SENSOR_GLOB set, a sensor that is already running is scored from the
# files it writes; --external tells the scorer that the reference sensor's heartbeat fields
# may be missing. Without it the kit's reference sensor is started here and stopped at the end.
EXTERNAL=()
if [[ -n ${SENSOR_GLOB:-} ]]; then
  EXTERNAL=(--external)
  log "scoring the sensor that writes $SENSOR_GLOB"
else
  [[ -x $SENSOR_BIN ]] || xc_die "$SENSOR_BIN not found: run sensor/build.sh, or set SENSOR_GLOB to test another sensor"
  # AS is the command prefix that changes the account (empty: the sensor runs as root, as this
  # script does). O is the directory the sensor's files and the receiver's socket live in.
  AS=(); O=$T
  if [[ -n ${SENSOR_USER:-} ]]; then
    id "$SENSOR_USER" >/dev/null 2>&1 || xc_die "user $SENSOR_USER does not exist (useradd --system --shell /usr/sbin/nologin $SENSOR_USER)"
    command -v setpriv >/dev/null || xc_die "setpriv (util-linux) is required for SENSOR_USER"
    # $XC_BASE is closed to everyone but root, so the unprivileged sensor gets its own place:
    # a directory only root can change, holding an output directory only the sensor can write.
    PUB=$(mktemp -d /var/tmp/ye-telemetry.XXXXXX) || xc_die "mktemp failed"
    # 0711: the sensor's account can enter the directory and cannot list it. events/ belongs to
    # that account with 0750, the mode the unit gives /var/log/yelloweye (LogsDirectoryMode).
    chmod 0711 "$PUB"; mkdir -m 0750 "$PUB/events"; chown "$SENSOR_USER" "$PUB/events"
    O=$PUB
    # setpriv gives the process what the systemd unit gives it: the account's user and group id,
    # no supplementary groups, the three capabilities in the inheritable and the ambient set
    # (ambient capabilities are the ones a process that is not root keeps across an exec), a
    # bounding set of just those three, and no_new_privs.
    # shellcheck disable=SC2054  # the commas belong to setpriv's capability lists
    AS=(setpriv --reuid "$SENSOR_USER" --regid "$(id -g "$SENSOR_USER")" --clear-groups
        --inh-caps +bpf,+perfmon,+audit_read --ambient-caps +bpf,+perfmon,+audit_read --bounding-set -all,+bpf,+perfmon,+audit_read --no-new-privs)
    log "running the sensor as $SENSOR_USER with CAP_BPF, CAP_PERFMON and CAP_AUDIT_READ only"
  fi
  # The syslog receiver of this run: a datagram socket of its own, not the host's /dev/log, so
  # the host's syslog service sees nothing of the test. The loop waits up to 5 s for the socket.
  # An unprivileged sensor needs write permission on the socket to send to it.
  python3 -I "$HERE/syslog_recv.py" "$O/devlog" "$T/syslog.log" & RPID=$!
  for _ in $(seq 1 50); do [[ -S $O/devlog ]] && break; sleep 0.1; done
  [[ -n ${SENSOR_USER:-} ]] && chmod 0666 "$O/devlog"
  # Every event type, unfiltered: the acts are about what the sensor can see, and what a
  # configuration leaves out is the business of the daemon's own tests. SENSOR_CONFIG= (empty)
  # runs a sensor from before the configuration file.
  CONF=()
  if [[ -n ${SENSOR_CONFIG-default} ]]; then
    echo '{"profile": "verbose"}' > "$O/yelloweyed.json"; chmod 0644 "$O/yelloweyed.json"
    CONF=(--config "${SENSOR_CONFIG:-$O/yelloweyed.json}")
  fi
  # The sensor writes files and syslog at once, so that the scorer can compare the two outputs
  # event by event. A heartbeat every 5 s gives the run several of them. SENSOR_ARGS is split
  # into words on purpose (it is a list of options).
  # shellcheck disable=SC2086
  "${AS[@]}" "$SENSOR_BIN" --out-dir "$O/events" --syslog "unixgram:$O/devlog" --heartbeat 5s "${CONF[@]}" ${SENSOR_ARGS:-} 2>"$T/sensor.err" & SPID=$!
  SENSOR_GLOB="$O/events/events-*.json"
  # Wait up to 20 s for the start heartbeat. The sensor writes it when the kernel side reports
  # that the programs are attached and the snapshot of the processes already running is through,
  # so the acts begin against a sensor that is fully up. The pattern has backslashes because
  # AdditionalFields is JSON text inside a JSON string: its quotes are escaped in the file.
  # The loop ends early if the sensor has died; its first lines of stderr are then the message.
  for _ in $(seq 1 100); do grep -qs '\\"Reason\\":\\"start\\"' "$O"/events/events-*.json 2>/dev/null && break; kill -0 "$SPID" 2>/dev/null || break; sleep 0.2; done
  grep -qs '\\"Reason\\":\\"start\\"' "$O"/events/events-*.json 2>/dev/null || xc_die "the sensor did not start: $(head -n3 "$T/sensor.err")"
  sleep 1.5
fi

# RUN_START marks the beginning of the acts, to the second. The scorer looks for the acts'
# events from one second before it on, and runs the whole-run checks (contract, ReportId,
# counters) over everything the files hold. The sleep keeps the first act clear of that edge.
RUN_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
sleep 1
# Each act is one run of ye-acts. It does one thing to the system and prints, as JSON lines,
# what a correct sensor must have logged for it, or must not have. The lines of all acts
# collect in expect.jsonl. An act that exits with an error is reported and the next one runs.
for act in ${ACTS:-$("$T/ye-acts" --list)}; do
  "$T/ye-acts" "$W" "$act" >> "$T/expect.jsonl" 2>> "$T/acts.err" || log "act $act exited with an error (see $T/acts.err)"
done
# Time for the last events to reach the files. A sensor that writes in batches needs more: set
# SENSOR_WAIT.
sleep "${SENSOR_WAIT:-3}"
SYSLOG=()
# The reference sensor is stopped before the scoring, so that its stop heartbeat with the
# final counters is in the files. The receiver goes half a second later, when it has read what
# the sensor sent while stopping. An external sensor is left alone, and has no syslog capture.
if [[ -n $SPID ]]; then
  kill -TERM "$SPID"; wait "$SPID" 2>/dev/null; SPID=""
  sleep 0.5; kill -TERM "$RPID" 2>/dev/null; wait "$RPID" 2>/dev/null; RPID=""
  SYSLOG=(--syslog "$T/syslog.log")
fi
# The scorer's exit code is this script's. The two --secret values are the markers the
# proc_args act puts on a command line as a password and as the password part of a URL: they
# must not appear in any byte of the files, of syslog or of the sensor's own log.
python3 -I "$HERE/score_telemetry.py" --expect "$T/expect.jsonl" --events "$SENSOR_GLOB" --out "$T" --run-start "$RUN_START" \
  --validator "$VALIDATOR" --secret TelemetrySecret123 --secret TelemetrySecret456 --log "$T/sensor.err" "${SYSLOG[@]}" "${EXTERNAL[@]}"
rc=$?
log "results: $T/telemetry-results.md"
exit $rc
