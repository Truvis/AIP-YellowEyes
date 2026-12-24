#!/usr/bin/env bash
# sensor-security/sensor-diagnostics.sh: when the sensor cannot do what it was asked, does it
# say why in a way a person can act on, does it say exactly what is missing, and does it stay
# alive when its own log cannot be written?
#
#   sudo ./sensor-security/sensor-diagnostics.sh
#
#   1 start failures  each cause has its own exit code and a message that names it: no
#                     privilege (10), one capability of two (10), no BTF (11), --strict with a
#                     program or the snapshot forced out (12), too few file descriptors,
#                     unknown flags and modules, a missing or unsafe loader, an unusable
#                     output directory
#   2 degraded        a program that cannot load (forced with --test-fail): the sensor starts
#                     without it and says so on stderr and in every heartbeat, down to the
#                     event types that cannot arrive
#   3 log channel     stderr closed (EPIPE) and stderr full (never read): events and
#                     heartbeats continue and the stop is orderly
#   4 signals         USR1 prints the state, USR2 switches debug logging; sent to both
#                     processes, as systemd does, neither ends ye-kern; HUP to ye-kern is an
#                     orderly stop. Nothing a process did reaches the log on the way.
#                     ye-kern is born with the two signals ignored
#   5 doctor          as root with its live test, on a degraded sensor, without privilege,
#                     without BTF, with a low descriptor limit
#   6 loader checks   ye-kern --check, and --check-btf against this kernel's own BTF, against a
#                     copy that lacks a field the programs read, and against copies in which a
#                     tracepoint passes its arguments in another order
#   7 unpacked kit    both programs belong to another account, as after "tar -x" by a user and
#                     "sudo": the doctor and the sensor run and say whose files they are. The
#                     same account's ye-kern in another directory, or next to root's
#                     yelloweyed, is refused
#   8 PID namespace   the sensor in a PID namespace of its own, as in a container started without
#                     the host's: the doctor and the self-check must go by the kernel's number
#                     for a process, and nothing may be looked up in a /proc that numbers
#                     other processes. Staged with a process of the host and one in the
#                     namespace that share a number
#   9 call filters    the newer system calls answered with an error, as by the system-call filter
#                     of an older systemd or container runtime (nosys.c): EPERM is the answer a
#                     C library does not fall back on, ENOSYS the one the unit gives
#
# A row is SKIPPED when this host cannot stage the situation (the reason is in the row).
# LAB VM ONLY: root, python3, util-linux (setpriv, unshare). Everything lives under
# $XC_BASE/diag, plus one directory under /var/tmp for the runs without privilege. KEEP=1
# keeps that one.
# No -e on purpose: every check prints a row and the script goes on. A start that fails is
# what most of these checks want to see. umask 077: the work files stay private.
set -uo pipefail
umask 077
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=../lib/xcbase.sh
. "$HERE/../lib/xcbase.sh"
[[ $(id -u) -eq 0 ]] || xc_die "run as root on a lab VM"
xc_kit_check "$HERE/.."
xc_secure_base create
# No other sensor may run: the checks decide by process name whether a sensor was left behind.
xc_require_no_sensor
T=$(xc_fresh_dir "$XC_BASE/diag")
KIT=$(cd "$HERE/../.." && pwd)
# BIN and KERN: the two programs under test, yelloweyed and the ye-kern next to it.
BIN=${SENSOR_BIN:-$KIT/sensor/bin/yelloweyed}
KERN=$(dirname "$BIN")/ye-kern
[[ -x $BIN && -x $KERN ]] || xc_die "$BIN or ye-kern not found: run sensor/build.sh"
{ command -v setpriv && command -v unshare; } >/dev/null || xc_die "setpriv and unshare (util-linux) are required"
# FAILS and SKIPS count rows. SPID is the sensor a check has running. PUB is the directory for
# the runs without privilege; it is made further down.
FAILS=0; SKIPS=0; SPID=""; PUB=""
# HOST: options for the sensor, KHOST: the same for ye-kern by itself. Empty on most kernels.
xc_host_args "$BIN" "$T/host.json"
KHOST=(); [[ ${#HOST[@]} -gt 0 ]] && KHOST=(--kinds $((~(1 << 24 | 1 << 25) & 0x7fffffffffffffff)))   # YE_K_UDP and YE_K_DNS
log() { printf 'diagnostics: %s\n' "$*" >&2; }
cleanup() {
  [[ -n $SPID ]] && { kill -KILL "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null; }
  # Only what this test put there, by name: the directory is under /var/tmp and one of its
  # subdirectories belongs to another account.
  if [[ -n $PUB && -z ${KEEP:-} ]]; then
    rm -f -- "$PUB"/ev/events-*.json
    rmdir -- "$PUB/ev" "$PUB" 2>/dev/null || log "left in place, not empty: $PUB"
  fi
  return 0
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
# row <PASS|FAIL|SKIPPED> <check> <detail>: one line of the result table. A vertical bar in
# the detail would break the table and is replaced by a slash.
row() {
  local s=$1; shift
  printf '| %s | %s | %s |\n' "$1" "$s" "${2//|//}"
  [[ $s == FAIL ]] && FAILS=$((FAILS + 1)); [[ $s == SKIPPED ]] && SKIPS=$((SKIPS + 1)); return 0
}
# first <file>: its first line, cut to 170 characters, for the detail column.
first() { head -n 1 "$1" 2>/dev/null | cut -c1-170; }
# beat <dir> <key>: a field of the last heartbeat's AdditionalFields ("" if there is none)
beat() {
  python3 -I -c '
import glob, json, sys
last = None
for f in sorted(glob.glob(sys.argv[1] + "/events-*.json")):
    for line in open(f, encoding="utf-8"):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if e.get("ActionType") == "SensorHeartbeat":
            last = json.loads(e["AdditionalFields"])
print("" if last is None else last.get(sys.argv[2], ""))' "$1" "$2" 2>/dev/null
}
# rhythm <dir>: "<events> <heartbeats> <longest pause> <last reason> <ids ok>"
rhythm() {
  python3 -I -c '
import datetime, glob, json, sys
ev = [json.loads(line) for f in sorted(glob.glob(sys.argv[1] + "/events-*.json")) for line in open(f, encoding="utf-8")]
hb = [e for e in ev if e["ActionType"] == "SensorHeartbeat"]
ts = [datetime.datetime.fromisoformat(e["TimeGenerated"].replace("Z", "+00:00")) for e in hb]
gap = max(((b - a).total_seconds() for a, b in zip(ts, ts[1:])), default=99.0)
last = json.loads(hb[-1]["AdditionalFields"])["Reason"] if hb else "none"
print(len(ev), len(hb), f"{gap:.1f}", last, [e["ReportId"] for e in ev] == list(range(1, len(ev) + 1)))' "$1" 2>/dev/null
}
# started <events dir>: wait up to 20 s for the start heartbeat of the sensor in SPID; fails
# at once if that process is gone.
# no_sensor_left: within 3 s neither a yelloweyed nor a ye-kern is running any more.
started() { for _ in $(seq 1 100); do grep -qs '\\"Reason\\":\\"start\\"' "$1"/events-*.json 2>/dev/null && return 0; kill -0 "$SPID" 2>/dev/null || return 1; sleep 0.2; done; return 1; }
no_sensor_left() { for _ in $(seq 1 30); do [[ -z $(xc_other_sensor) ]] && return 0; sleep 0.1; done; return 1; }
# seen <file> <regex> [tenths of a second]: wait until the file has a matching line
seen() { for _ in $(seq 1 "${3:-60}"); do grep -Eqs -- "$2" "$1" && return 0; sleep 0.1; done; return 1; }
# stop_sensor: SIGTERM to the sensor in SPID. Returns the sensor's exit code.
stop_sensor() { kill -TERM "$SPID" 2>/dev/null; wait "$SPID"; local rc=$?; SPID=""; return "$rc"; }

# fails <name> <exit code> <regex stderr must match> <command...>: a start that must fail fast,
# with that code and a message that names the cause, and leave nothing behind.
N=0
fails() {
  local name=$1 want=$2 re=$3; shift 3
  N=$((N + 1)); local err=$T/fail$N.err rc
  timeout 30 "$@" > /dev/null 2> "$err"; rc=$?
  local ok=PASS
  [[ $rc -eq $want ]] && grep -Eq -- "$re" "$err" && no_sensor_left || ok=FAIL
  row "$ok" "$name" "exit $rc (want $want); says: $(first "$err")"
}
# How the starts without privilege are staged. NOBODY: user and group 65534, no capability.
# ONECAP: the same with CAP_BPF and without CAP_PERFMON.
NOBODY=(setpriv --reuid 65534 --regid 65534 --clear-groups)
# shellcheck disable=SC2054  # the commas belong to setpriv's capability lists
ONECAP=(setpriv --reuid 65534 --regid 65534 --clear-groups --inh-caps +bpf --ambient-caps +bpf --bounding-set -all,+bpf)
mkdir -m 0755 "$T/empty"
# A kernel without BTF, staged: in a mount namespace of its own, an empty directory over /sys/kernel/btf.
# shellcheck disable=SC2016  # the inner shell expands these
NOBTF=(unshare -m bash -c 'mount --bind "$1" /sys/kernel/btf || exit 97; shift; exec "$@"' _ "$T/empty")
# $XC_BASE is closed to everyone but root: the runs without privilege get a directory only
# root can change, holding an output directory only they can write.
PUB=$(mktemp -d /var/tmp/ye-diag.XXXXXX) || xc_die "mktemp failed"
chmod 0711 "$PUB"; mkdir -m 0750 "$PUB/ev"; chown 65534 "$PUB/ev"
# What this host can stage.
# Each CAN_ variable is empty if the situation can be staged on this host. Otherwise it holds
# the reason, which becomes the detail of a SKIPPED row. The trials are harmless commands
# (test, true) under the same wrapper the check will use.
CAN_UNPRIV=""; "${NOBODY[@]}" test -x "$BIN" 2>/dev/null || CAN_UNPRIV="uid 65534 cannot reach $BIN (put the kit where other accounts may read it, not under /root)"
CAN_ONECAP=$CAN_UNPRIV; [[ -z $CAN_ONECAP ]] && { "${ONECAP[@]}" true 2>/dev/null || CAN_ONECAP="this setpriv cannot grant CAP_BPF alone"; }
CAN_NOBTF=""; "${NOBTF[@]}" true 2>/dev/null || CAN_NOBTF="cannot hide /sys/kernel/btf in a private mount namespace here"
# TMPD: where the doctor makes the private directory of its live test. Part 5 looks there for
# leftovers.
TMPD=${TMPDIR:-/tmp}

echo "# Sensor diagnostics"
echo
echo "$("$BIN" --version 2>/dev/null | head -n1) on Linux $(uname -r)"
echo
echo "| Check | Result | Detail |"
echo "|---|---|---|"

# Every way a start can fail has to end fast, with the exit code that belongs to the cause and
# a first line on stderr that names it. 10 to 13 and 64 are the codes after which the unit
# does not start the sensor again (RestartPreventExitStatus): causes a restart cannot mend.
# The other failures here exit with 1.
log "1 start failures"
if [[ -z $CAN_UNPRIV ]]; then
  fails "no privilege: exit 10, names both capabilities" 10 'no CAP_BPF and no CAP_PERFMON' "${NOBODY[@]}" "$BIN" --out-dir "$PUB/ev"
  row "$([[ $(beat "$PUB/ev" Reason) == kern_exit && $(beat "$PUB/ev" KernExitCode) == 10 && $(beat "$PUB/ev" KernError) == *"this process has no CAP_BPF and no CAP_PERFMON"* ]] && echo PASS || echo FAIL)" \
    "and the loader's own reason, with what is missing, is in the events file, where a fleet query can see it" "last heartbeat: Reason $(beat "$PUB/ev" Reason), KernExitCode $(beat "$PUB/ev" KernExitCode), KernError '$(beat "$PUB/ev" KernError | cut -c1-110)'"
  fails "output directory the account may not create: says so" 1 'may not create or open it' "${NOBODY[@]}" "$BIN" --out-dir "$T/ev-denied"
else
  row SKIPPED "no privilege: exit 10, names both capabilities" "$CAN_UNPRIV"
fi
if [[ -z $CAN_ONECAP ]]; then
  fails "CAP_BPF without CAP_PERFMON: exit 10, names the missing one" 10 'has no CAP_PERFMON' "${ONECAP[@]}" "$BIN" --out-dir "$PUB/ev"
else
  row SKIPPED "CAP_BPF without CAP_PERFMON: exit 10, names the missing one" "$CAN_ONECAP"
fi
if [[ -z $CAN_NOBTF ]]; then
  fails "no kernel BTF: exit 11, names CONFIG_DEBUG_INFO_BTF" 11 'CONFIG_DEBUG_INFO_BTF' "${NOBTF[@]}" "$BIN" --out-dir "$T/ev-nobtf"
else
  row SKIPPED "no kernel BTF: exit 11, names CONFIG_DEBUG_INFO_BTF" "$CAN_NOBTF"
fi
# --strict turns a gap into a failed start. A program, and then both snapshot programs, are
# forced out with --test-fail.
fails "--strict and a program that cannot load: exit 12" 12 'strict.*cannot run on this kernel' "$BIN" --out-dir "$T/ev-strict" --strict --kern-args --test-fail=ye_tcp_state
fails "--strict and no startup snapshot: exit 12" 12 'strict: the startup snapshot cannot run' "$BIN" "${HOST[@]}" --out-dir "$T/ev-strict2" --strict --kern-args --test-fail=ye_snap,ye_snap_lite
# Too few file descriptors: 12 make the daemon run out, 20 the loader. Each has to say that
# descriptors ran out and how many it needs.
fails "12 file descriptors (the daemon runs out): says so and how many it needs" 1 'out of file descriptors.*needs about' bash -c 'ulimit -n 12; exec "$@"' _ "$BIN" --out-dir "$T/ev-fd12"
fails "20 file descriptors (the loader runs out): says so and how many it needs" 1 'out of file descriptors.*needs about' bash -c 'ulimit -n 20; exec "$@"' _ "$BIN" --out-dir "$T/ev-fd20"
# Mistakes in the arguments: exit code 64.
fails "unknown module: named, exit 64 (a mistake in the arguments: not worth a restart)" 64 'unknown module "bogus"' "$BIN" --out-dir "$T/ev-mod" --modules process,bogus
fails "unknown log level: named, exit 64" 64 'log-level must be one of' "$BIN" --out-dir "$T/ev-lvl" --log-level loud
fails "an option that does not exist: exit 64 as well, not the 2 that Go's flag package would exit with" 64 'flag provided but not defined' "$BIN" --out-dir "$T/ev-flag" --no-such-option
# A crash is another matter. A Go program that panics, or that is aborted with SIGABRT as
# systemd's watchdog does, exits with 2: the unit must start the sensor again then, so 2 must
# not be among the exit codes it does not retry (it was, in kit v6).
D=$T/ev-crash
"$BIN" --out-dir "$D" --heartbeat 1s 2> "$T/crash.err" & SPID=$!
if started "$D"; then
  kill -ABRT "$SPID"; wait "$SPID"; rc=$?; SPID=""
  for _ in $(seq 1 30); do [[ -z $(xc_other_sensor) ]] && break; sleep 0.1; done
  never=$(sed -n 's/^RestartPreventExitStatus=//p' "$KIT/sensor/yelloweyed.service")
  row "$([[ $rc -eq 2 && -n $never && ! " $never " == *" $rc "* && " $never " == *" 64 "* && -z $(xc_other_sensor) ]] && grep -q 'SIGABRT' "$T/crash.err" && echo PASS || echo FAIL)" \
    "the daemon is aborted (SIGABRT, as the watchdog does it; a panic ends the same way): it exits with 2, the loader goes with it, and the unit does not list 2 among the codes it will not restart" \
    "exit $rc; the unit does not restart after: $never; sensors left: '$(xc_other_sensor)'"
else
  row FAIL "the daemon is aborted: exit 2, and the unit restarts after 2" "the sensor did not start: $(first "$T/crash.err")"
  [[ -n $SPID ]] && { kill -KILL "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null; }; SPID=""
fi
# The loader has to be where the daemon expects it and must not be writable by group or
# others. The output directory has to be one the sensor can create, not open to others, and
# on a filesystem that can be written. Each refusal names its cause.
fails "loader missing: says where it belongs" 1 'ye-kern belongs next to yelloweyed' "$BIN" --out-dir "$T/ev-nokern" --kern "$T/nonexistent/ye-kern"
install -m 0777 "$KERN" "$T/ye-kern-open"
fails "loader writable by others: refused" 1 'writable by group or others' "$BIN" --out-dir "$T/ev-openkern" --kern "$T/ye-kern-open"
fails "output directory without a parent: says so" 1 'parent directory does not exist' "$BIN" --out-dir "$T/no/such/parent/ev"
mkdir -m 0777 "$T/ev-shared"
fails "output directory writable by others: refused" 1 'writable by group or others' "$BIN" --out-dir "$T/ev-shared"
# A filesystem that cannot be written, staged: a read-only tmpfs in a mount namespace of its own.
mkdir -m 0755 "$T/rofs"
# shellcheck disable=SC2016  # the inner shell expands these
ROFS=(unshare -m bash -c 'mount -t tmpfs -o ro none "$1" || exit 97; shift; exec "$@"' _ "$T/rofs")
if "${ROFS[@]}" true 2>/dev/null; then
  fails "output directory on a read-only filesystem: says so" 1 'filesystem is read-only' "${ROFS[@]}" "$BIN" --out-dir "$T/rofs/ev"
else
  row SKIPPED "output directory on a read-only filesystem: says so" "cannot mount a read-only tmpfs in a private mount namespace here"
fi

# degraded starts the sensor with programs forced out, lets it write a heartbeat, stops it and
# evaluates a Python expression over the last heartbeat: h is its AdditionalFields, and S(key)
# is a comma-separated member of it as a set. The row passes if the exit code is 0, the
# expression is true and stderr matches the regular expression.
log "2 degraded"
# degraded <name> <programs to leave out> <python expression over the last heartbeat h> <regex for stderr>
degraded() {
  local name=$1 out=$2 expr=$3 re=$4 d rc
  N=$((N + 1)); d=$T/ev-degraded$N
  "$BIN" "${HOST[@]}" --out-dir "$d" --heartbeat 1s --kern-args "--test-fail=$out" 2> "$T/degraded$N.err" & SPID=$!
  if ! started "$d"; then
    row FAIL "$name" "the sensor did not start: $(first "$T/degraded$N.err")"; cleanup; SPID=""; return
  fi
  sleep 1.3; stop_sensor; rc=$?
  local said
  said=$(python3 -I -c '
import glob, json, sys
h = None
for f in sorted(glob.glob(sys.argv[1] + "/events-*.json")):
    for line in open(f, encoding="utf-8"):
        e = json.loads(line)
        if e["ActionType"] == "SensorHeartbeat":
            h = json.loads(e["AdditionalFields"])
keys = ("Modules", "ModulesMissing", "ProgramsMissing", "ActionsMissing", "Snapshot")
print("OK" if h and eval(sys.argv[2], {"h": h, "S": lambda k: set(filter(None, h.get(k, "").split(",")))}) else "NO", {k: h.get(k) for k in keys} if h else None)' "$d" "$expr" 2>&1)
  row "$([[ $rc -eq 0 && $said == OK* ]] && grep -Eq -- "$re" "$T/degraded$N.err" && echo PASS || echo FAIL)" "$name" \
    "exit $rc; last heartbeat ${said#* }; stderr: $(grep -m1 -E -- "$re" "$T/degraded$N.err" | cut -c1-140)"
}
# Five cases: each of the three programs the sensor can do without, then the snapshot
# programs. What has to be reported as missing follows from what each program is for.
FILES='{"FileCreated", "FileDeleted", "FileRenamed", "FileModeChanged"}'
degraded "the syscall program cannot load: runs without it; heartbeat and stderr name the file module and its event types" ye_sys_exit \
  "h['ProgramsMissing'] == 'ye_sys_exit' and 'file' in S('ModulesMissing') and 'process' in S('Modules') and 'network' in S('Modules') and $FILES <= S('ActionsMissing') and 'InboundConnectionAccepted' in S('ActionsMissing') and 'ConnectionSuccess' not in S('ActionsMissing')" \
  'yelloweyed: DEGRADED: programs not running: ye_sys_exit'
degraded "the socket program cannot load: the network module still reports accepted connections, and says which event types are gone" ye_tcp_state \
  "h['ProgramsMissing'] == 'ye_tcp_state' and h['ModulesMissing'] == '' and S('ActionsMissing') == {'ConnectionSuccess', 'ConnectionFailed', 'ListeningConnectionCreated'}" \
  'Event types that cannot arrive: ConnectionSuccess,ConnectionFailed,ListeningConnectionCreated'
degraded "the module-load program cannot load: KernelModuleLoaded is reported as missing, the kernel module still runs" ye_kmod \
  "h['ProgramsMissing'] == 'ye_kmod' and h['ModulesMissing'] == '' and S('ActionsMissing') == {'KernelModuleLoaded'}" \
  'ye-kern: ye_kmod is not running'
degraded "the full snapshot cannot load: the short one takes over, nothing is missing" ye_snap \
  "h['Snapshot'] == 'lite' and h['ProgramsMissing'] == '' and h['ModulesMissing'] == '' and h['ActionsMissing'] == ''" \
  'yelloweyed: started: .* snapshot lite, output to files in '
degraded "no startup snapshot at all: heartbeat and stderr say so" ye_snap,ye_snap_lite \
  "h['Snapshot'] == 'unavailable' and h['ProgramsMissing'] == '' and h['ModulesMissing'] == ''" \
  'yelloweyed: DEGRADED: no startup snapshot'

# stderr_fault.py runs the sensor with a stderr that fails (closed) or blocks (stalled), with
# debug logging on, and makes it talk by sending SIGUSR1 four times a second. The sensor has
# to go on writing events and heartbeats (no pause above 2.5 s), stop in order and exit with 0.
log "3 log channel"
for mode in closed stalled; do
  D=$T/ev-stderr-$mode
  res=$(python3 -I "$HERE/stderr_fault.py" "$mode" 5 -- "$BIN" --out-dir "$D" --heartbeat 1s --debug)
  read -r n beats gap last ids <<<"$(rhythm "$D")"
  ok=PASS
  [[ $res == "alive_before_stop=True exit=0" && ${beats:-0} -ge 5 && $last == stop && $ids == True ]] && awk -v g="${gap:-99}" 'BEGIN{exit !(g <= 2.5)}' || ok=FAIL
  what="stderr closed (EPIPE): the sensor keeps running and stops in order"
  [[ $mode == stalled ]] && what="stderr full and never read: the sensor keeps running and stops in order"
  row "$ok" "$what" "$res; ${n:-0} events, ${beats:-0} heartbeats, longest pause ${gap:-?} s, last heartbeat '${last:-none}', ReportId without a hole: ${ids:-?}"
done
no_sensor_left || row FAIL "nothing left running after the log channel tests" "$(xc_other_sensor)"

# MARK is a text that appears in a command line and in a file name while debug logging is on.
# It has to be in the events, and must not be in a single line of the log.
log "4 signals"
D=$T/ev-signals; E=$T/signals.err; MARK="DiagMarker$$x$RANDOM"
"$BIN" --out-dir "$D" --heartbeat 1s 2> "$E" & SPID=$!
if started "$D"; then
  # KPID: the loader, the daemon's child of that name.
  KPID=$(pgrep -P "$SPID" -x ye-kern | head -n1)
  kill -USR1 "$SPID"
  row "$(seen "$E" 'state: loader \{' && grep -q 'state: version' "$E" && grep -q 'state: output files in .*writing events-' "$E" && echo PASS || echo FAIL)" \
    "USR1 prints the state" "$(grep -c 'state:' "$E") lines; first: $(grep -m1 'state:' "$E" | cut -c1-120)"
  kill -USR2 "$SPID"; seen "$E" 'log level is now debug'
  # While debug logging is on: a command line and a file name carrying a marker.
  sh -c ": $MARK"; : > "$T/$MARK.txt"; rm -f "$T/$MARK.txt"
  seen "$E" 'debug: heartbeat' 40; d1=$(grep -c 'debug: heartbeat' "$E")
  kill -USR1 "$SPID"; sleep 1.3
  kill -USR2 "$SPID"; seen "$E" 'log level is now info'
  row "$([[ $(grep -c 'log level is now debug' "$E") -eq 1 && $(grep -c 'log level is now info' "$E") -eq 1 && $d1 -ge 1 ]] && echo PASS || echo FAIL)" \
    "USR2 switches debug logging on and off without a restart" "debug on: $(grep -c 'log level is now debug' "$E"), heartbeat lines at debug: $d1, back to info: $(grep -c 'log level is now info' "$E")"
  # Both signals to both processes, as systemctl kill sends them. One more USR2 to the daemon
  # alone puts its log level back to info.
  kill -USR1 "$SPID" "$KPID" 2>/dev/null; kill -USR2 "$SPID" "$KPID" 2>/dev/null; sleep 0.3; kill -USR2 "$SPID" 2>/dev/null; sleep 1.2
  row "$(kill -0 "$KPID" 2>/dev/null && kill -0 "$SPID" 2>/dev/null && echo PASS || echo FAIL)" \
    "USR1 and USR2 sent to both processes (as 'systemctl kill' does): ye-kern is not ended by them" "ye-kern pid ${KPID:-?} alive: $(kill -0 "$KPID" 2>/dev/null && echo yes || echo no)"
  kill -HUP "$KPID" 2>/dev/null; wait "$SPID"; rc=$?; SPID=""
  row "$([[ $rc -eq 0 && $(beat "$D" Reason) == stop ]] && echo PASS || echo FAIL)" "HUP to ye-kern is an orderly stop of the sensor" "exit $rc, last heartbeat Reason '$(beat "$D" Reason)'"
  inev=$(cat "$D"/events-*.json 2>/dev/null | grep -c -- "$MARK"); inlog=$(grep -c -- "$MARK" "$E")
  row "$([[ $inev -ge 2 && $inlog -eq 0 ]] && echo PASS || echo FAIL)" "what processes did is in the events and never in the log, debug level and state dumps included" \
    "marker in $inev event(s), in $inlog of $(wc -l < "$E") log line(s)"
else
  row FAIL "signals" "the sensor did not start: $(first "$E")"; cleanup; SPID=""
fi
# What ye-kern inherits: a stand-in loader that only reports which signals are ignored at its start.
# The stand-in prints the SigIgn line of its own /proc status on stderr, which the daemon
# passes on to its log, and exits. Bit 9 of that mask (0x200) is SIGUSR1, signal 10; bit 11
# (0x800) is SIGUSR2, signal 12.
printf '#!/bin/sh\ngrep SigIgn /proc/self/status >&2\nexit 1\n' > "$T/fake-kern"; chmod 0755 "$T/fake-kern"
"$BIN" --out-dir "$T/ev-fake" --debug --kern "$T/fake-kern" > /dev/null 2> "$T/fake.err"
mask=$(grep -o 'SigIgn:[[:space:]]*[0-9a-f]*' "$T/fake.err" | awk '{print $2}' | head -n1)
row "$([[ -n $mask ]] && (( (16#$mask & 16#a00) == 16#a00 )) && echo PASS || echo FAIL)" \
  "ye-kern is started with USR1 and USR2 already ignored: there is no moment in which one could end it" "signals ignored at its start: 0x${mask:-?} (USR1 is 0x200, USR2 is 0x800)"

# Three requests for the state, each just under three seconds after the last. The watcher that
# reports a loop which did not answer wakes up three seconds after its own request: it must
# not take the next request for its own, call a loader silent that is not, and swallow the dump.
D=$T/ev-dumps
"$BIN" --out-dir "$D" --heartbeat 1s 2> "$T/dumps.err" & SPID=$!
if started "$D"; then
  kill -USR1 "$SPID"; sleep 2.9; kill -USR1 "$SPID"; sleep 2.9; kill -USR1 "$SPID"; sleep 3.6
  stop_sensor; rc=$?
  row "$([[ $rc -eq 0 && $(grep -c 'state: version ' "$T/dumps.err") -eq 3 ]] && ! grep -q 'has not handled a statistics frame' "$T/dumps.err" && echo PASS || echo FAIL)" \
    "three requests for the state, 2.9 s apart: three dumps, and no word about a loader that is silent" "exit $rc; dumps: $(grep -c 'state: version ' "$T/dumps.err"); 'has not handled a statistics frame': $(grep -c 'has not handled a statistics frame' "$T/dumps.err")"
else
  row FAIL "three requests for the state, 2.9 s apart" "the sensor did not start: $(first "$T/dumps.err")"
  [[ -n $SPID ]] && { kill -KILL "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null; }; SPID=""
fi

# The doctor's exit codes: 0 ready, 3 can run with warnings, 1 cannot run as it is.
log "5 doctor"
"$BIN" "${HOST[@]}" --doctor --out-dir "$T/ev-doctor" > "$T/doctor-root.txt" 2>&1; rc=$?
live=$(grep -c '^  ok    live test: ' "$T/doctor-root.txt")
row "$([[ $rc -eq 0 && $live -ge 3 ]] && grep -q '^result: ready' "$T/doctor-root.txt" && echo PASS || echo FAIL)" \
  "doctor as root: ready, and its live test saw one event per module" "exit $rc; live test lines ok: $live; $(tail -n1 "$T/doctor-root.txt")"
row "$(no_sensor_left && ! compgen -G "$TMPD/yelloweye-doctor-*" > /dev/null && echo PASS || echo FAIL)" "the doctor leaves no process and no directory behind" "sensors: '$(xc_other_sensor)'"
# With a sensor already running, the doctor tests that one through the files it writes.
D=$T/ev-running
"$BIN" "${HOST[@]}" --out-dir "$D" --heartbeat 1s 2> "$T/running.err" & SPID=$!
if started "$D"; then
  sleep 1.2
  sh -c ": NotTheDoctorsBusiness$$"
  "$BIN" "${HOST[@]}" --doctor --out-dir "$D" > "$T/doctor-running.txt" 2>&1; rc=$?
  through=$(grep -c '^  ok    live test: .*through the running sensor' "$T/doctor-running.txt")
  row "$([[ $rc -eq 0 && $through -ge 3 ]] && grep -q '^  ok    running sensor: heartbeat' "$T/doctor-running.txt" && kill -0 "$SPID" 2>/dev/null \
        && ! grep -q "NotTheDoctorsBusiness" "$T/doctor-running.txt" && echo PASS || echo FAIL)" \
    "doctor with a sensor already running: reads its heartbeat, tests through it, starts no second one, shows nobody else's events" \
    "exit $rc; $through live test line(s) through the running sensor; $(grep -m1 'running sensor: heartbeat' "$T/doctor-running.txt" | cut -c1-110)"
  mkdir -m 0750 "$T/ev-elsewhere"
  "$BIN" "${HOST[@]}" --doctor --out-dir "$T/ev-elsewhere" > "$T/doctor-elsewhere.txt" 2>&1; rc=$?
  row "$([[ $rc -eq 3 ]] && grep -q 'WARN  running sensor: output' "$T/doctor-elsewhere.txt" && grep -q -- '--out-dir the sensor writes to' "$T/doctor-elsewhere.txt" && echo PASS || echo FAIL)" \
    "doctor pointed at a directory the running sensor does not write to: says so instead of failing the test" "exit $rc; $(grep -m1 'running sensor: output' "$T/doctor-elsewhere.txt" | cut -c1-120)"
  stop_sensor
else
  row FAIL "doctor with a sensor already running" "the sensor did not start: $(first "$T/running.err")"; cleanup; SPID=""
fi
# --json has to give one JSON document with the exit code and the findings. After that, the
# doctor in situations a host can be in: a program that cannot load, a low limit on open
# files, no privilege, no BTF.
"$BIN" "${HOST[@]}" --doctor --json --no-live --out-dir "$T/ev-doctor" > "$T/doctor.json" 2>/dev/null
row "$(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d["exit"] == 0 and len(d["findings"]) >= 7 else 1)' "$T/doctor.json" && echo PASS || echo FAIL)" \
  "doctor --json parses" "$(wc -c < "$T/doctor.json") bytes"
"$BIN" "${HOST[@]}" --doctor --out-dir "$T/ev-doctor" --kern-args --test-fail=ye_sys_exit > "$T/doctor-degraded.txt" 2>&1; rc=$?
row "$([[ $rc -eq 3 ]] && grep -q 'WARN  kernel programs .*will not arrive: FileCreated' "$T/doctor-degraded.txt" && grep -q 'ok    live test: process' "$T/doctor-degraded.txt" \
      && grep -q 'skip  live test: file .*ye_sys_exit cannot run' "$T/doctor-degraded.txt" && ! grep -q 'FAIL' "$T/doctor-degraded.txt" && echo PASS || echo FAIL)" \
  "doctor where a program cannot load: warns, lists the event types that will not arrive, tests the rest" \
  "exit $rc; $(grep -c 'live test' "$T/doctor-degraded.txt") live test lines; $(tail -n1 "$T/doctor-degraded.txt")"
bash -c 'ulimit -n 40; exec "$@"' _ "$BIN" "${HOST[@]}" --doctor --no-live --out-dir "$T/ev-doctor" > "$T/doctor-fd.txt" 2>&1; rc=$?
row "$([[ $rc -eq 3 ]] && grep -q 'WARN  open file limit .*allows 40' "$T/doctor-fd.txt" && echo PASS || echo FAIL)" "doctor under a low descriptor limit: warns before the sensor fails on it" "exit $rc; $(grep -m1 'open file limit' "$T/doctor-fd.txt" | cut -c1-110)"
if [[ -z $CAN_UNPRIV ]]; then
  "${NOBODY[@]}" "$BIN" "${HOST[@]}" --doctor --out-dir "$PUB/ev" > "$T/doctor-nobody.txt" 2>&1; rc=$?
  row "$([[ $rc -eq 3 ]] && grep -q 'WARN  privileges' "$T/doctor-nobody.txt" && grep -q 'run the doctor as root' "$T/doctor-nobody.txt" && echo PASS || echo FAIL)" \
    "doctor without privilege: says what it could not check, exit 3" "exit $rc; $(tail -n1 "$T/doctor-nobody.txt")"
else
  row SKIPPED "doctor without privilege: says what it could not check, exit 3" "$CAN_UNPRIV"
fi
if [[ -z $CAN_NOBTF ]]; then
  "${NOBTF[@]}" "$BIN" "${HOST[@]}" --doctor --no-live --out-dir "$T/ev-doctor" > "$T/doctor-nobtf.txt" 2>&1; rc=$?
  row "$([[ $rc -eq 1 ]] && grep -q 'FAIL  kernel BTF' "$T/doctor-nobtf.txt" && grep -q 'CONFIG_DEBUG_INFO_BTF' "$T/doctor-nobtf.txt" && echo PASS || echo FAIL)" \
    "doctor on a kernel without BTF: names the cause, exit 1" "exit $rc; $(grep -m1 'FAIL' "$T/doctor-nobtf.txt" | cut -c1-120)"
else
  row SKIPPED "doctor on a kernel without BTF: names the cause, exit 1" "$CAN_NOBTF"
fi

# ye-kern's own checks. --check loads every program on its own and attaches nothing: exit code
# 0 is ready, 3 degraded.
log "6 loader checks"
"$KERN" --check "${KHOST[@]}" > "$T/check.txt" 2>&1; rc=$?
row "$([[ $rc -eq 0 ]] && grep -q '^result: ready' "$T/check.txt" && echo PASS || echo FAIL)" "ye-kern --check: every program loads, nothing attached" "exit $rc; $(tail -n1 "$T/check.txt" | cut -c1-110)"
"$KERN" --check "${KHOST[@]}" --test-fail=ye_sys_exit > "$T/check-degraded.txt" 2>&1; rc=$?
row "$([[ $rc -eq 3 ]] && grep -q '^result: degraded' "$T/check-degraded.txt" && grep -q 'program ye_sys_exit *NO' "$T/check-degraded.txt" && echo PASS || echo FAIL)" \
  "ye-kern --check with a program left out: degraded, exit 3, the program marked" "exit $rc; $(grep -m1 'program ye_sys_exit' "$T/check-degraded.txt" | cut -c1-120)"
# --check-btf answers the question for a kernel that is not the running one: it resolves the
# programs' relocations against a BTF file. First against this kernel's own, where every
# relocation has to resolve; then against copies that were changed on purpose.
"$KERN" --check-btf /sys/kernel/btf/vmlinux --json > "$T/checkbtf.json" 2>/dev/null; rc=$?
row "$(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d["relocations"] > 300 and not d["relocations_unresolved"] and d["result"] == "ready" else 1)' "$T/checkbtf.json" && echo PASS || echo FAIL)" \
  "ye-kern --check-btf against this kernel's BTF: every relocation resolves" \
  "exit $rc; $(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["relocations"], "relocations,", len(d["relocations_unresolved"]), "unresolved; result", d["result"])' "$T/checkbtf.json" 2>/dev/null)"
# The same file with one field renamed: what a kernel whose layout the programs do not fit looks like.
python3 -I -c '
import sys
data = open(sys.argv[1], "rb").read()
old = b"\0real_parent\0"
i = data.index(old)
open(sys.argv[2], "wb").write(data[:i] + b"\0real_parenX\0" + data[i + len(old):])' /sys/kernel/btf/vmlinux "$T/renamed.btf" 2>/dev/null
if [[ -s $T/renamed.btf ]]; then
  "$KERN" --check-btf "$T/renamed.btf" --json > "$T/checkbtf-renamed.json" 2>/dev/null; rc=$?
  row "$([[ $rc -eq 12 ]] && python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); u=d["relocations_unresolved"]; sys.exit(0 if u and all("task_struct.real_parent" in x for x in u) and d["result"] == "cannot_run" and d["hint"] else 1)' "$T/checkbtf-renamed.json" && echo PASS || echo FAIL)" \
    "ye-kern --check-btf against a layout that lacks a field the programs read: names program and field, exit 12" \
    "exit $rc; $(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); u=d["relocations_unresolved"]; print(len(u), "unresolved; first:", u[0] if u else None)' "$T/checkbtf-renamed.json" 2>/dev/null | cut -c1-150)"
else
  row SKIPPED "ye-kern --check-btf against a layout that lacks a field the programs read" "this kernel's BTF has no task_struct.real_parent to rename"
fi
# The same file with a tracepoint's arguments in another order: a kernel that changed a
# tracepoint. Every relocation still resolves; only the comparison of the arguments can tell.
TPTOOL=$HERE/../dev/btf_tracepoints.py
# argsjson <json> <program> <tracepoint> <result>: the --check-btf output has to give that
# result, name that program as left out because its tracepoint passes other arguments, and
# find nothing wrong with the other programs.
argsjson() { python3 -I -c '
import json, sys
d = json.load(open(sys.argv[1])); prog, tp, result = sys.argv[2:5]
p = d["programs"]; why = p[prog]["reason"]
others = all(v["ok"] for k, v in p.items() if k not in (prog, "ye_kmod", "ye_snap", "ye_snap_lite"))
ok = (d["result"] == result and not p[prog]["ok"] and tp + " tracepoint passes other arguments" in why and d["features"]["tp_" + tp.replace("sched_process_", "")] == -1
      and others and not d["relocations_unresolved"])
print("result %s; %s: %s" % (d["result"], prog, why[:110]))
sys.exit(0 if ok else 1)' "$@"; }
if python3 -I "$TPTOOL" --swap inet_sock_set_state 1 3 /sys/kernel/btf/vmlinux "$T/tcp-args.btf" > "$T/tcp-args.txt" 2>&1 &&
   python3 -I "$TPTOOL" --swap sched_process_exec 1 3 /sys/kernel/btf/vmlinux "$T/exec-args.btf" > "$T/exec-args.txt" 2>&1; then
  "$KERN" --check-btf "$T/tcp-args.btf" --json > "$T/checkbtf-tcp-args.json" 2>/dev/null; rc=$?
  d=$(argsjson "$T/checkbtf-tcp-args.json" ye_tcp_state inet_sock_set_state degraded 2>&1); ok=$?
  row "$([[ $rc -eq 3 && $ok -eq 0 ]] && echo PASS || echo FAIL)" \
    "ye-kern --check-btf against a kernel whose socket-state tracepoint passes its arguments in another order: only the TCP program is left out, with the reason; exit 3" "exit $rc; $d"
  "$KERN" --check-btf "$T/exec-args.btf" --json > "$T/checkbtf-exec-args.json" 2>/dev/null; rc=$?
  d=$(argsjson "$T/checkbtf-exec-args.json" ye_exec sched_process_exec cannot_run 2>&1); ok=$?
  row "$([[ $rc -eq 12 && $ok -eq 0 ]] && echo PASS || echo FAIL)" \
    "ye-kern --check-btf against a kernel whose process-start tracepoint passes other arguments: cannot run, names the tracepoint; exit 12" "exit $rc; $d"
else
  row SKIPPED "ye-kern --check-btf against a kernel whose tracepoints pass other arguments" "$(tail -n1 "$T/tcp-args.txt" "$T/exec-args.txt" 2>/dev/null | tr '\n' ' ' | cut -c1-140)"
fi
# Two readers of the same data: the loader (libbpf) and dev/btf_tracepoints.py (its own parser).
python3 -I "$TPTOOL" /sys/kernel/btf/vmlinux > "$T/tp-second.txt" 2>&1; rc=$?
row "$([[ $rc -eq 0 ]] && python3 -I -c '
import json, sys
f = json.load(open(sys.argv[1]))["features"]
mine = {l.split()[1]: l.split()[2] for l in open(sys.argv[2]) if len(l.split()) > 2}
for tp, verdict in mine.items():
    theirs = f["tp_" + tp.replace("sched_process_", "")]
    if (1 if verdict.startswith("ok") else 0 if verdict == "absent" else -1) != theirs:
        sys.exit(1)
sys.exit(0 if len(mine) == 7 else 1)' "$T/checkbtf.json" "$T/tp-second.txt" && echo PASS || echo FAIL)" \
  "the loader and an independent reader agree on what this kernel's seven tracepoints pass" "exit $rc; $(awk '{print $2 "=" $3}' "$T/tp-second.txt" | tr '\n' ' ' | cut -c1-170)"
python3 -I "$TPTOOL" --sources "${SENSOR_SRC:-$KIT/sensor}" > "$T/tp-sources.txt" 2>&1; rc=$?
row "$([[ $rc -eq 0 ]] && echo PASS || echo FAIL)" "the loader's list of tracepoint arguments is the one the programs read (the sources, compared)" \
  "exit $rc; $(grep -c '^ok' "$T/tp-sources.txt") of $(grep -c . "$T/tp-sources.txt") tracepoints agree$(grep -m1 '^DIFF' "$T/tp-sources.txt" | cut -c1-120 | sed 's/^/; /')"
# What each program calls in the kernel, read from the object the loader was built with, against
# the kernel version it is promised on. The guard's own self-test changes four copies in memory.
OBJ=$(dirname "$BIN")/yelloweye.bpf.o; [[ -f $OBJ ]] || OBJ=$KIT/sensor/bin/yelloweye.bpf.o
python3 -I "$HERE/../dev/bpf_floors.py" "$OBJ" > "$T/floors.txt" 2>&1; rc=$?
python3 -I "$HERE/../dev/bpf_floors.py" --self-test "$OBJ" > "$T/floors-self.txt" 2>&1; rc2=$?
row "$([[ $rc -eq 0 && $rc2 -eq 0 ]] && echo PASS || echo FAIL)" "no program calls a kernel function newer than the kernel it is promised on (read from the object file)" \
  "exit $rc and $rc2; $(tail -n1 "$T/floors.txt" | cut -c1-90); the guard's $(tail -n1 "$T/floors-self.txt")"
# --self-test runs the loader's fallback decisions against descriptions of kernels this host
# is not.
"$KERN" --self-test > "$T/selftest.txt" 2>&1; rc=$?
row "$([[ $rc -eq 0 ]] && grep -Eq '^self-test: ([0-9]+) of \1 checks passed' "$T/selftest.txt" && echo PASS || echo FAIL)" \
  "ye-kern --self-test: the fallback decisions for kernels this host is not (5.8, 5.15, no module support, another architecture, tracepoints with other arguments)" "exit $rc; $(tail -n1 "$T/selftest.txt")"
if [[ -z $CAN_UNPRIV ]]; then
  "${NOBODY[@]}" "$KERN" --check-btf /sys/kernel/btf/vmlinux > "$T/checkbtf-nobody.txt" 2>&1
  row "$(grep -q 'relocations.*skipped' "$T/checkbtf-nobody.txt" && grep -q 'ring buffer.*ok' "$T/checkbtf-nobody.txt" && echo PASS || echo FAIL)" \
    "ye-kern --check-btf without privilege: the feature list, and says what it skipped" "$(grep -m1 relocations "$T/checkbtf-nobody.txt" | cut -c1-120)"
fi
log "7 a kit another account unpacked"
# How a kit usually arrives: unpacked by a user and run with sudo, so both programs are that
# user's. The sensor accepts another account's ye-kern only like that: next to the yelloweyed
# that is running, and of the same owner. Staged in $T, which nobody but root can reach, so
# that nobody but root can touch what root is about to run.
# UK: a kit in which both programs belong to uid 65534. UM: root's yelloweyed with that
# account's ye-kern next to it. UA: that account's ye-kern alone, in another directory.
UK=$T/kit; UM=$T/mixed; UA=$T/away
mkdir -m 0755 "$UK" "$UM" "$UA"
install -o 65534 -g 65534 -m 0755 "$BIN" "$UK/yelloweyed" && install -o 65534 -g 65534 -m 0755 "$KERN" "$UK/ye-kern" \
  && install -o 0 -g 0 -m 0755 "$BIN" "$UM/yelloweyed" && install -o 65534 -g 65534 -m 0755 "$KERN" "$UM/ye-kern" \
  && install -o 65534 -g 65534 -m 0755 "$KERN" "$UA/ye-kern"
if [[ $(stat -c %u "$UK/yelloweyed" "$UK/ye-kern" "$UM/ye-kern" "$UA/ye-kern" 2>/dev/null | tr '\n' ' ') == "65534 65534 65534 65534 " ]]; then
  "$UK/yelloweyed" --doctor --out-dir "$T/ev-kit-doctor" > "$T/doctor-kit.txt" 2>&1; rc=$?
  row "$([[ $rc -eq 0 || $rc -eq 3 ]] && ! grep -q '^  FAIL' "$T/doctor-kit.txt" && grep -q '^  info  loader owner .*belong to uid 65534, not to root' "$T/doctor-kit.txt" \
        && grep -q '^  ok    live test: process' "$T/doctor-kit.txt" && echo PASS || echo FAIL)" \
    "a kit another account unpacked, doctor as root: nothing fails, the live test runs, and it says whose files it ran" \
    "exit $rc; $(grep -m1 -E '^  (FAIL|info)  loader' "$T/doctor-kit.txt" | cut -c3-118); $(tail -n1 "$T/doctor-kit.txt")"
  D=$T/ev-kit
  "$UK/yelloweyed" --out-dir "$D" --heartbeat 1s 2> "$T/kit.err" & SPID=$!
  if started "$D"; then
    stop_sensor; rc=$?
    row "$([[ $rc -eq 0 && $(beat "$D" Reason) == stop ]] && grep -q 'ye-kern and yelloweyed belong to uid 65534, not to root' "$T/kit.err" && grep -q 'yelloweyed: started: ' "$T/kit.err" && echo PASS || echo FAIL)" \
      "the sensor from that kit, as root: starts, warns whose programs it runs, stops in order" "exit $rc; last heartbeat: $(beat "$D" Reason); says: $(first "$T/kit.err" | cut -c1-100)"
  else
    row FAIL "the sensor from that kit, as root: starts, warns whose programs it runs, stops in order" "the sensor did not start: $(first "$T/kit.err")"
    [[ -n $SPID ]] && { kill -KILL "$SPID" 2>/dev/null; wait "$SPID" 2>/dev/null; }; SPID=""
  fi
  fails "another account's ye-kern next to root's yelloweyed: refused" 1 'is owned by uid 65534' "$UM/yelloweyed" --out-dir "$T/ev-mixed"
  fails "the kit owner's ye-kern in another directory (--kern): refused" 1 'is owned by uid 65534' "$UK/yelloweyed" --out-dir "$T/ev-away" --kern "$UA/ye-kern"
  "$UM/yelloweyed" --doctor --no-live --out-dir "$T/ev-kit-doctor" > "$T/doctor-mixed.txt" 2>&1; rc=$?
  row "$([[ $rc -eq 1 ]] && grep -q '^  FAIL  loader .*is owned by uid 65534' "$T/doctor-mixed.txt" && grep -q 'chown root:root and chmod 0755' "$T/doctor-mixed.txt" \
        && ! grep -q 'install.sh puts both' "$T/doctor-mixed.txt" && echo PASS || echo FAIL)" \
    "doctor on a ye-kern it refuses: names the owner and what to do with the file, and does not point at the installer (which asks the doctor)" \
    "exit $rc; $(grep -m1 -A1 'FAIL  loader' "$T/doctor-mixed.txt" | tail -n1 | sed 's/^ *//' | cut -c1-130)"
else
  row SKIPPED "a kit another account unpacked" "cannot give files to uid 65534 here"
fi
log "8 a PID namespace of its own"
# A container that does not share the host's PID namespace. The kernel's events carry the
# kernel's process ids; /proc in there numbers the container's processes.
cat > "$T/ns-inner.sh" <<'INNER'
#!/usr/bin/env bash
# Inside the namespace: a decoy that gets the host actor's number, then the sensor, then the
# actor is told to act. $1 work dir, $2 tag, $3 the host actor's pid, $4 yelloweyed, rest: its arguments.
T=$1; tag=$2; PA=$3; BIN=$4; shift 4
echo $((PA-1)) > /proc/sys/kernel/ns_last_pid; "$T/ye-decoy" 30 & D=$!
echo "$D" > "$T/ns-$tag.decoy"
"$BIN" --out-dir "$T/ev-ns-$tag" --heartbeat 1s --no-snapshot "$@" 2> "$T/ns-$tag.err" & S=$!
for _ in $(seq 1 80); do grep -qs SensorHeartbeat "$T/ev-ns-$tag"/events-*.json && break; kill -0 $S 2>/dev/null || break; sleep 0.1; done
echo go > "$T/ns-$tag.fifo" & sleep 2.2
kill -USR1 $S 2>/dev/null; sleep 0.5; kill -TERM $S 2>/dev/null; wait $S; echo $? > "$T/ns-$tag.rc"
kill $D 2>/dev/null; wait 2>/dev/null
INNER
# ns_run <tag> [sensor arguments]: starts a process on the host that waits to be told to act
# (it creates and deletes a file), then runs ns-inner.sh in fresh PID and mount namespaces
# where the host's /proc is also mounted at $T/hostproc.
ns_run() {
  local tag=$1; shift
  rm -f "$T/ns-$tag.fifo"; mkfifo "$T/ns-$tag.fifo"; mkdir -p "$T/hostproc" "$T/ev-ns-$tag"
  bash -c 'read -r _ < "$1"; : > "$2/acted-$3"; rm -f "$2/acted-$3"; sleep 3; :' _ "$T/ns-$tag.fifo" "$T" "$tag" & local pa=$!
  echo "$pa" > "$T/ns-$tag.actor"
  timeout 60 unshare --mount --propagation private bash -c 'mount --bind /proc "$1/hostproc" && exec unshare --pid --fork --mount-proc bash "$1/ns-inner.sh" "$@"' _ "$T" "$tag" "$pa" "$BIN" "$@" > "$T/ns-$tag.out" 2>&1
  kill "$pa" 2>/dev/null; wait "$pa" 2>/dev/null
}
# actor_name <tag>: the name the sensor gave the host process in its FileCreated event ("-": no such event)
actor_name() { python3 -I - "$T/ev-ns-$1" "acted-$1" "$(cat "$T/ns-$1.actor")" <<'PY'
import sys, json, glob
for f in sorted(glob.glob(sys.argv[1] + "/events-*.json")):
    for line in open(f, errors="replace"):
        if sys.argv[2] in line:
            e = json.loads(line)
            if e.get("ActionType") == "FileCreated" and str(e.get("InitiatingProcessId")) == sys.argv[3]:
                print(repr(e.get("InitiatingProcessFileName") or "")); raise SystemExit
print("-")
PY
}
# ye-decoy is a copy of sleep under a name of its own. Inside the namespace it gets the
# number the acting process has on the host. A sensor that looked that number up in the
# namespace's /proc would put the decoy's name on the host process's event.
cp /bin/sleep "$T/ye-decoy"
if unshare --pid --fork --mount-proc true 2>/dev/null && unshare --mount --propagation private true 2>/dev/null; then
  unshare --pid --fork --mount-proc "$BIN" "${HOST[@]}" --doctor --out-dir "$T/ev-ns-doctor" > "$T/doctor-pidns.txt" 2>&1; rc=$?
  row "$([[ $rc -eq 3 ]] && ! grep -q '^  FAIL' "$T/doctor-pidns.txt" && [[ $(grep -c '^  ok    live test: ' "$T/doctor-pidns.txt") -eq 4 ]] \
        && grep -q '^  WARN  pid namespace .*not the host.s.*for the kernel' "$T/doctor-pidns.txt" && grep -q 'hostPID: true.*--procfs' "$T/doctor-pidns.txt" && echo PASS || echo FAIL)" \
    "doctor in a PID namespace of its own: all four live tests pass by the kernel's number for the doctor, and one warning says where it runs and both ways out" \
    "exit $rc; live tests ok: $(grep -c '^  ok    live test: ' "$T/doctor-pidns.txt"); $(grep -m1 -E '^  (FAIL|WARN)' "$T/doctor-pidns.txt" | cut -c3-70)...; $(tail -n1 "$T/doctor-pidns.txt")"
  ns_run own
  D=$T/ev-ns-own
  row "$([[ $(cat "$T/ns-own.rc" 2>/dev/null) == 0 && $(beat "$D" PidNamespace) == own && $(beat "$D" ProcLookups) == off && $(beat "$D" SelfChecksFailed) == 0 && $(beat "$D" SelfChecksPassed) -ge 1 ]] \
        && grep -q 'not in the host.s PID namespace' "$T/ns-own.err" && grep -q 'state: PID namespace own: this process is [0-9]* here and [0-9]* for the kernel' "$T/ns-own.err" && echo PASS || echo FAIL)" \
    "the sensor in one: it says so at start and in every heartbeat, and its self-check passes by the kernel's number for it" \
    "exit $(cat "$T/ns-own.rc" 2>/dev/null); heartbeat: PidNamespace $(beat "$D" PidNamespace), ProcLookups $(beat "$D" ProcLookups), self-checks passed $(beat "$D" SelfChecksPassed) failed $(beat "$D" SelfChecksFailed); $(grep -o 'this process is [0-9]* here and [0-9]* for the kernel' "$T/ns-own.err" | head -n1)"
  n=$(actor_name own)
  row "$([[ $(cat "$T/ns-own.decoy") == "$(cat "$T/ns-own.actor")" && $n == "''" ]] && echo PASS || echo FAIL)" \
    "a process of the host acts, and a process in the namespace has the same number: the event does not carry the wrong one's name" \
    "host process $(cat "$T/ns-own.actor") (bash), namespace process $(cat "$T/ns-own.decoy") (ye-decoy); the event names the actor $n"
  ns_run procfs --procfs "$T/hostproc"
  D=$T/ev-ns-procfs; n=$(actor_name procfs)
  row "$([[ $(cat "$T/ns-procfs.decoy") == "$(cat "$T/ns-procfs.actor")" && $n == "'bash'" && $(beat "$D" PidNamespace) == own && $(beat "$D" ProcLookups) == on && $(beat "$D" SelfChecksFailed) == 0 && $(beat "$D" SelfChecksPassed) -ge 1 ]] && echo PASS || echo FAIL)" \
    "the same with the host's /proc mounted and --procfs: the actor has its own name, read there" \
    "the event names the actor $n; heartbeat: PidNamespace $(beat "$D" PidNamespace), ProcLookups $(beat "$D" ProcLookups), self-checks passed $(beat "$D" SelfChecksPassed) failed $(beat "$D" SelfChecksFailed)"
  ns_run wrongfs --procfs /proc
  D=$T/ev-ns-wrongfs; n=$(actor_name wrongfs)
  row "$([[ $n == "''" && $(beat "$D" ProcLookups) == off && $(beat "$D" SelfChecksFailed) == 0 && $(beat "$D" SelfChecksPassed) -ge 1 ]] && grep -q -- '--procfs /proc does not show the kernel.s process ids' "$T/ns-wrongfs.err" && echo PASS || echo FAIL)" \
    "--procfs pointed at the namespace's own /proc: the first self-check notices, lookups stop, and it is not counted as a failed self-check" \
    "the event names the actor $n; ProcLookups $(beat "$D" ProcLookups), self-checks passed $(beat "$D" SelfChecksPassed) failed $(beat "$D" SelfChecksFailed); says: $(grep -m1 -o -- '--procfs /proc does not show[^:]*' "$T/ns-wrongfs.err")"
  fails "--procfs on a directory that is no proc filesystem: exit 64" 64 'must be the host.s /proc' "$BIN" --out-dir "$T/ev-nofs" --procfs "$T"
  unshare --mount --propagation private bash -c 'mount --bind /proc "$1/hostproc" && exec unshare --pid --fork --mount-proc "$2" "${@:3}" --doctor --procfs "$1/hostproc" --out-dir "$1/ev-ns-doctor2"' _ "$T" "$BIN" "${HOST[@]}" > "$T/doctor-procfs.txt" 2>&1; rc=$?
  row "$([[ $rc -eq 0 ]] && grep -q '^  ok    pid namespace .*process ids are looked up in .*hostproc' "$T/doctor-procfs.txt" && ! grep -q 'pid namespace: measured' "$T/doctor-procfs.txt" && [[ $(grep -c '^  ok    live test: ' "$T/doctor-procfs.txt") -eq 4 ]] && echo PASS || echo FAIL)" \
    "doctor in the namespace with --procfs: ready, and it checked the mount against the kernel's number for itself" "exit $rc; $(grep -m1 'pid namespace' "$T/doctor-procfs.txt" | cut -c3-140); $(tail -n1 "$T/doctor-procfs.txt")"
else
  row SKIPPED "a PID namespace of its own" "this host does not let the test create PID and mount namespaces"
fi
log "9 system-call filters"
# What "@system-service" contains depends on the systemd version: 245 (Ubuntu 20.04) has no
# faccessat2, 239 (RHEL 8) no pidfd_open, pidfd_send_signal and rseq either. A call outside
# the filter gets the error the unit names. With EPERM, which the unit had until kit v6, the
# C library inside ye-kern reported the kernel's BTF as inaccessible and the sensor ended with
# "the kernel has no BTF". ye-kern now falls back by itself and the unit answers ENOSYS.
# nosys runs a program under a seccomp filter that answers the listed calls with the given
# error. OLD is the list of calls that systemd 239 does not have in its @system-service.
if command -v gcc >/dev/null && gcc -O2 -Wall -o "$T/nosys" "$HERE/nosys.c" 2> "$T/nosys.build"; then
  OLD=faccessat2,pidfd_open,pidfd_send_signal,rseq
  "$T/nosys" EPERM faccessat2 -- "$KERN" --check "${KHOST[@]}" > "$T/check-eperm.txt" 2>&1; rc=$?
  row "$([[ $rc -eq 0 ]] && grep -q '^result: ready' "$T/check-eperm.txt" && grep -q 'kernel BTF *ok' "$T/check-eperm.txt" && echo PASS || echo FAIL)" \
    "ye-kern --check with faccessat2 answered by EPERM: it finds the kernel's BTF all the same" "exit $rc; $(grep -m1 'kernel BTF' "$T/check-eperm.txt" | sed 's/^ *//' | cut -c1-70); $(tail -n1 "$T/check-eperm.txt" | cut -c1-70)"
  for e in EPERM ENOSYS; do
    D=$T/ev-nosys-$e
    "$T/nosys" "$e" "$OLD" -- "$BIN" "${HOST[@]}" --out-dir "$D" --heartbeat 1s 2> "$T/nosys-$e.err" & SPID=$!
    if started "$D"; then
      for _ in $(seq 1 100); do [[ $(beat "$D" SelfChecksPassed) -ge 1 ]] && break; sleep 0.2; done
      p=$(beat "$D" SelfChecksPassed); f=$(beat "$D" SelfChecksFailed); m=$(beat "$D" ModulesMissing)
      stop_sensor; rc=$?
      row "$([[ ${p:-0} -ge 1 && $f == 0 && $rc -eq 0 && $(beat "$D" Reason) == stop ]] && ! grep -q 'DEGRADED\|no BTF' "$T/nosys-$e.err" && echo PASS || echo FAIL)" \
        "the sensor with ${OLD//,/, } answered by $e: it starts with everything, sees its own events and stops in order" \
        "self-checks passed ${p:-0} failed ${f:-?}; modules missing: '${m:-}'; exit $rc, last heartbeat: $(beat "$D" Reason)"
    else
      wait "$SPID" 2>/dev/null; rc=$?; SPID=""
      row FAIL "the sensor with ${OLD//,/, } answered by $e: it starts with everything, sees its own events and stops in order" "did not start, exit $rc: $(grep -v '^$' "$T/nosys-$e.err" | tail -n 2 | tr '\n' ' ' | cut -c1-200)"
    fi
  done
else
  row SKIPPED "the newer system calls answered with an error" "no gcc here to build sensor-security/nosys.c ($(head -n1 "$T/nosys.build" 2>/dev/null | cut -c1-80))"
fi
# The last check: whatever happened above, no sensor process is left.
row "$(no_sensor_left && echo PASS || echo FAIL)" "nothing left running" "sensors: '$(xc_other_sensor)'"

# The exit code is 0 only if no row failed. Skipped rows do not fail the run; the last line
# counts them.
echo
echo "Failures: $FAILS. Skipped: $SKIPS."
[[ $FAILS -eq 0 ]]
