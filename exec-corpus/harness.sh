#!/usr/bin/env bash
# harness.sh: run the exec-visibility corpus once with every available observer
# attached at the same time, then score what each one saw.
#
#   strace -ff   ground truth at the syscall boundary (ptrace)                 optional
#   Linux audit  one exit rule on execve + execveat, added and removed by key  optional
#   eBPF         bpftrace on sched_process_exec + sys_enter_execve(at)         optional
#   snoopy       libsnoopy.so via /etc/ld.so.preload, for this run only        optional
#
# Host safety: everything it changes (/etc/ld.so.preload, /etc/snoopy.ini, its own
# audit rule, a tracefs mount) is snapshotted first and restored on exit, including
# Ctrl-C. It never flushes, reorders or rotates existing audit configuration, and it
# leaves an already-deployed snoopy alone unless FORCE_SNOOPY=1. The eBPF and audit
# observers see every exec on the host during the run, so raw logs are cut down to
# corpus lines unless KEEP_RAW=1. Use a lab VM anyway.
#
# Paths: everything is staged, executed and written under XC_BASE (default /var/lib/exec-corpus),
# which lib/xcbase.sh checks (root-owned, private, no symlinks, no writable ancestors, exec
# allowed). OUT defaults to $XC_BASE/out; an OUT elsewhere gets the same checks, and an existing
# OUT is only replaced if this kit created it (.xc-owned marker).
#
# Knobs: XC_BASE=dir OUT=dir NO_STRACE=1 SKIP_AUDIT=1 SKIP_BPF=1 SKIP_SNOOPY=1 FORCE_SNOOPY=1
#        KEEP_RAW=1 SNOOPY_LIB=/path/to/libsnoopy.so
#        SENSOR_GLOB='/var/log/yelloweye/events-*.json'  score your sensor's Defender-profile
#        output as one more observer (its ProcessCreated events); SENSOR_WAIT=seconds to let
#        it flush first (default 5). Nothing about the sensor is changed.
# No -e on purpose: an observer that cannot start is skipped with a message and the run goes
# on, and the EXIT trap has to get its turn in every case. umask 077: nothing this script
# writes is readable by others, because the logs hold command lines of the whole host.
set -uo pipefail
umask 077

HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib/xcbase.sh
. "$HERE/lib/xcbase.sh"
PRELOAD=/etc/ld.so.preload
SNOOPY_INI=/etc/snoopy.ini
# RUN_KEY is the key of the one audit rule this run adds. It is unique per run, so removing
# by key cannot touch a rule of the host.
RUN_KEY="xc$(date +%s)$$"

log()  { printf 'harness: %s\n' "$*" >&2; }
die()  { log "$*"; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

[[ $(id -u) -eq 0 ]] || die "must run as root"
xc_kit_check "$HERE"
xc_secure_base check
LAUNCH=$XC_BASE/launch
[[ -x $LAUNCH/launcher ]] || die "run build.sh first ($LAUNCH/launcher is missing)"
# OUT is made fresh (xc_fresh_dir). STATE holds the copies of the host files this run changes.
OUT=$(xc_fresh_dir "${OUT:-$XC_BASE/out}") || exit 1
STATE=$(mktemp -d "$XC_BASE/state.XXXXXX") || die "mktemp failed"

# ---- snapshot / restore --------------------------------------------------------
snapshot() {   # snapshot <path> <tag>: remember content, mode, owner, or absence
  if [[ -e $1 ]]; then cp -a "$1" "$STATE/$2"; else : > "$STATE/$2.absent"; fi
}
restore() {    # restore <path> <tag>: put back exactly what snapshot() saw
  if [[ -e $STATE/$2.absent ]]; then rm -f "$1"
  elif [[ -e $STATE/$2 ]]; then cp -a "$STATE/$2" "$1"; fi
}

# cleanup puts the host back: the two files, the audit rule, the bpftrace process and the
# tracefs mount, each only if this run touched it. It runs on every exit, and only once.
CLEANED=0; BT_PID=""; AUDIT_RULE_ADDED=0; MOUNTED_TRACEFS=""
# shellcheck disable=SC2317  # invoked from the EXIT trap
cleanup() {
  [[ $CLEANED -eq 1 ]] && return
  CLEANED=1
  restore "$PRELOAD" preload
  restore "$SNOOPY_INI" snoopy_ini
  if [[ $AUDIT_RULE_ADDED -eq 1 ]]; then
    auditctl -D -k "$RUN_KEY" >/dev/null 2>&1 \
      || log "WARNING: could not remove audit rule key $RUN_KEY; run: auditctl -D -k $RUN_KEY"
  fi
  if [[ -n $BT_PID ]] && kill -0 "$BT_PID" 2>/dev/null; then
    kill -INT "$BT_PID" 2>/dev/null; wait "$BT_PID" 2>/dev/null
  fi
  [[ -n $MOUNTED_TRACEFS ]] && umount "$MOUNTED_TRACEFS" 2>/dev/null
  rm -rf "$STATE"
}
trap cleanup EXIT
trap 'log "interrupted; restoring host state"; exit 130' INT TERM HUP

snapshot "$PRELOAD" preload
snapshot "$SNOOPY_INI" snoopy_ini

# ---- decide which observers can run -----------------------------------------------
OBS_STRACE=0; OBS_AUDIT=0; OBS_BPF=0; OBS_SNOOPY=0

if [[ ${NO_STRACE:-0} != 1 ]]; then
  if have strace; then OBS_STRACE=1; else log "strace not found; ground truth falls back to auditd + eBPF"; fi
fi

if [[ -z ${SKIP_AUDIT:-} ]]; then
  if have auditctl && have ausearch; then
    st=$(auditctl -s 2>/dev/null)
    en=$(awk '$1=="enabled"{print $2}' <<<"$st")
    apid=$(awk '$1=="pid"{print $2}' <<<"$st")
    if   [[ $en == 2 ]]; then log "audit rules are locked (enabled 2, immutable until reboot); skipping auditd observer"
    elif [[ $en != 1 ]]; then log "kernel audit is not enabled (enabled=${en:-unknown}); skipping auditd observer"
    elif [[ -z $apid || $apid == 0 ]]; then log "no audit daemon is registered; skipping auditd observer"
    else OBS_AUDIT=1; fi
  else
    log "auditctl/ausearch not found; skipping auditd observer"
  fi
fi

if [[ -z ${SKIP_BPF:-} ]]; then
  if have bpftrace; then OBS_BPF=1; else log "bpftrace not found; skipping eBPF observer"; fi
fi

SNOOPY_LIB=${SNOOPY_LIB:-$(find /usr/lib /usr/lib64 /lib /lib64 -maxdepth 3 -name 'libsnoopy.so' 2>/dev/null | sort | head -n1)}
if [[ -z ${SKIP_SNOOPY:-} ]]; then
  if [[ -z $SNOOPY_LIB || ! -e $SNOOPY_LIB ]]; then
    log "snoopy not installed; skipping snoopy observer"
  elif grep -qs libsnoopy "$PRELOAD" && [[ -z ${FORCE_SNOOPY:-} ]]; then
    log "snoopy is already deployed in $PRELOAD; skipping so its production output is not redirected (FORCE_SNOOPY=1 overrides)"
  else
    OBS_SNOOPY=1
  fi
fi

# ---- start observers ------------------------------------------------------------------
if [[ $OBS_BPF == 1 && ! -d /sys/kernel/tracing/events && ! -d /sys/kernel/debug/tracing/events ]]; then
  if mount -t tracefs nodev /sys/kernel/tracing 2>/dev/null; then MOUNTED_TRACEFS=/sys/kernel/tracing
  else log "tracefs unavailable; skipping eBPF observer"; OBS_BPF=0; fi
fi

if [[ $OBS_BPF == 1 ]]; then
  # bpftrace >= 0.19 exposes tracepoint args as a struct ("args."); older needs "args->"
  ver=$(bpftrace --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+' | head -n1)
  maj=${ver%%.*}; min=${ver#*.}
  if [[ -n $ver ]] && (( maj > 0 || min >= 19 )); then cp "$HERE/xc.bt" "$STATE/xc.bt"
  else sed 's/args\./args->/g' "$HERE/xc.bt" > "$STATE/xc.bt"; fi
  bpftrace "$STATE/xc.bt" -o "$OUT/bpftrace.log" 2>"$OUT/bpftrace.err" &
  BT_PID=$!
  for _ in $(seq 1 60); do
    grep -qs Attaching "$OUT/bpftrace.log" && break
    kill -0 "$BT_PID" 2>/dev/null || break
    sleep 0.5
  done
  if grep -qs Attaching "$OUT/bpftrace.log"; then
    sleep 1
  else
    log "bpftrace did not attach (see $OUT/bpftrace.err); skipping eBPF observer"
    kill "$BT_PID" 2>/dev/null; wait "$BT_PID" 2>/dev/null; BT_PID=""; OBS_BPF=0
  fi
fi

if [[ $OBS_AUDIT == 1 ]]; then
  AUDIT_TS=("$(LC_ALL=C date +%x)" "$(date +%H:%M:%S)")   # ausearch -ts wants the C-locale date
  sleep 1
  # Appended (-a), so existing rules keep precedence and their keys. Events are found by
  # time window and corpus markers afterwards, not by our key.
  if auditctl -a always,exit -F arch=b64 -S execve,execveat -k "$RUN_KEY" >/dev/null 2>&1; then
    AUDIT_RULE_ADDED=1
  else
    log "could not add audit rule; skipping auditd observer"; OBS_AUDIT=0
  fi
fi

if [[ $OBS_SNOOPY == 1 ]]; then
  printf '[snoopy]\noutput = file:%s/snoopy.log\n' "$OUT" > "$SNOOPY_INI.xc.tmp" && chmod 644 "$SNOOPY_INI.xc.tmp" \
    && mv -f "$SNOOPY_INI.xc.tmp" "$SNOOPY_INI"
  # keep any other preloaded libraries; add ours
  { [[ -e $STATE/preload ]] && grep -v libsnoopy "$STATE/preload"; echo "$SNOOPY_LIB"; } > "$PRELOAD.xc.tmp" \
    && chmod 644 "$PRELOAD.xc.tmp" && mv -f "$PRELOAD.xc.tmp" "$PRELOAD"
  have restorecon && restorecon "$PRELOAD" "$SNOOPY_INI" 2>/dev/null
fi

# observers.json tells score.py which observers ran, so that a missing log reads as "not
# available" and not as "saw nothing". The values are handed to Python as arguments and are
# never pasted into the program text.
OBS_SENSOR=0; [[ -n ${SENSOR_GLOB:-} ]] && OBS_SENSOR=1
RUN_START=$(date -u +%Y-%m-%dT%H:%M:%SZ)
python3 -I -c 'import json,sys; print(json.dumps({"strace": int(sys.argv[1]), "auditd": int(sys.argv[2]), "ebpf": int(sys.argv[3]),
  "snoopy": int(sys.argv[4]), "sensor": int(sys.argv[5]), "sensor_glob": sys.argv[6], "run_start": sys.argv[7], "xc_base": sys.argv[8]}))' \
  "$OBS_STRACE" "$OBS_AUDIT" "$OBS_BPF" "$OBS_SNOOPY" "$OBS_SENSOR" "${SENSOR_GLOB:-}" "$RUN_START" "$XC_BASE" > "$OUT/observers.json"
log "observers: strace=$OBS_STRACE auditd=$OBS_AUDIT ebpf=$OBS_BPF snoopy=$OBS_SNOOPY sensor=$OBS_SENSOR"

# ---- run ---------------------------------------------------------------------------------
# The corpus runs once. Under strace when it is there: -ff writes one file per process, and
# the scorer takes those files as the truth about which execs happened.
if [[ $OBS_STRACE == 1 ]]; then
  strace -ff -s 256 -e trace=execve,execveat -o "$OUT/strace" "$HERE/tests.sh" > "$OUT/tests.out" 2>&1
else
  "$HERE/tests.sh" > "$OUT/tests.out" 2>&1
fi

# ---- stop observers, restore host -----------------------------------------------------------
# The preload file is put back before anything else, so that no process started from here on
# is logged by the test's snoopy configuration.
restore "$PRELOAD" preload
restore "$SNOOPY_INI" snoopy_ini
sleep 2
if [[ -n $BT_PID ]]; then kill -INT "$BT_PID" 2>/dev/null; wait "$BT_PID" 2>/dev/null; BT_PID=""; fi
if [[ $AUDIT_RULE_ADDED -eq 1 ]]; then
  auditctl -D -k "$RUN_KEY" >/dev/null 2>&1 && AUDIT_RULE_ADDED=0
  sleep 1
  LC_ALL=C ausearch -i -ts "${AUDIT_TS[@]}" -m EXECVE > "$OUT/audit.log" 2>/dev/null
fi

[[ $OBS_SENSOR == 1 ]] && sleep "${SENSOR_WAIT:-5}"
python3 -I "$HERE/score.py" "$OUT"
rc=$?

# ---- keep only corpus lines from system-wide observers ----------------------------------------
if [[ -z ${KEEP_RAW:-} ]]; then
  for f in "$OUT/bpftrace.log" "$OUT/snoopy.log"; do
    [[ -f $f ]] && { grep -F -e "$XC_BASE/" -e mark-T -e MARK-T -e memfd: -e /dev/fd/ -e Attaching "$f" > "$f.min"; mv -f "$f.min" "$f"; }
  done
  if [[ -f $OUT/audit.log ]]; then
    awk -v base="$XC_BASE/" 'BEGIN{RS="----"; ORS=""} index($0, base) || /MARK-T/ {print "----" $0}' "$OUT/audit.log" > "$OUT/audit.log.min"
    mv -f "$OUT/audit.log.min" "$OUT/audit.log"
  fi
fi
exit $rc
