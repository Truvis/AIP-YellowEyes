#!/usr/bin/env bash
# bench/loss-check.sh: where does per-event delivery to user space start dropping events?
# An open/close storm (about 10x the event rate an exec storm can reach) against three
# shapes of the same sys_enter_openat hook: one perf-buffer record per event with the default
# buffer, the same with a 16x larger buffer, and in-kernel aggregation. LAB VM ONLY, root.
# No -e: a row whose observer fails is printed with what there is. umask 077: private files.
set -uo pipefail
umask 077
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=../lib/xcbase.sh
. "$HERE/../lib/xcbase.sh"
[[ $(id -u) -eq 0 ]] || xc_die "run as root on a lab VM"
xc_secure_base create
W=$(xc_fresh_dir "$XC_BASE/loss")
# N opens per run. The target is an empty file in the work directory.
N=${N:-2000000}
gcc -O2 -o "$W/openstorm" "$HERE/openstorm.c" || xc_die "build failed"
: > "$W/target"
# bpftrace needs tracefs; it is mounted if it is not there and unmounted again on exit.
MOUNTED=""
[[ -d /sys/kernel/tracing/events ]] || { mount -t tracefs nodev /sys/kernel/tracing && MOUNTED=/sys/kernel/tracing; }
trap '[[ -n $MOUNTED ]] && umount "$MOUNTED"' EXIT
# Two bpftrace programs on the same tracepoint, written here: one prints a line for every open
# (a record per event through the perf buffer), the other only counts in a map.
printf 'tracepoint:syscalls:sys_enter_openat /comm == "openstorm"/ { printf("%%d %%s\\n", tid, str(args.filename)); }\n' > "$W/printf.bt"
printf 'tracepoint:syscalls:sys_enter_openat /comm == "openstorm"/ { @opens = count(); }\n' > "$W/count.bt"
# bpftrace before 0.19 writes a tracepoint argument as args->name.
ver=$(bpftrace --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+' | head -n1)
[[ -z $ver || ${ver%%.*} -gt 0 || ${ver#*.} -ge 19 ]] || sed -i 's/args\./args->/g' "$W/printf.bt"
# row runs the storm under one observer and prints a table row: the rate the storm reached,
# how many of its opens the observer delivered, and how many bpftrace says it lost. Further
# arguments are environment settings for bpftrace.
row() {  # row <label> <script> [env...]
  local label=$1 bt=$2; shift 2
  env "$@" bpftrace "$bt" -o "$W/out.log" >/dev/null 2>"$W/err.log" & local p=$!
  for _ in $(seq 1 60); do grep -qs Attaching "$W/out.log" && break; sleep 0.25; done; sleep 1
  local r; r=$("$W/openstorm" "$W/target" "$N")
  sleep 1; kill -INT "$p"; wait "$p"
  local got lost
  got=$(grep -c "$W/target" "$W/out.log"); lost=$(grep -ohE 'Lost [0-9]+ events' "$W/out.log" "$W/err.log" | awk '{s+=$2} END {print s+0}')
  [[ $bt == *count.bt ]] && got=$(grep -oE '@opens: [0-9]+' "$W/out.log" | awk '{print $2}')
  printf '| %s | %s | %s of %s | %s |\n' "$label" "$(sed -E 's/.*"rate": ([0-9]+).*/\1/' <<<"$r")" "$got" "$N" "$lost"
}
# The table: first the storm alone, then the three shapes.
echo "| Hook shape | Opens/s during run | Events delivered | Lost (bpftrace reports) |"
echo "|---|---|---|---|"
r=$("$W/openstorm" "$W/target" "$N"); printf '| no observer | %s | n/a | n/a |\n' "$(sed -E 's/.*"rate": ([0-9]+).*/\1/' <<<"$r")"
row "printf per event, default perf buffer (64 pages/CPU)" "$W/printf.bt"
row "printf per event, perf buffer 1024 pages/CPU" "$W/printf.bt" BPFTRACE_PERF_RB_PAGES=1024
row "in-kernel count, nothing sent per event" "$W/count.bt"
