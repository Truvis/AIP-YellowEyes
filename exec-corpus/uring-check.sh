#!/usr/bin/env bash
# uring-check.sh: does a file or network observer still see operations issued
# through io_uring? Compares syscall-entry tracepoints, the TCP-stack tracepoint
# and fanotify on the same plain-syscall and io_uring operations.
# Read-only for the host apart from a temp directory; needs root, bpftrace,
# build.sh run first (uring_ops, fan_watch), Linux 5.9+ for fanotify names.
set -uo pipefail
umask 077
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib/xcbase.sh
. "$HERE/lib/xcbase.sh"
[[ $(id -u) -eq 0 ]] || { echo "must run as root" >&2; exit 1; }
xc_kit_check "$HERE"
xc_secure_base check
L=$XC_BASE/launch
for b in uring_ops fan_watch; do [[ -x $L/$b ]] || { echo "missing $L/$b; run build.sh (needs liburing for uring_ops)" >&2; exit 1; }; done
command -v bpftrace >/dev/null || { echo "bpftrace required" >&2; exit 1; }

# WORK is a private scratch directory under XC_BASE. cleanup stops the two observers, undoes
# the tracefs mount if this script made it and removes the directory. It runs on every exit.
WORK=$(mktemp -d "$XC_BASE/uring.XXXXXX") || exit 1; BT=""; FP=""; MOUNTED=""
cleanup() {
  [[ -n $BT ]] && kill -INT "$BT" 2>/dev/null && wait "$BT" 2>/dev/null
  [[ -n $FP ]] && kill "$FP" 2>/dev/null && wait "$FP" 2>/dev/null
  [[ -n $MOUNTED ]] && umount "$MOUNTED" 2>/dev/null
  rm -rf "$WORK"
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

# bpftrace needs tracefs for tracepoints: mount it if nobody has.
if [[ ! -d /sys/kernel/tracing/events && ! -d /sys/kernel/debug/tracing/events ]]; then
  mount -t tracefs nodev /sys/kernel/tracing && MOUNTED=/sys/kernel/tracing
fi
ver=$(bpftrace --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+' | head -n1); maj=${ver%%.*}; min=${ver#*.}
if [[ -n $ver ]] && (( maj > 0 || min >= 19 )); then cp "$HERE/uring.bt" "$WORK/u.bt"; else sed 's/args\./args->/g' "$HERE/uring.bt" > "$WORK/u.bt"; fi

# Start both observers, wait until bpftrace says that it is attached, run the operations
# once, give the observers two seconds to write, and stop them.
mkdir "$WORK/dir"
"$L/fan_watch" "$WORK/dir" 15 > "$WORK/fan.log" 2>&1 & FP=$!
bpftrace "$WORK/u.bt" -o "$WORK/bt.log" 2>"$WORK/bt.err" & BT=$!
for _ in $(seq 1 60); do grep -qs Attaching "$WORK/bt.log" && break; sleep 0.5; done
grep -qs Attaching "$WORK/bt.log" || { echo "bpftrace failed: $(cat "$WORK/bt.err")" >&2; exit 1; }
sleep 1
"$L/uring_ops" "$WORK/dir" 47011
sleep 2
kill -INT "$BT"; wait "$BT" 2>/dev/null; BT=""
kill "$FP" 2>/dev/null; wait "$FP" 2>/dev/null; FP=""

# c counts the lines of a log that match. yn turns a count into "seen" or "MISSED", given how
# many were expected: the two connects can only be told apart by their number, so the
# io_uring row needs two.
c() { grep -c "$1" "$2" 2>/dev/null || true; }
plain_open=$(c 'SYS_ENTER_OPENAT.*plain-U00' "$WORK/bt.log"); uring_open=$(c 'SYS_ENTER_OPENAT.*uring-U01' "$WORK/bt.log")
sys_conn=$(c 'SYS_ENTER_CONNECT' "$WORK/bt.log"); tcp_conn=$(c 'INET_SOCK_SET_STATE' "$WORK/bt.log")
fan_plain=$(c 'name=plain-U00' "$WORK/fan.log"); fan_uring=$(c 'name=uring-U01' "$WORK/fan.log")
yn() { [[ $1 -ge $2 ]] && echo seen || echo MISSED; }
printf '\n%-46s %-22s %-22s %s\n' "Operation" "syscall-entry hook" "TCP-stack tracepoint" "fanotify (VFS)"
printf '%-46s %-22s %-22s %s\n' "file create via open()"            "$(yn "$plain_open" 1)" "n/a" "$(yn "$fan_plain" 1)"
printf '%-46s %-22s %-22s %s\n' "file create via io_uring OPENAT"   "$(yn "$uring_open" 1)" "n/a" "$(yn "$fan_uring" 1)"
printf '%-46s %-22s %-22s %s\n' "TCP connect via connect()"         "$(yn "$sys_conn" 1)" "$(yn "$tcp_conn" 1)" "n/a"
printf '%-46s %-22s %-22s %s\n' "TCP connect via io_uring CONNECT"  "$(yn "$sys_conn" 2)" "$(yn "$tcp_conn" 2)" "n/a"
echo; echo "(syscall-entry connects seen: $sys_conn of 2; TCP-stack connects seen: $tcp_conn of 2)"
