#!/usr/bin/env bash
# sensor-security/run.sh: design tests for the sensor itself, not for exec visibility.
#   1. TOCTOU (Phantom attack): a syscall-entry file hook vs the file the kernel actually opened
#   2. argv/comm spoofing: identity captured at exec vs identity re-read when a later event fires
#   3. least privilege: which capabilities load and attach a tracing program, and whether
#      bpf_probe_write_user (the eBPF-rootkit helper) is reachable; plus whether other BPF
#      loads are visible to a sensor (syscall tracepoint, and the kernel's AUDIT_BPF records)
# LAB VM ONLY: root, bpftrace, gcc, util-linux setpriv. Everything is built and run under
# $XC_BASE/sec (see lib/xcbase.sh); a copy of bpf_caps goes into a root-owned 0755 temp dir
# so an unprivileged account can execute it. Knobs: XC_BASE, PHANTOM_ITER (default 200000),
# XC_TEST_USER (default nobody).
# No -e on purpose: each part prints what it found, and a part that cannot run on this host
# must not keep the others from running. umask 077: the work files stay private.
set -uo pipefail
umask 077
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=../lib/xcbase.sh
. "$HERE/../lib/xcbase.sh"
[[ $(id -u) -eq 0 ]] || xc_die "run as root on a lab VM"
for b in bpftrace gcc setpriv; do command -v "$b" >/dev/null || xc_die "$b is required"; done
xc_kit_check "$HERE/.."
xc_secure_base create
# W is the private work directory. TU is the unprivileged account of part 3, N the number of
# opens in part 1.
W=$(xc_fresh_dir "$XC_BASE/sec")
TU=${XC_TEST_USER:-nobody}
TUID=$(id -u "$TU") && TGID=$(id -g "$TU") || xc_die "no such user $TU"
N=${PHANTOM_ITER:-200000}
# MOUNTED: tracefs, if this script had to mount it. BT: the bpftrace process that is running.
# PUB: the directory with the copy of bpf_caps that other accounts may execute. cleanup undoes
# all three, on every exit.
MOUNTED=""; BT=""; PUB=""
cleanup() {
  [[ -n $BT ]] && kill -INT "$BT" 2>/dev/null && wait "$BT" 2>/dev/null
  [[ -n $PUB ]] && rm -rf "$PUB"
  [[ -n $MOUNTED ]] && umount "$MOUNTED" 2>/dev/null
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP

# bpftrace needs tracefs for its tracepoints. Where it is mounted already, nothing is done.
if [[ ! -d /sys/kernel/tracing/events ]]; then
  mount -t tracefs nodev /sys/kernel/tracing || xc_die "cannot mount tracefs"
  MOUNTED=/sys/kernel/tracing
fi
for f in phantom_open argv_spoof bpf_caps; do
  gcc -O2 -Wall -Wextra -pthread -o "$W/$f" "$HERE/$f.c" || xc_die "build of $f failed"
done

# bt_start runs a bpftrace script in the background, with its output in a log. bpftrace prints
# "Attaching N probes..." once its program is compiled and it begins to attach. The function
# waits up to 30 s for that line and then one second more, so that the probes are live before
# the test program starts. A warning about RLIMIT is left out of the error message.
bt_start() {  # bt_start <script> <log>
  bpftrace "$1" -o "$2" 2>"$2.err" & BT=$!
  for _ in $(seq 1 60); do grep -qs Attaching "$2" && break; kill -0 "$BT" 2>/dev/null || break; sleep 0.5; done
  grep -qs Attaching "$2" || xc_die "bpftrace failed: $(grep -v RLIMIT "$2.err" | head -n3)"
  sleep 1
}
bt_stop() {   # SIGINT makes bpftrace print its maps; wait for that before reading the log
  sleep 1; kill -INT "$BT" 2>/dev/null
  for _ in $(seq 1 120); do kill -0 "$BT" 2>/dev/null || break; sleep 0.5; done
  kill -KILL "$BT" 2>/dev/null; wait "$BT" 2>/dev/null; BT=""
}

# Part 1. Two files in a private directory. phantom_open opens one name N times while a second
# thread keeps rewriting that name in memory. phantom.bt records, for every open, the name a
# hook at syscall entry reads, and the file the kernel really opened. phantom_open prints the
# truth as it measured it itself, with fstat on every descriptor.
echo "## 1. TOCTOU: syscall-entry hook vs opened file ($N opens, path flipped by a second thread)"
mkdir -m 0700 "$W/ph"; echo decoy > "$W/ph/phantom-decoy000"; echo secret > "$W/ph/phantom-SECRET00"
bt_start "$HERE/phantom.bt" "$W/phantom.log"
truth=$(cd "$W/ph" && "$W/phantom_open" "$N")
bt_stop
echo "$truth"
# The matrix bpftrace printed when it was stopped: @matrix[recorded at entry, really opened],
# 1 for SECRET00 and 0 for decoy000. The two cells off the diagonal are the opens that a hook
# at syscall entry puts under the wrong name.
python3 -I - "$W/phantom.log" <<'EOF'
import re, sys
m = {(int(a), int(b)): int(c) for a, b, c in re.findall(r"@matrix\[(\d), (\d)\]: (\d+)", open(sys.argv[1]).read())}
if not m:
    sys.exit("no @matrix in the bpftrace output; see " + sys.argv[1] + ".err")
tot = sum(m.values())
s_as_d, d_as_s = m.get((0, 1), 0), m.get((1, 0), 0)
print(f"sys_enter hook recorded: SECRET00={m.get((1,1),0)+d_as_s} decoy000={m.get((0,0),0)+s_as_d}")
print(f"opened-file view (fd -> struct file at sys_exit): SECRET00={m.get((1,1),0)+s_as_d} decoy000={m.get((0,0),0)+d_as_s}")
print(f"mislabelled by the sys_enter hook: {s_as_d + d_as_s} of {tot} "
      f"({100*(s_as_d+d_as_s)/max(tot,1):.2f}%): SECRET00 opened but decoy recorded={s_as_d}, decoy opened but SECRET00 recorded={d_as_s}")
EOF

# Part 2. argv_spoof overwrites its own arguments and its comm after the exec and then opens
# the marker file. argv_spoof.bt prints the arguments once at the exec and once more, read
# again, at the open: the second reading is the disguise.
echo; echo "## 2. argv/comm spoofing after exec"
: > "$W/spoof-marker"
bt_start "$HERE/argv_spoof.bt" "$W/spoof.log"
(cd "$W" && ./argv_spoof spoof-marker --db-password=NotARealSecret123)   # short argv: bpftrace buf() keeps 64 bytes
bt_stop
# bpftrace prints the argument buffer with its NUL separators as \x00. They are shown as
# spaces here.
grep -E '^(EXEC|OPEN) ' "$W/spoof.log" | sed 's/\\x00/ /g'

# Part 3. bpf_caps tries to load and attach a tracing program under seven sets of privileges
# and says what worked. TP is the id of a harmless tracepoint for it to attach to (the entry
# of getpid); it is read here because only root can read tracefs. The copy in PUB is where an
# unprivileged account can execute the program: W is closed to it.
echo; echo "## 3. Capabilities for a tracing program, and bpf_probe_write_user"
TP=$(cat /sys/kernel/tracing/events/syscalls/sys_enter_getpid/id) || xc_die "no tracepoint id"
PUB=$(mktemp -d /tmp/xcsec-bin.XXXXXX); chmod 0755 "$PUB"; install -m 0755 "$W/bpf_caps" "$PUB/bpf_caps"
# A second observer for this part: every BPF_PROG_LOAD call on the host (command 5 of bpf()),
# by user id, program name and result. It shows what a sensor on the syscall tracepoints would
# see of other programs being loaded.
cat > "$W/bpfload.bt" <<'EOF'
tracepoint:syscalls:sys_enter_bpf /args->cmd == 5/ { @start[tid] = 1; }
tracepoint:syscalls:sys_exit_bpf /@start[tid]/ { @prog_load[uid, comm, args->ret >= 0 ? "ok" : "failed"] = count(); delete(@start[tid]); }
EOF
# bpftrace 0.19 and later write a tracepoint argument as args.name, older versions as
# args->name. The script is adapted to the version that is installed.
ver=$(bpftrace --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+' | head -n1); [[ ${ver%%.*} -gt 0 || ${ver#*.} -ge 19 ]] && sed -i 's/args->/args./g' "$W/bpfload.bt"
# If the kernel's audit system is enabled, the time is noted, so that the AUDIT_BPF records of
# this part can be looked up afterwards.
AUD=0
if auditctl -s 2>/dev/null | grep -q '^enabled 1'; then AUD=1; ATS=("$(LC_ALL=C date +%x)" "$(date +%H:%M:%S)"); sleep 1; fi
bt_start "$W/bpfload.bt" "$W/bpfload.log"
# run_as runs bpf_caps under one set of privileges, given as setpriv options, and prints its
# one line of output behind a label.
run_as() {  # run_as <label> <setpriv args...>
  local label=$1; shift
  printf '%-44s %s\n' "$label" "$(setpriv "$@" -- "$PUB/bpf_caps" "$TP" 2>&1)"
}
# The seven sets, from most to least: root; root without CAP_SYS_ADMIN; an account with the
# two capabilities; the same with the restrictions of yelloweye.service (no new privileges, a
# bounding set of just the two); each capability alone; none.
run_as "root (all capabilities)"                    --reuid=0
run_as "root without CAP_SYS_ADMIN"                 --bounding-set=-sys_admin --inh-caps=-sys_admin
run_as "uid $TUID + CAP_BPF + CAP_PERFMON"         --reuid="$TUID" --regid="$TGID" --clear-groups --inh-caps=+bpf,+perfmon --ambient-caps=+bpf,+perfmon
run_as "uid $TUID, yelloweye.service privilege model" --reuid="$TUID" --regid="$TGID" --clear-groups --no-new-privs --bounding-set=-all,+bpf,+perfmon --inh-caps=+bpf,+perfmon --ambient-caps=+bpf,+perfmon
run_as "uid $TUID + CAP_BPF only"                  --reuid="$TUID" --regid="$TGID" --clear-groups --inh-caps=+bpf --ambient-caps=+bpf
run_as "uid $TUID + CAP_PERFMON only"              --reuid="$TUID" --regid="$TGID" --clear-groups --inh-caps=+perfmon --ambient-caps=+perfmon
run_as "uid $TUID, no capabilities"                --reuid="$TUID" --regid="$TGID" --clear-groups
bt_stop
echo; echo "BPF_PROG_LOAD calls seen by a sys_enter/exit_bpf tracepoint observer (uid, comm, result):"
grep '@prog_load' "$W/bpfload.log" | sed 's/^/  /'
# With auditing enabled the kernel writes a record for every program that is loaded. No audit
# rule is needed for that.
if [[ $AUD == 1 ]]; then
  sleep 1
  loads=$(LC_ALL=C ausearch -m BPF -ts "${ATS[@]}" 2>/dev/null | grep -c 'op=LOAD')
  echo "AUDIT_BPF records with op=LOAD in the same window (no audit rule needed): $loads"
else
  echo "AUDIT_BPF check skipped: kernel audit not enabled with a daemon"
fi
# The kernel logs a warning when a program that uses bpf_probe_write_user is loaded.
grep -q 'bpf_probe_write_user' <(dmesg 2>/dev/null) && echo "dmesg: kernel warned about a program using bpf_probe_write_user"
# Part 4. The exposure score systemd computes for the naive unit and for the hardened one.
# Then systemd-analyze verify on the hardened unit, with ExecStart replaced by a program that
# exists on this host: the path in the template does not.
if command -v systemd-analyze >/dev/null; then
  echo; echo "## 4. systemd unit exposure (systemd-analyze security --offline=yes; lower is better)"
  for u in yelloweye-naive.service yelloweye.service; do
    systemd-analyze security --offline=yes --no-pager "$HERE/$u" 2>/dev/null | tail -n1 | sed 's/^→ /  /'
  done
  t=$(mktemp -d "$W/verify.XXXXXX")
  sed 's|^ExecStart=.*|ExecStart=/usr/bin/true|' "$HERE/yelloweye.service" > "$t/yelloweye.service"
  if systemd-analyze verify "$t/yelloweye.service" >/dev/null 2>&1; then echo "  systemd-analyze verify yelloweye.service: clean (ExecStart swapped for /usr/bin/true)"
  else echo "  systemd-analyze verify yelloweye.service: FAILED"; systemd-analyze verify "$t/yelloweye.service" 2>&1 | head -n5 | sed 's/^/    /'; fi
fi
# The facts about this host that decide the results above.
echo; echo "kernel $(uname -r); lockdown: $(cat /sys/kernel/security/lockdown 2>/dev/null || echo 'securityfs not mounted'); LSMs: $(cat /sys/kernel/security/lsm 2>/dev/null)"
echo "kernel.unprivileged_bpf_disabled=$(sysctl -n kernel.unprivileged_bpf_disabled) kernel.perf_event_paranoid=$(sysctl -n kernel.perf_event_paranoid)"
