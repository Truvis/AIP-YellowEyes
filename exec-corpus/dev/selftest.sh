#!/usr/bin/env bash
# dev/selftest.sh: prove harness.sh leaves the host exactly as it found it.
# LAB VM ONLY. It plants a no-op preload library and test audit rules (one of them
# an execve rule with its own key, as a compliance baseline would have), runs the
# harness in several modes including a Ctrl-C mid-run, and compares a fingerprint
# of /etc/ld.so.preload, /etc/snoopy.ini and the audit rule list before and after.
# It restores the pre-selftest state at the end.
# No -e: every check prints PASS or FAIL, and the block at the end has to run in any case to
# put the host back.
set -uo pipefail
HERE=$(cd "$(dirname "$0")/.." && pwd)
AUDITCTL=$(command -v auditctl)
PASS=0; FAIL=0
ok()  { printf 'PASS  %s\n' "$*"; PASS=$((PASS+1)); }
bad() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL+1)); }
[[ $(id -u) -eq 0 ]] || { echo "run as root on a lab VM" >&2; exit 1; }
XB=${XC_BASE:-/var/lib/exec-corpus}   # outputs go directly under the validated base
[[ -x $XB/launch/launcher ]] || { echo "run build.sh first" >&2; exit 1; }

# fingerprint: the host state the harness may touch: mode, owner and checksum of the two files
# (or the fact that one does not exist), and the list of audit rules. It is compared as text
# before and after every run.
fingerprint() {
  local f
  for f in /etc/ld.so.preload /etc/snoopy.ini; do
    if [[ -e $f ]]; then printf '%s %s %s\n' "$f" "$(stat -c '%a %U:%G' "$f")" "$(sha256sum < "$f" | cut -d' ' -f1)"
    else echo "$f absent"; fi
  done
  "$AUDITCTL" -l 2>/dev/null
}
# totals: the totals of a run from its results.json, as observer=count. None stands for an
# observer that did not run.
totals() { python3 -I -c 'import json,sys; t=json.load(open(sys.argv[1]))["totals"]; print(" ".join(f"{k.split()[0]}={v}" for k,v in t.items()))' "$1/results.json"; }
check_same() {  # check_same <label>
  if [[ "$(fingerprint)" == "$BASE" ]]; then ok "$1: host state restored"
  else bad "$1: host state differs"; diff <(echo "$BASE") <(fingerprint) | sed 's/^/      /'; fi
  if pgrep -x bpftrace >/dev/null; then bad "$1: bpftrace still running"; else ok "$1: no observer left running"; fi
  if "$AUDITCTL" -l 2>/dev/null | grep -q 'key=xc[0-9]'; then bad "$1: harness audit rule left behind"; else ok "$1: no harness audit rule left"; fi
}
expect() {  # expect <label> <results dir> <regex the totals line must match>
  local t; t=$(totals "$2" 2>/dev/null)
  if [[ $t =~ $3 ]]; then ok "$1: totals [$t]"; else bad "$1: totals [$t] did not match /$3/"; fi
}

# ---- save pre-selftest state, plant realistic host state ----------------------------------------
# The state from before the selftest is saved first; the last block puts it back. Then a host
# state as a real host might have it is planted: a preload library that does nothing, a marker
# line in snoopy.ini, a watch rule and an execve rule with keys of their own. BASE is the
# fingerprint every run has to restore.
ORIG=$(mktemp -d /tmp/xc-selftest.XXXXXX)
for f in /etc/ld.so.preload /etc/snoopy.ini; do [[ -e $f ]] && cp -a "$f" "$ORIG/"; done
"$AUDITCTL" -l > "$ORIG/rules.txt" 2>/dev/null

printf 'void xc_noop(void) {}\n' > "$ORIG/noop.c"
gcc -shared -fPIC -o /usr/local/lib/libxcnoop.so "$ORIG/noop.c" && chmod 644 /usr/local/lib/libxcnoop.so
printf '/usr/local/lib/libxcnoop.so\n' > /etc/ld.so.preload && chmod 644 /etc/ld.so.preload
[[ -e /etc/snoopy.ini ]] && printf '\n; selftest marker line\n' >> /etc/snoopy.ini
"$AUDITCTL" -w /etc/passwd -p wa -k st_watch >/dev/null
"$AUDITCTL" -a always,exit -F arch=b64 -S execve -k st_exec >/dev/null
BASE=$(fingerprint)

# A: everything available, pre-existing preload + execve audit rule with another key
OUT=$XB/st-A bash "$HERE/harness.sh" >/dev/null 2>&1
check_same "A full run"
expect "A full run" $XB/st-A 'strace=30 auditd=30 eBPF=30 eBPF=30 snoopy=8'

# B1: snoopy already deployed on the host -> left alone
printf '/usr/local/lib/libxcnoop.so\n%s\n' "$(find /usr/lib /usr/lib64 -maxdepth 3 -name libsnoopy.so | head -n1)" > /etc/ld.so.preload
BASE=$(fingerprint)
OUT=$XB/st-B1 bash "$HERE/harness.sh" >/dev/null 2>&1
check_same "B1 snoopy already deployed"
expect "B1 snoopy already deployed" $XB/st-B1 'snoopy=None'
# B2: same, forced
OUT=$XB/st-B2 FORCE_SNOOPY=1 bash "$HERE/harness.sh" >/dev/null 2>&1
check_same "B2 FORCE_SNOOPY"
expect "B2 FORCE_SNOOPY" $XB/st-B2 'snoopy=8'
printf '/usr/local/lib/libxcnoop.so\n' > /etc/ld.so.preload; BASE=$(fingerprint)

# C: audit locked (enabled 2) and audit disabled (enabled 0), via a fake auditctl
# A stand-in auditctl that answers the status question with "enabled 2" (locked) or "enabled
# 0" (off) and fails for everything else. With it first in PATH the harness has to leave audit
# alone.
FAKE=$(mktemp -d /tmp/xc-fake.XXXXXX)
for en in 2 0; do
  printf '#!/bin/sh\n[ "$1" = "-s" ] && { echo "enabled %s"; echo "pid 4242"; exit 0; }\nexit 1\n' "$en" > "$FAKE/auditctl"
  chmod +x "$FAKE/auditctl"
  OUT=$XB/st-C$en PATH="$FAKE:$PATH" bash "$HERE/harness.sh" >/dev/null 2>"$ORIG/st-C$en.err"
  check_same "C audit enabled=$en"
  expect "C audit enabled=$en" "$XB/st-C$en" 'strace=30 auditd=None eBPF=30 eBPF=30 snoopy=8'
done

# D: no bpftrace, no strace on PATH -> truth falls back to auditd
# A bin directory with links to everything in /usr/bin except bpftrace and strace.
mkdir -p "$FAKE/bin"
for b in /usr/bin/*; do n=${b##*/}; [[ $n == bpftrace || $n == strace ]] || ln -sf "$b" "$FAKE/bin/$n"; done
OUT=$XB/st-D PATH="$FAKE/bin:/usr/sbin" bash "$HERE/harness.sh" >/dev/null 2>"$ORIG/st-D.err"
check_same "D no bpftrace/strace"
expect "D no bpftrace/strace" $XB/st-D 'strace=None auditd=30 eBPF=None eBPF=None snoopy=8'

# E: interrupted while the observers are live. A terminal Ctrl-C sends SIGINT to the whole
# foreground process group; a service stop or kill sends SIGTERM. Launched through python in
# its own session with SIGINT reset to default: bash starts background jobs with SIGINT
# ignored, and an ignored signal cannot be trapped, which would make this test meaningless.
for sig in INT TERM; do
  PGID=$(python3 -I -c '
import os, signal, subprocess, sys
p = subprocess.Popen(["bash", sys.argv[1]], env=dict(os.environ, OUT=sys.argv[2]),
                     stdout=subprocess.DEVNULL, stderr=open(sys.argv[3], "w"), start_new_session=True,
                     preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))
print(p.pid)' "$HERE/harness.sh" "$XB/st-E$sig" "$ORIG/st-E$sig.err")
  # Wait for the moment in which the harness has snoopy in /etc/ld.so.preload: that is when an
  # interruption could do the most damage. Then the signal goes to the whole process group.
  for _ in $(seq 1 80); do grep -qs libsnoopy /etc/ld.so.preload && break; sleep 0.25; done
  if grep -qs libsnoopy /etc/ld.so.preload; then ok "E $sig: signalled while snoopy was live in /etc/ld.so.preload"
  else bad "E $sig: never saw the live window"; fi
  kill "-$sig" -- "-$PGID" 2>/dev/null
  for _ in $(seq 1 60); do kill -0 "$PGID" 2>/dev/null || break; sleep 0.5; done
  check_same "E $sig mid-run"
  if grep -q 'interrupted; restoring host state' "$ORIG/st-E$sig.err"; then ok "E $sig: harness trapped the signal"
  else bad "E $sig: no interrupt message"; fi
  if [[ -e $XB/st-E$sig/results.json ]]; then bad "E $sig: run was not actually interrupted"; else ok "E $sig: run aborted before scoring"; fi
done

# ---- put the host back exactly as it was before the selftest -----------------------------------
"$AUDITCTL" -D -k st_watch >/dev/null; "$AUDITCTL" -D -k st_exec >/dev/null
for f in ld.so.preload snoopy.ini; do
  if [[ -e $ORIG/$f ]]; then cp -a "$ORIG/$f" "/etc/$f"; else rm -f "/etc/$f"; fi
done
rm -f /usr/local/lib/libxcnoop.so; rm -rf "$FAKE"
if [[ "$("$AUDITCTL" -l 2>/dev/null)" == "$(cat "$ORIG/rules.txt")" ]]; then ok "selftest cleanup: audit rules back to pre-selftest"; else bad "selftest cleanup: audit rules differ"; fi
rm -rf "$ORIG" "$XB"/st-*
printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]
