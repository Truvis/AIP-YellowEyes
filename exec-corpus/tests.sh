#!/usr/bin/env bash
# tests.sh: start each corpus target once. harness.sh runs this, under strace when available.
# Targets are copies of /usr/bin/true at $XC_BASE/bin/mark-TNN. A test whose prerequisite is
# missing (no python3, no static launcher...) is skipped; the scorer reports it as "not run".
# Refuses to run unless XC_BASE passes the same ownership/permission checks as build.sh.
# No -e: a launcher that fails (a call this C library or kernel does not have) must not keep
# the tests after it from running. The scorer tells from the logs which tests ran.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib/xcbase.sh
. "$HERE/lib/xcbase.sh"
xc_secure_base check
B=$XC_BASE/bin
L=$XC_BASE/launch
for d in "$B" "$L"; do why=$(xc_check_dir "$d" base) || xc_die "unsafe: $why"; done
[[ -x $L/launcher ]] || xc_die "run build.sh first ($L/launcher is missing)"
export XC_BASE
# PATH begins with the directory of the targets. The tests that search PATH (execvp, execlp,
# posix_spawnp) find them there.
export PATH="$B:/usr/bin:/bin:/usr/sbin:/sbin"

# T01 to T14: one way of starting a program each, from the C library or the kernel. The list
# is in src/launcher.c.
for n in 01 02 03 04 05 06 07 08 09 10 11 12 13 14; do
  "$L/launcher" "$n"
done

for n in 24 25 26; do "$L/launcher" "$n"; done                         # T24 #! script, T25 vfork, T26 execveat relative
[[ -x $L/launcher_static ]] && "$L/launcher_static"                    # T15 static binary -> execve
[[ -x $L/goexec ]] && "$L/goexec"                                      # T16 Go os/exec
if command -v python3 >/dev/null 2>&1; then
  python3 -I -c 'import subprocess, sys; subprocess.run([sys.argv[1] + "/mark-T17", "MARK-T17"])' "$B"                                    # T17
  python3 -I -c 'import os, sys; p = os.posix_spawn(sys.argv[1] + "/mark-T18", ["mark-T18", "MARK-T18"], dict(os.environ)); os.waitpid(p, 0)' "$B"  # T18
fi
env "$B/mark-T19" MARK-T19                                             # T19 coreutils env (execvp)
timeout 5 "$B/mark-T20" MARK-T20                                       # T20 coreutils timeout (execvp)
echo MARK-T21 | xargs "$B/mark-T21"                                    # T21 findutils xargs
bash -c "$B/mark-T22 MARK-T22"                                         # T22 bash -c (control)

# T23: the dynamic loader invoked directly. Find this architecture's loader.
LDSO=""
for cand in /lib64/ld-linux-x86-64.so.2 /lib/ld-linux-aarch64.so.1 /lib64/ld64.so.2 /lib/ld64.so.1 /lib/ld-linux-armhf.so.3; do
  [[ -x $cand ]] && { LDSO=$cand; break; }
done
if [[ -z $LDSO ]] && command -v readelf >/dev/null 2>&1; then
  LDSO=$(readelf -l /usr/bin/true 2>/dev/null | sed -n 's/.*program interpreter: \(.*\)\]/\1/p')
fi
[[ -n $LDSO ]] && "$LDSO" "$B/mark-T23" MARK-T23
command -v unshare >/dev/null && unshare --pid --fork "$B/mark-T27" MARK-T27   # T27 new PID namespace
[[ -x $L/launcher_musl ]] && "$L/launcher_musl" 28                       # T28 musl static binary -> execve
exit 0
