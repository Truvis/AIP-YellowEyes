#!/usr/bin/env bash
# sensor-systemd.sh: the unit file and the installer under a real systemd.
#
# LAB VM ONLY: root, python3, util-linux (unshare, nsenter), and the systemd package
# installed. systemd need not be what the host boots with: the test starts its own, as PID 1
# of fresh PID, mount, cgroup, UTS, IPC and network namespaces. Its root is an overlay of the
# host's root whose every write lands in a tmpfs; /proc/sys and /sys are read-only in there
# and no unit of the host's image is started. Nothing on the host changes, and when the test
# ends, the kernel ends every process of the guest with its PID 1.
#
# What that buys: sensor/install.sh and sensor/yelloweyed.service run for real, against the
# service manager they were written for.
#   1 install          --dry-run changes nothing, --enable installs and starts the service
#   2 the service      notify and watchdog, the account, capabilities dropped after loading,
#                      the bounding set, seccomp, journal priorities, files and their modes,
#                      the exposure systemd-analyze computes
#   3 signals          systemctl kill -s USR1 and USR2 reach both processes and end neither
#   4 the journal      journald restarted, killed, frozen and stopped for good under the
#                      running service
#   5 restart rules    a start that cannot succeed is not retried; a killed daemon, a killed
#                      loader and a frozen daemon (the watchdog) are
#   6 older systemd    the system-call filter as systemd 245 (Ubuntu 20.04) and 239 (RHEL 8)
#                      define "@system-service", staged by taking away the calls they lack;
#                      and the service as root with CAP_SYS_ADMIN (install.sh --as-root), which
#                      is what the installer sets up where systemd cannot give an account
#                      CAP_BPF and CAP_PERFMON
#   7 syslog           (with rsyslog installed) --syslog unixgram:/dev/log from inside the unit's
#                      sandbox: into the journal and on to rsyslog; rsyslog stopped for two
#                      seconds, to show the queue journald hands over through; then a burst
#                      of 60,000 events down each path a host offers: through journald, to a
#                      socket rsyslog reads itself, over TCP to rsyslog on the loopback address,
#                      and through the journal with rsyslog reading it, as RHEL sets it up
#   8 life cycle       reinstall over the running service, stop, uninstall
#
# One thing differs from a real host: the service sits in the guest's PID namespace, not the
# host's. The sensor says so (PidNamespace own, a doctor warning). That is the case of a
# container started without the host's PID namespace, and it is tested here as such.
#
#   sudo ./sensor-security/sensor-systemd.sh > sensor-systemd.md
#   KEEP=1 leaves the guest running for a look (the last lines say how to enter and end it)
#
# Exit code: 0 all pass, 1 a row failed. Rows this host cannot stage are SKIPPED with the reason.
# No -e on purpose: every check prints a row and the script goes on. umask 077: the work files
# stay private.
set -uo pipefail
umask 077
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=../lib/xcbase.sh
. "$HERE/../lib/xcbase.sh"
[[ $(id -u) -eq 0 ]] || xc_die "run as root on a lab VM"
xc_kit_check "$HERE/.."
xc_secure_base create
# No other sensor may run: the checks count the sensor's processes by name, and the last row
# wants none left on the host.
xc_require_no_sensor
T=$(xc_fresh_dir "$XC_BASE/systemd")
KIT=$(cd "$HERE/../.." && pwd)
SENSOR=$KIT/sensor
[[ -x $SENSOR/bin/yelloweyed && -x $SENSOR/bin/ye-kern && -f $SENSOR/install.sh ]] || xc_die "$SENSOR is not a built sensor: run sensor/build.sh"
{ command -v unshare && command -v nsenter && command -v python3; } >/dev/null || xc_die "unshare, nsenter (util-linux) and python3 are required"
# FAILS and SKIPS count rows. INIT is the guest's PID 1 as the host numbers it, UNSHARE the
# unshare process that is its parent, CG the cgroup the guest lives in.
FAILS=0; SKIPS=0; INIT=""; UNSHARE=""; CG=""
log() { printf 'systemd: %s\n' "$*" >&2; }
# row <PASS|FAIL|SKIPPED> <check> <detail>: one line of the result table. A vertical bar in
# the detail would break the table and is replaced by a slash.
row() {
  local s=$1; shift
  printf '| %s | %s | %s |\n' "$1" "$s" "${2//|//}"
  [[ $s == FAIL ]] && FAILS=$((FAILS + 1)); [[ $s == SKIPPED ]] && SKIPS=$((SKIPS + 1)); return 0
}
# gin <command...>: run a command inside the guest
# nsenter joins every namespace of the guest's PID 1 and takes its root and its working
# directory. env -i gives the command a clean environment: a fixed PATH, no pager and no
# colours, so that what the tools print can be compared as text.
gin() {
  nsenter --target "$INIT" --mount --pid --cgroup --uts --ipc --net --root --wd \
    env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/root TERM=dumb container=yensd SYSTEMD_PAGER='' SYSTEMD_COLORS=0 "$@"
}
# guest_down kills the guest's PID 1. The kernel then ends every process of that PID
# namespace. The function waits up to 5 s for the unshare process and removes the guest's
# cgroup directories, innermost first.
guest_down() {
  [[ -n $INIT ]] && kill -KILL "$INIT" 2>/dev/null
  for _ in $(seq 1 50); do [[ -n $UNSHARE ]] && kill -0 "$UNSHARE" 2>/dev/null || break; sleep 0.1; done
  [[ -n $UNSHARE ]] && kill -KILL "$UNSHARE" 2>/dev/null
  INIT=""; UNSHARE=""
  if [[ -n $CG && -d $CG ]]; then sleep 0.3; find "$CG" -depth -type d -exec rmdir {} \; 2>/dev/null; fi
}
cleanup() { [[ -z ${KEEP:-} ]] && guest_down; }
trap cleanup EXIT
trap 'exit 130' INT TERM

# U is the unit under test. show <property> prints one property of it as the guest's systemd
# has it. mainpid is the unit's main process, numbered as the guest sees it.
U=yelloweyed
show() { gin systemctl show "$U" -p "$1" --value 2>/dev/null; }
mainpid() { show MainPID; }
# procs: how many of the sensor's two programs run in the guest
procs() { gin sh -c 'pgrep -x "yelloweyed|ye-kern" | wc -l'; }
# status <pid-in-guest> <field>: a line of /proc/PID/status, value only
pstat() { gin sh -c "grep '^$2:' /proc/$1/status" 2>/dev/null | cut -f2- | tr '\t' ' ' | sed 's/ *$//'; }
# jsince <seconds>: the service's journal lines of the last seconds, message only
jsince() { gin journalctl -u "$U" --no-pager -o cat --since "-${1}s" 2>/dev/null; }
# jhas <seconds> <text>: one of those lines contains the text. Not "jsince | grep -q": with
# pipefail, grep leaving at the first match makes journalctl's broken pipe the pipeline's result.
jhas() { local out; out=$(jsince "$1"); grep -q -- "$2" <<<"$out"; }
# waitfor <seconds> <command...>: until the command succeeds
waitfor() { local n=$(($1 * 5)); shift; for _ in $(seq 1 "$n"); do "$@" >/dev/null 2>&1 && return 0; sleep 0.2; done; return 1; }
active() { [[ $(gin systemctl is-active "$U" 2>/dev/null) == active ]]; }
# up: the service is active and its two programs, no more and no fewer, are there
up() { active && [[ $(procs) -eq 2 ]]; }
# journald_new <pid>: systemd has noticed that journald died and another one is up
journald_new() { local now; now=$(gin systemctl show systemd-journald -p MainPID --value 2>/dev/null); [[ -n $now && $now != 0 && $now != "$1" && $(gin systemctl is-active systemd-journald 2>/dev/null) == active ]]; }
pid_changed() { local now; now=$(mainpid); [[ -n $now && $now != 0 && $now != "$1" ]]; }
# beat <key>: a field of the service's last heartbeat ("" if there is none), read through the guest's root
beat() {
  python3 -I -c '
import glob, json, sys
last = None
for f in sorted(glob.glob(sys.argv[1] + "/events-*.json")):
    for line in open(f, encoding="utf-8", errors="replace"):
        if "\"SensorHeartbeat\"" in line:
            last = line
try:
    print(json.loads(json.loads(last)["AdditionalFields"]).get(sys.argv[2], ""))
except Exception:
    print("")' "/proc/$INIT/root/var/log/yelloweye" "$1"
}
# nevents: the number of lines in the service's event files, read from the host through the
# guest's root.
# journal_all <start|stop>: journald together with its two sockets. Stopping the service alone
# would not do: the first message on a socket would start it again.
# dropin <text>: write a drop-in for the unit (printf %b turns \n into line feeds) and have
# systemd read it. no_dropin takes it away again and clears a failed state.
nevents() { cat "/proc/$INIT/root/var/log/yelloweye"/events-*.json 2>/dev/null | wc -l; }
journal_all() { gin systemctl "$1" systemd-journald.socket systemd-journald-dev-log.socket systemd-journald.service >/dev/null 2>&1; }
dropin() { gin sh -c "mkdir -p /etc/systemd/system/$U.service.d && printf '%b' '$1' > /etc/systemd/system/$U.service.d/test.conf && systemctl daemon-reload"; }
no_dropin() { gin sh -c "rm -f /etc/systemd/system/$U.service.d/test.conf; systemctl daemon-reload; systemctl reset-failed $U 2>/dev/null; true"; }

# ---- the guest ---------------------------------------------------------------------------
# inside.sh is the first program of the new namespaces. Its text is a here document: the
# comments in it belong to that script.
cat > "$T/inside.sh" <<'INSIDE'
#!/usr/bin/env bash
# PID 1 of the new namespaces: build the root, then become systemd. $1: a directory to mount on.
set -eu
umask 022          # the guest's root takes its mode from the directory made here
M=$1
mount -t tmpfs -o size=2g,mode=0755 tmpfs "$M"
mkdir "$M/upper" "$M/work" "$M/root"
mount -t overlay overlay -o "lowerdir=/,upperdir=$M/upper,workdir=$M/work" "$M/root"
R=$M/root
mount -t tmpfs -o mode=0755,nosuid,nodev tmpfs "$R/run"
mkdir "$R/run/hostproc"; mount --bind /proc "$R/run/hostproc"            # the host's /proc, for --procfs
mount -t proc proc "$R/proc"
# net.unix.max_dgram_qlen is how many datagrams a unix socket holds for a reader that is behind.
# The kernel's value is 10; systemd as PID 1 of a real host raises it to 512 at boot. The value
# belongs to the network namespace, this one is new, and the guest's systemd cannot write it once
# /proc/sys is read-only: so it is set here, to what the hosts this test stands for have. Every
# socket made from now on has it, the one between journald and rsyslog included.
echo 512 > "$R/proc/sys/net/unix/max_dgram_qlen"
mount --bind "$R/proc/sys" "$R/proc/sys" && mount -o remount,ro,bind "$R/proc/sys"   # no other sysctl of the guest can be written, none reaches the host
mount -t sysfs -o ro,nosuid,nodev,noexec sysfs "$R/sys"
mount -t cgroup2 -o nosuid,nodev,noexec cgroup2 "$R/sys/fs/cgroup"
mount -t bpf bpf "$R/sys/fs/bpf" 2>/dev/null || true
mount -t tmpfs -o mode=0755,nosuid tmpfs "$R/dev"
for n in null zero full random urandom tty; do : > "$R/dev/$n"; mount --bind "/dev/$n" "$R/dev/$n"; done
: > "$R/dev/console"; mount --bind /dev/null "$R/dev/console"
mkdir "$R/dev/pts" "$R/dev/shm" "$R/dev/mqueue"
mount -t devpts -o newinstance,ptmxmode=0666,mode=0620,gid=5 devpts "$R/dev/pts"; ln -s pts/ptmx "$R/dev/ptmx"
mount -t tmpfs -o mode=1777,nosuid,nodev tmpfs "$R/dev/shm"
ln -s /proc/self/fd "$R/dev/fd"; ln -s /proc/self/fd/0 "$R/dev/stdin"; ln -s /proc/self/fd/1 "$R/dev/stdout"; ln -s /proc/self/fd/2 "$R/dev/stderr"
mount -t tmpfs -o mode=1777,nosuid,nodev tmpfs "$R/tmp"
: > "$R/etc/fstab"; [[ -e $R/etc/crypttab ]] && : > "$R/etc/crypttab"
# A target of the test's own, so that nothing the host image has enabled is started; and what
# would reach the one kernel both share is masked by name on top of that.
cat > "$R/etc/systemd/system/yetest.target" <<'UNIT'
[Unit]
Description=yelloweye unit test target
Wants=systemd-journald.service
After=systemd-journald.service
AllowIsolate=yes
UNIT
for u in auditd.service apparmor.service systemd-sysctl.service systemd-modules-load.service systemd-udevd.service systemd-udevd-kernel.socket systemd-udevd-control.socket \
         systemd-udev-trigger.service kmod-static-nodes.service systemd-binfmt.service systemd-random-seed.service systemd-timesyncd.service systemd-networkd.service \
         systemd-resolved.service systemd-logind.service systemd-journald-audit.socket systemd-pstore.service ufw.service firewalld.service snapd.service snapd.socket \
         cloud-init.service cloud-init-local.service cloud-config.service cloud-final.service lvm2-monitor.service multipathd.service mdmonitor.service iscsid.service \
         open-iscsi.service plymouth-start.service plymouth-read-write.service selinux-autorelabel-mark.service docker.service docker.socket containerd.service \
         getty@tty1.service console-getty.service systemd-remount-fs.service systemd-machine-id-commit.service; do
  ln -sf /dev/null "$R/etc/systemd/system/$u"
done
hostname yensd 2>/dev/null || true
cd "$R"; mkdir -p .old; pivot_root . .old; cd /; umount -l /.old; rmdir /.old 2>/dev/null || true
export container=yensd
exec /usr/lib/systemd/systemd --system --unit=yetest.target --log-level=info --log-target=journal --show-status=false
INSIDE
# guest_boot: start the guest; on failure WHY says why. Not to be called in a subshell: it sets INIT, UNSHARE and CG.
# The order: check what the guest needs (systemd, overlay, cgroup2, permission to create
# namespaces); make a cgroup for it; start unshare with inside.sh from a subshell that has
# moved itself into that cgroup; find the child of unshare that has become systemd; wait until
# that systemd says it is running. "degraded", which means that some unit failed, counts as
# started too.
WHY=""
guest_boot() {
  WHY=""
  [[ -x /usr/lib/systemd/systemd ]] || WHY="systemd is not installed (/usr/lib/systemd/systemd)"
  grep -qw overlay /proc/filesystems || WHY="this kernel has no overlay filesystem"
  local cgroot; cgroot=$(awk '$3 == "cgroup2" {print $2; exit}' /proc/mounts)
  [[ -n $cgroot ]] || WHY="no cgroup2 filesystem is mounted"
  unshare --mount --pid --fork --cgroup --uts --ipc --net true 2>/dev/null || WHY="this host does not let the test create namespaces"
  [[ -n $WHY ]] && return 1
  CG=$cgroot/yensd.$$; mkdir "$CG" || { WHY="cannot create $CG"; return 1; }
  mkdir "$T/mnt"
  # The subshell enters the new cgroup before it becomes unshare, so the guest's cgroup
  # namespace has that cgroup as its root. --kill-child: if unshare dies, its child, the guest's
  # PID 1, is killed with it. setsid takes the guest out of this script's session.
  ( echo "$BASHPID" > "$CG/cgroup.procs"
    exec setsid unshare --mount --pid --fork --cgroup --uts --ipc --net --propagation private --kill-child /bin/bash "$T/inside.sh" "$T/mnt" ) > "$T/console.log" 2>&1 &
  UNSHARE=$!
  for _ in $(seq 1 100); do
    kill -0 "$UNSHARE" 2>/dev/null || { WHY="the guest ended while starting: $(tail -n 3 "$T/console.log" | tr '\n' ' ')"; return 1; }
    local c; c=$(awk '{print $1}' "/proc/$UNSHARE/task/$UNSHARE/children" 2>/dev/null)
    if [[ -n $c && $(cat "/proc/$c/comm" 2>/dev/null) == systemd ]]; then INIT=$c; break; fi
    sleep 0.2
  done
  [[ -n $INIT ]] || { WHY="no systemd after 20 s: $(tail -n 3 "$T/console.log" | tr '\n' ' ')"; return 1; }
  local s=""
  for _ in $(seq 1 100); do
    s=$(gin systemctl is-system-running 2>/dev/null || true)
    case $s in running|degraded) return 0;; esac
    sleep 0.3
  done
  WHY="systemd did not finish starting: '$s'"; return 1
}

echo "# The unit and the installer under a real systemd"
echo
echo "Host: $(uname -r), $(/usr/lib/systemd/systemd --version 2>/dev/null | head -n 1). Sensor: $("$SENSOR/bin/yelloweyed" --version 2>/dev/null)."
echo
echo "| Check | Result | Detail |"
echo "|---|---|---|"
# The host's value is noted before the guest starts. Part 7 checks that it is still the same.
HOSTQ=$(cat /proc/sys/net/unix/max_dgram_qlen 2>/dev/null)
if ! guest_boot; then
  row SKIPPED "the unit under a real systemd" "$WHY"
  echo; echo "Failures: $FAILS. Skipped: $SKIPS."; exit 0
fi
log "guest systemd is up (its PID 1 is $INIT on the host)"
row "$([[ $(gin cat /proc/1/comm) == systemd && -z $(xc_other_sensor) && ! -e /etc/systemd/system/yetest.target ]] && echo PASS || echo FAIL)" \
  "a systemd of the test's own runs as PID 1 of fresh namespaces; the host is not touched" \
  "$(gin systemctl --version | head -n 1 | cut -d' ' -f1-2), state $(gin systemctl is-system-running 2>/dev/null), sees itself as $(gin systemd-detect-virt 2>/dev/null); units running: $(gin systemctl list-units --type=service --state=running --no-legend --no-pager | awk '{print $1}' | tr '\n' ' ')"

log "1 install"
gin sh -c "cd '$SENSOR' && ./install.sh --dry-run" > "$T/dry.txt" 2>&1; rc=$?
row "$([[ $rc -eq 0 ]] && grep -q 'dry run, nothing was changed' "$T/dry.txt" && grep -q 'live test: network .*the event arrived' "$T/dry.txt" && ! gin test -e /etc/systemd/system/$U.service && ! gin test -e /usr/local/lib/yelloweye && echo PASS || echo FAIL)" \
  "install.sh --dry-run: the doctor runs with its live test, nothing is installed" "exit $rc; $(grep -m1 'result:' "$T/dry.txt" | sed 's/^install: *//'); $(tail -n 1 "$T/dry.txt" | cut -c1-90)"
gin sh -c "cd '$SENSOR' && ./install.sh --enable" > "$T/install.txt" 2>&1; rc=$?
row "$([[ $rc -eq 0 ]] && active && [[ $(gin systemctl is-enabled $U 2>/dev/null) == enabled ]] && grep -q 'yelloweyed is running' "$T/install.txt" && ! grep -q -- '--force' "$T/install.txt" && echo PASS || echo FAIL)" \
  "install.sh --enable: installed, enabled, started, and the installer saw it come up" "exit $rc; unit $(gin systemctl is-active $U 2>/dev/null), $(gin systemctl is-enabled $U 2>/dev/null); $(tail -n 1 "$T/install.txt" | cut -c1-110)"
# Without a running service nothing below can be tested: the run ends here with a failure.
if ! active; then
  row FAIL "the service runs" "$(gin systemctl status $U --no-pager 2>&1 | tail -n 4 | tr '\n' ' ' | cut -c1-300)"
  echo; echo "Failures: $FAILS. Skipped: $SKIPS."; exit 1
fi
gin systemd-analyze verify /etc/systemd/system/$U.service > "$T/verify.txt" 2>&1; rc=$?
row "$([[ $rc -eq 0 ]] && ! grep -q "$U.service" "$T/verify.txt" && echo PASS || echo FAIL)" "systemd-analyze verify, by the systemd that runs the unit: nothing to say about it" "exit $rc; $(grep -c . "$T/verify.txt") line(s) of output, about this unit: $(grep -c "$U.service" "$T/verify.txt")"

log "2 the service"
MP=$(mainpid); KP=$(gin pgrep -x ye-kern | head -n 1)
row "$([[ $(show Type) == notify && $(show ActiveState) == active && $(show SubState) == running && $(show NRestarts) == 0 && $(gin cat "/proc/$MP/comm") == yelloweyed && $(procs) -eq 2 && $(show WatchdogUSec) != 0 && $(show WatchdogUSec) != infinity ]] && echo PASS || echo FAIL)" \
  "Type=notify: systemd waited for the sensor's READY, the watchdog is armed, the unit holds exactly the two programs" \
  "$(show ActiveState)/$(show SubState), watchdog $(show WatchdogUSec), main pid is $(gin cat "/proc/$MP/comm" 2>/dev/null), $(procs) process(es) in the unit"
# Both processes, from /proc/PID/status inside the guest. CapBnd 000000e000000000 is bits 37
# to 39, CAP_AUDIT_READ, CAP_PERFMON and CAP_BPF. Seccomp 2 is filter mode.
ok=1; d=""
for p in $MP $KP; do
  n=$(gin cat "/proc/$p/comm"); uid=$(pstat "$p" Uid | awk '{print $1}'); gid=$(pstat "$p" Gid | awk '{print $1}')
  [[ $uid == "$(gin id -u yelloweye)" && $gid == "$(gin getent group yelloweye-logreaders | cut -d: -f3)" && $(pstat "$p" CapEff) == 0000000000000000 && $(pstat "$p" CapPrm) == 0000000000000000 \
     && $(pstat "$p" CapAmb) == 0000000000000000 && $(pstat "$p" CapBnd) == 000000e000000000 && $(pstat "$p" NoNewPrivs) == 1 && $(pstat "$p" Seccomp) == 2 ]] || ok=0
  d+="$n: uid $uid gid $gid, CapEff $(pstat "$p" CapEff), CapBnd $(pstat "$p" CapBnd), NoNewPrivs $(pstat "$p" NoNewPrivs), Seccomp $(pstat "$p" Seccomp); "
done
row "$([[ $ok -eq 1 ]] && echo PASS || echo FAIL)" "both programs: the service account, no capability left after loading, bounding set CAP_BPF, CAP_PERFMON and CAP_AUDIT_READ only, no new privileges, a seccomp filter" "$d"
row "$([[ $(gin stat -c %U "/proc/$MP/mem") == root && $(gin stat -c %U "/proc/$KP/mem") == root && $(gin sh -c "grep '^Max core file size' /proc/$MP/limits" | awk '{print $5, $6}') == "0 0" \
        && $(gin sh -c "grep '^Max core file size' /proc/$KP/limits" | awk '{print $5, $6}') == "0 0" ]] && echo PASS || echo FAIL)" \
  "neither program can be dumped: LimitCORE=0 reached both, and both made themselves unreadable for their own account" \
  "core file size limit: yelloweyed $(gin sh -c "grep '^Max core file size' /proc/$MP/limits" | awk '{print $5 "/" $6}'), ye-kern $(gin sh -c "grep '^Max core file size' /proc/$KP/limits" | awk '{print $5 "/" $6}'); /proc/PID/mem belongs to $(gin stat -c %U "/proc/$MP/mem") and $(gin stat -c %U "/proc/$KP/mem") (the processes are uid $(pstat "$MP" Uid | awk '{print $1}'))"
gin journalctl -u $U --no-pager -o json > "$T/journal.json" 2>/dev/null
# jq_ <text> <priority>: "yes" if the journal export has a line of yelloweyed with that text at
# that priority (4 warning, 6 info, 7 debug).
jq_() { python3 -I -c '
import json, sys
want, pri = sys.argv[2], sys.argv[3]
for line in open(sys.argv[1], encoding="utf-8", errors="replace"):
    try: j = json.loads(line)
    except ValueError: continue
    if want in str(j.get("MESSAGE", "")) and j.get("SYSLOG_IDENTIFIER") == "yelloweyed" and j.get("PRIORITY") == pri:
        print("yes"); break
else: print("no")' "$T/journal.json" "$1" "$2"; }
row "$([[ $(jq_ 'yelloweyed: started: ' 6) == yes && $(jq_ 'not in the host' 4) == yes ]] && echo PASS || echo FAIL)" \
  "the journal has the sensor's lines with their priorities: the start line as info, the warning as a warning" "started line at priority 6: $(jq_ 'yelloweyed: started: ' 6); the PID namespace warning at priority 4: $(jq_ 'not in the host' 4)"
f=$(gin sh -c 'ls -t /var/log/yelloweye/events-*.json | head -n 1')
row "$([[ $(gin stat -c '%a %U %G' /var/log/yelloweye) == "750 yelloweye yelloweye-logreaders" && $(gin stat -c '%a %U %G' "$f") == "640 yelloweye yelloweye-logreaders" && $(beat PidNamespace) == own && $(beat Snapshot) != "" ]] && echo PASS || echo FAIL)" \
  "events are written where the unit says, readable by the readers' group only; the heartbeat says the service is in a PID namespace of its own" \
  "directory $(gin stat -c '%a %U:%G' /var/log/yelloweye), file $(gin stat -c '%a %U:%G' "$f"); heartbeat: PidNamespace $(beat PidNamespace), ProcLookups $(beat ProcLookups), Snapshot $(beat Snapshot)"
# The exposure score, this time computed by the systemd that runs the unit, from the unit as
# loaded. Until kit v9 it was 1.5. Listening to the audit messages takes one more capability, one
# more address family and the host's network namespace (../../REVIEW-V10.md, section 2.4): 1.6.
exp=$(gin systemd-analyze security $U.service --no-pager 2>/dev/null | tail -n 1)
lvl=$(sed -n 's/.*: \([0-9.]*\) .*/\1/p' <<<"$exp")
row "$(python3 -I -c 'import sys; sys.exit(0 if sys.argv[1] and float(sys.argv[1]) <= 1.6 else 1)' "$lvl" 2>/dev/null && echo PASS || echo FAIL)" "systemd-analyze security: exposure at most 1.6 of 10" "$(sed 's/^[^A-Za-z]*//' <<<"$exp" | cut -c1-90)"
gin /usr/local/lib/yelloweye/yelloweyed --doctor > "$T/doctor.txt" 2>&1; rc=$?
row "$([[ $rc -eq 3 ]] && ! grep -q '^  FAIL' "$T/doctor.txt" && [[ $(grep -c '^  ok    live test: .*through the running sensor' "$T/doctor.txt") -eq 4 ]] && grep -q '^  ok    service manager .*systemd' "$T/doctor.txt" && echo PASS || echo FAIL)" \
  "the doctor against the running service: four live tests through it; the one warning is the PID namespace" "exit $rc; live tests ok: $(grep -c '^  ok    live test: ' "$T/doctor.txt"); warnings: $(grep -c '^  WARN' "$T/doctor.txt") ($(grep -m1 '^  WARN' "$T/doctor.txt" | awk '{print $2, $3}')); $(tail -n 1 "$T/doctor.txt")"

log "3 signals"
# From here to the end of part 4 the service writes a heartbeat every 2 s, so that what the
# sensor says about itself can be read without waiting a minute.
dropin "[Service]\nExecStart=\nExecStart=/usr/local/lib/yelloweye/yelloweyed --config /etc/yelloweye/yelloweyed.json --out-dir /var/log/yelloweye --heartbeat 2s\n"
gin systemctl restart $U; waitfor 15 active; sleep 1
gin systemctl kill -s USR1 $U; sleep 1.5
row "$([[ $(procs) -eq 2 && $(jsince 3 | grep -c 'state: ') -ge 5 && $(show NRestarts) == 0 ]] && echo PASS || echo FAIL)" "systemctl kill -s USR1, to every process of the unit as is the default: the state is in the journal, both programs live" \
  "$(jsince 3 | grep -c 'state: ') state lines; processes $(procs) of 2; restarts $(show NRestarts)"
# USR2 switches debug logging on; three seconds later a second USR2 switches it off. The
# journal of those seconds has to hold both announcements and lines at priority 7 in between.
gin systemctl kill -s USR2 $U; sleep 3; gin systemctl kill -s USR2 $U; sleep 0.8
gin journalctl -u $U --no-pager -o json --since "-6s" > "$T/journal.json" 2>/dev/null
row "$([[ $(procs) -eq 2 && $(jq_ 'log level is now debug' 6) == yes && $(jq_ 'log level is now info' 6) == yes ]] && grep -q '"PRIORITY":"7"' "$T/journal.json" && echo PASS || echo FAIL)" \
  "systemctl kill -s USR2 twice: debug on and off again, debug lines reach the journal at priority 7 in between" "debug lines: $(grep -c '"PRIORITY":"7"' "$T/journal.json"); processes $(procs) of 2"

log "4 the journal"
gin systemctl restart systemd-journald; sleep 2; gin systemctl kill -s USR1 $U; sleep 1.5
row "$([[ $(procs) -eq 2 && $(show NRestarts) == 0 && $(jsince 3 | grep -c 'state: ') -ge 5 ]] && jhas 3 'log lines dropped so far 0' && echo PASS || echo FAIL)" \
  "journald restarted under the running service: the sensor lives and its lines reach the new journald" "processes $(procs) of 2, restarts $(show NRestarts), state lines after the restart: $(jsince 3 | grep -c 'state: '); $(jsince 3 | grep -o 'log lines dropped so far [0-9]*' | tail -n 1)"
# journald is killed with SIGKILL and systemd starts another. The sensor has to live through
# that, and the state it prints on USR1 afterwards has to be in the journal.
jp=$(gin systemctl show systemd-journald -p MainPID --value); gin kill -KILL "$jp"
waitfor 15 journald_new "$jp"; sleep 1; gin systemctl kill -s USR1 $U; sleep 1.5
row "$([[ $(procs) -eq 2 && $(show NRestarts) == 0 && $(jsince 3 | grep -c 'state: ') -ge 5 ]] && echo PASS || echo FAIL)" \
  "journald killed, systemd starts another: the same" "processes $(procs) of 2, restarts $(show NRestarts), state lines after: $(jsince 3 | grep -c 'state: ')"
# journald is frozen with SIGSTOP while the sensor logs at debug level and 1,200 programs run:
# nobody reads the sensor's log. a and b are the event counts before and after; the events
# have to keep coming.
gin systemctl kill -s USR2 $U; sleep 0.5
gin sh -c 'kill -STOP $(pgrep -x systemd-journal)'; a=$(nevents)
gin sh -c 'for r in 1 2 3 4 5 6; do for i in $(seq 1 200); do /bin/true; done; systemctl kill -s USR1 '$U'; done'; sleep 1.5; b=$(nevents)
gin sh -c 'kill -CONT $(pgrep -x systemd-journal)'; sleep 1; gin systemctl kill -s USR2 $U
row "$([[ $(procs) -eq 2 && $((b - a)) -ge 1000 && $(show NRestarts) == 0 ]] && echo PASS || echo FAIL)" "journald frozen while the sensor logs at debug level on a busy host: events keep being written" "events written while journald was frozen: $((b - a)); processes $(procs) of 2"
# journald and its sockets are stopped, and then the sensor is made to log. It has to stay
# alive, keep writing events, and say in its heartbeat that its log is broken (LogBroken) and
# how many lines were lost (LogLinesDropped).
journal_all stop; sleep 1; a=$(nevents)
gin sh -c 'for r in 1 2 3; do systemctl kill -s USR1 '$U'; sleep 0.4; done; for i in $(seq 1 100); do /bin/true; done'; sleep 1.5; b=$(nevents)
alive=$(procs); nr=$(show NRestarts)
journal_all start; waitfor 10 gin systemctl is-active systemd-journald; sleep 3
row "$([[ $alive -eq 2 && $nr == 0 && $((b - a)) -ge 100 && $(beat LogLinesDropped) -ge 5 && $(beat LogBroken) == 1 ]] && echo PASS || echo FAIL)" \
  "journald stopped for good, then the sensor logs: it lives, events keep being written, and its heartbeat says that its log is broken and how many lines did not get out" \
  "with no journald: processes $alive of 2, restarts $nr, events written $((b - a)); heartbeat after journald is back: LogLinesDropped $(beat LogLinesDropped), LogBroken $(beat LogBroken) (the stream stays dead until the service restarts)"

log "5 restart rules"
gin systemctl stop $U; no_dropin
dropin "[Service]\nExecStart=\nExecStart=/usr/local/lib/yelloweye/yelloweyed --config /etc/yelloweye/yelloweyed.json --out-dir /var/log/yelloweye --strict --kern-args --test-fail=ye_tcp_state\n"
gin systemctl start $U >/dev/null 2>&1; sleep 8
row "$([[ $(show ActiveState) == failed && $(show ExecMainStatus) == 12 && $(show NRestarts) == 0 ]] && jhas 12 '--strict: [1-9] program' && echo PASS || echo FAIL)" \
  "a start that cannot succeed (exit 12): eight seconds later the unit has failed and was not started again, with the reason in the journal" "$(show ActiveState), exit status $(show ExecMainStatus), restarts $(show NRestarts); $(jsince 12 | grep -m1 -- '--strict' | cut -c1-90)"
# The daemon is killed. Its loader must be gone 1.2 s later, and systemd has to start the
# service again: one restart.
no_dropin; gin systemctl start $U; waitfor 15 active
old=$(gin pgrep -x ye-kern | head -n 1); gin kill -KILL "$(mainpid)"; sleep 1.2
gone=$(gin kill -0 "$old" 2>/dev/null && echo no || echo yes)
waitfor 20 up
row "$([[ $gone == yes ]] && active && [[ $(show NRestarts) == 1 && $(procs) -eq 2 ]] && echo PASS || echo FAIL)" "the daemon is killed: its loader does not outlive it, and systemd starts the service again" "old loader gone after 1 s: $gone; then $(show ActiveState), restarts $(show NRestarts), processes $(procs)"
# Only the loader is killed. The daemon has to say so and exit with 1, which is not among the
# codes the unit refuses to restart after: a second restart.
gin sh -c 'kill -KILL $(pgrep -x ye-kern)'; sleep 1.5; r1=$(show ExecMainStatus); waitfor 20 up
row "$(active && [[ $(show NRestarts) == 2 && $(procs) -eq 2 ]] && jhas 30 'ye-kern: signal: killed' && echo PASS || echo FAIL)" "only the loader is killed: the daemon says so, exits 1, and the service is started again" "the daemon's exit status: $r1; then $(show ActiveState), restarts $(show NRestarts), processes $(procs); $(jsince 30 | grep -m1 'ye-kern: signal' | cut -c1-60)"
# The watchdog, shortened to 4 s by a drop-in. A daemon stopped with SIGSTOP does not report
# to systemd any more; systemd aborts it and starts the service again.
gin systemctl stop $U
dropin "[Service]\nWatchdogSec=4s\nTimeoutAbortSec=3s\nRestartSec=1s\n"
gin systemctl start $U; waitfor 15 active; p=$(mainpid); gin kill -STOP "$p"; s=$SECONDS
waitfor 25 pid_changed "$p"; waitfor 15 up
row "$(active && [[ $(mainpid) != "$p" && $(show NRestarts) -ge 1 && $(procs) -eq 2 ]] && echo PASS || echo FAIL)" "the daemon is frozen (SIGSTOP), the watchdog shortened to 4 s: systemd aborts it and starts the service again (the aborted daemon exits with 2, which the unit must not refuse to restart)" \
  "main pid $p -> $(mainpid) after $((SECONDS - s)) s; $(show ActiveState), restarts $(show NRestarts); $(jsince 40 | grep -m1 -i 'watchdog timeout' | cut -c1-70); $(jsince 40 | grep -m1 'Main process exited' | sed 's/^[^:]*: //' | cut -c1-70)"
# The same with the loader frozen and the daemon alive. The daemon reports to the watchdog
# only while frames arrive, so it is aborted and restarted the same way.
p=$(mainpid); k=$(gin pgrep -x ye-kern | head -n 1); gin kill -STOP "$k"; s=$SECONDS
waitfor 25 pid_changed "$p"; waitfor 15 up
row "$(active && [[ $(mainpid) != "$p" && $(procs) -eq 2 ]] && echo PASS || echo FAIL)" "only the loader is frozen: no frames, so the daemon stops feeding the watchdog, and the service is started again" \
  "main pid $p -> $(mainpid) after $((SECONDS - s)) s; $(show ActiveState), processes $(procs)"
gin systemctl stop $U; no_dropin

log "6 older systemd"
# What an older systemd makes of this unit, as far as a newer one can show it. Two things
# differ, release by release (results/v7/systemd-versions.md, read from systemd's sources):
# which system calls "@system-service" stands for, and whether an account can be given CAP_BPF
# and CAP_PERFMON at all. Unknown settings are simply ignored and need no test.
# selfcheck_ok: the last heartbeat reports at least one self-check passed and none failed.
selfcheck_ok() { [[ $(beat SelfChecksPassed) -ge 1 && $(beat SelfChecksFailed) == 0 ]]; }
fresh() { gin sh -c 'rm -f /var/log/yelloweye/events-*.json'; }      # the next "last heartbeat" is one of the next start
HB="ExecStart=\nExecStart=/usr/local/lib/yelloweye/yelloweyed --config /etc/yelloweye/yelloweyed.json --out-dir /var/log/yelloweye --heartbeat 2s\n"
# A call outside the filter gets the error the unit names: ENOSYS since kit v7, so that the C
# library and the Go runtime take their older ways. The third round puts EPERM back, which the
# unit had until kit v6 and with which ye-kern could not find the kernel's BTF under such a
# filter; ye-kern now falls back by itself.
for triple in "245, as on Ubuntu 20.04|faccessat2|ENOSYS" "239, as on RHEL 8|faccessat2 pidfd_open pidfd_send_signal rseq|ENOSYS" \
              "245, answering EPERM as the unit did until kit v6|faccessat2|EPERM"; do
  # Each round: a label for the row, the calls that systemd version lacks in @system-service,
  # and the error a filtered call is answered with.
  IFS='|' read -r ver deny answer <<<"$triple"
  errno=38; [[ $answer == EPERM ]] && errno=1          # how "systemctl show" prints the setting
  gin systemctl stop $U; gin systemctl reset-failed $U 2>/dev/null; fresh
  dropin "[Service]\nSystemCallFilter=~$deny\nSystemCallErrorNumber=$answer\n$HB"
  gin systemctl start $U; waitfor 15 up; waitfor 25 selfcheck_ok
  # still: calls of the list that are in the filter the unit really has, although the drop-in
  # took them out. It has to be empty, or the round tested nothing.
  still=""; for c in $deny; do gin systemctl show $U -p SystemCallFilter --value | tr ' ' '\n' | grep -qx "$c" && still+="$c "; done
  sc="passed $(beat SelfChecksPassed) failed $(beat SelfChecksFailed)"; miss=$(beat ModulesMissing); okstart=no; up && selfcheck_ok && [[ -z $miss ]] && okstart=yes
  # The loader is killed once in every round: a restart under the same filter has to work too.
  p=$(mainpid); k=$(gin pgrep -x ye-kern | head -n 1); [[ -n $k ]] && gin kill -KILL "$k"; waitfor 25 pid_changed "$p"; waitfor 15 up; r=$(show NRestarts)
  gin systemctl stop $U; rc=$?
  row "$([[ -z $still && $okstart == yes && $(show SystemCallErrorNumber) == "$errno" && $r -ge 1 && $rc -eq 0 && $(show Result) == success && $(procs) -eq 0 && $(beat Reason) == stop ]] && echo PASS || echo FAIL)" \
    "the system-call filter as systemd $ver (without ${deny// /, }; the answer is $answer): the service starts with every module, sees its own events, is restarted after its loader is killed, and stops in order" \
    "calls still allowed: '${still:-none of them}'; error number for the others: $(show SystemCallErrorNumber); self-checks $sc; modules missing '$miss'; restarts after the kill: $r; stop: exit $rc, result $(show Result), last heartbeat: $(beat Reason)$(jsince 60 | grep -m1 'no BTF' | cut -c1-70 | sed 's/^/; /')"
done
# The installer's way out for a systemd that cannot give an account CAP_BPF and CAP_PERFMON:
# install.sh --as-root adds a drop-in under which the service is root with a bounding set of
# CAP_SYS_ADMIN and CAP_AUDIT_READ and nothing else.
no_dropin; gin systemctl reset-failed $U 2>/dev/null; fresh
gin sh -c "cd '$SENSOR' && ./install.sh --enable --as-root" > "$T/asroot.txt" 2>&1; rc=$?
gin systemctl stop $U; fresh; dropin "[Service]\n$HB"; gin systemctl start $U       # a heartbeat every 2 s, to see a self-check soon
waitfor 15 up; waitfor 25 selfcheck_ok
# CapBnd 0000002000200000 is bit 21, CAP_SYS_ADMIN, and bit 37, CAP_AUDIT_READ. After loading neither process may hold it:
# effective, permitted and ambient sets are all zero.
MP=$(mainpid); KP=$(gin pgrep -x ye-kern | head -n 1); ok=1; d=""
for p in $MP $KP; do
  n=$(gin cat "/proc/$p/comm"); uid=$(pstat "$p" Uid | awk '{print $1}'); gid=$(pstat "$p" Gid | awk '{print $1}')
  [[ $uid == 0 && $gid == "$(gin getent group yelloweye-logreaders | cut -d: -f3)" && $(pstat "$p" CapEff) == 0000000000000000 && $(pstat "$p" CapPrm) == 0000000000000000 \
     && $(pstat "$p" CapAmb) == 0000000000000000 && $(pstat "$p" CapBnd) == 0000002000200000 && $(pstat "$p" NoNewPrivs) == 1 && $(pstat "$p" Seccomp) == 2 ]] || ok=0
  d+="$n: uid $uid gid $gid, CapEff $(pstat "$p" CapEff), CapPrm $(pstat "$p" CapPrm), CapBnd $(pstat "$p" CapBnd), NoNewPrivs $(pstat "$p" NoNewPrivs), Seccomp $(pstat "$p" Seccomp); "
done
f=$(gin sh -c 'ls -t /var/log/yelloweye/events-*.json | head -n 1')
row "$([[ $rc -eq 0 && $ok -eq 1 ]] && grep -q 'note: --as-root was given' "$T/asroot.txt" && gin test -f /etc/systemd/system/$U.service.d/10-as-root.conf && selfcheck_ok && [[ $(gin stat -c '%a %U %G' "$f") == "640 root yelloweye-logreaders" ]] && echo PASS || echo FAIL)" \
  "install.sh --enable --as-root, the way out where systemd cannot give an account the two capabilities: the service runs as root, CAP_SYS_ADMIN and CAP_AUDIT_READ are the only capabilities it could hold and neither program holds it after loading; it sees its own events and its files keep the readers' group" \
  "exit $rc; $d self-checks passed $(beat SelfChecksPassed) failed $(beat SelfChecksFailed); file $(gin stat -c '%a %U:%G' "$f")"
# Can such a process get the capability back? The only way would be to run a program: root's
# programs are given the bounding set when they start. Tried under the drop-in's settings by a
# process that does what the sensor does (no new privileges, then every capability set
# emptied) and then runs grep on its own status; and once without "no new privileges", to
# show that the attempt would succeed if that were missing.
# In the script: prctl 38 is PR_SET_NO_NEW_PRIVS; system call 126 is capset on x86-64, called
# with the header of capability version 3 and all three sets empty.
cat > "$T/regain.py" <<'PY'
import ctypes, os, sys
libc = ctypes.CDLL(None, use_errno=True)
hdr = (ctypes.c_uint32 * 2)(0x20080522, 0)
data = (ctypes.c_uint32 * 6)()
if sys.argv[1] == "nnp":
    assert libc.prctl(38, 1, 0, 0, 0) == 0          # PR_SET_NO_NEW_PRIVS
assert libc.syscall(126, hdr, data) == 0            # capset: permitted, effective and inheritable empty
os.execv("/bin/grep", ["grep", "-E", "^Cap(Prm|Eff):", "/proc/self/status"])
PY
gin sh -c 'cat > /run/ye-regain.py' < "$T/regain.py"
# Two one-shot units with the drop-in's settings, one with NoNewPrivileges and one without.
# Each writes what grep printed about its capabilities into a file under /run.
for v in nnp no-nnp; do
  gin sh -c "printf '%b' '[Service]\nType=oneshot\nUser=root\nSecureBits=\nAmbientCapabilities=\nCapabilityBoundingSet=CAP_SYS_ADMIN CAP_AUDIT_READ\nNoNewPrivileges=$([[ $v == nnp ]] && echo yes || echo no)\nStandardOutput=file:/run/ye-regain-$v.out\nStandardError=file:/run/ye-regain-$v.out\nExecStart=/usr/bin/python3 -I /run/ye-regain.py $v\n' > /etc/systemd/system/ye-regain-$v.service && systemctl daemon-reload && systemctl start ye-regain-$v.service"
done
with=$(gin cat /run/ye-regain-nnp.out 2>&1 | tr -s '\t\n' '  '); without=$(gin cat /run/ye-regain-no-nnp.out 2>&1 | tr -s '\t\n' '  ')
gin sh -c 'rm -f /etc/systemd/system/ye-regain-*.service /run/ye-regain*; systemctl daemon-reload'
row "$([[ $with == "CapPrm: 0000000000000000 CapEff: 0000000000000000 " && $without == "CapPrm: 0000002000200000 CapEff: 0000002000200000 " ]] && echo PASS || echo FAIL)" \
  "under the drop-in's settings, a root process that has given the capability up does not get it back by running a program; without 'no new privileges' it would" \
  "after the exec, as the sensor does it: $with; the same without no_new_privs: $without"
# Both together: the service as root, and a filter that lacks faccessat2.
gin systemctl stop $U; fresh
dropin "[Service]\nSystemCallFilter=~faccessat2\n$HB"
gin systemctl start $U; waitfor 15 up; waitfor 25 selfcheck_ok
row "$(up && selfcheck_ok && [[ $(pstat "$(mainpid)" Uid | awk '{print $1}') == 0 && -z $(beat ModulesMissing) ]] && echo PASS || echo FAIL)" \
  "both together, as on Ubuntu 20.04 with systemd 245: root with CAP_SYS_ADMIN and a filter without faccessat2" "state $(show ActiveState), uid $(pstat "$(mainpid)" Uid | awk '{print $1}'), self-checks passed $(beat SelfChecksPassed) failed $(beat SelfChecksFailed), modules missing '$(beat ModulesMissing)'"
# Back to the account: install.sh --enable without --as-root has to remove the drop-in, and
# the service has to go on writing the event file that root began.
no_dropin
gin sh -c "cd '$SENSOR' && ./install.sh --enable" > "$T/asaccount.txt" 2>&1; rc=$?
waitfor 15 up; sleep 3
f=$(gin sh -c 'ls -t /var/log/yelloweye/events-*.json | head -n 1'); a=$(nevents); sleep 2.5
row "$([[ $rc -eq 0 ]] && up && grep -q 'removed /etc/systemd/system/yelloweyed.service.d/10-as-root.conf' "$T/asaccount.txt" && ! gin test -e /etc/systemd/system/$U.service.d/10-as-root.conf \
       && [[ $(pstat "$(mainpid)" Uid | awk '{print $1}') == "$(gin id -u yelloweye)" && $(gin stat -c '%U' "$f") == yelloweye && $(nevents) -gt $a ]] && echo PASS || echo FAIL)" \
  "install.sh --enable afterwards: the drop-in is removed, the service is the account yelloweye again and goes on writing the file root had begun" \
  "exit $rc; uid $(pstat "$(mainpid)" Uid | awk '{print $1}'); file owner $(gin stat -c '%U:%G' "$f"); event lines $a -> $(nevents); $(grep -m1 'removed' "$T/asaccount.txt" | cut -c1-90)"

log "7 syslog"
# Where the sensor's syslog messages go on a systemd host, measured with the unit as shipped.
# /dev/log is journald's socket. journald keeps a copy, subject to its limit per service, and
# hands each message on to rsyslog without waiting for it (ForwardToSyslog=yes, which
# rsyslog's package sets): what rsyslog cannot take in time is dropped there, and only
# journald's own log says so. The sensor is told nothing in either case, so its count stays 0.
if gin test -x /usr/sbin/rsyslogd; then
  # burst.py <processes> <files> <pause>: the load of this part. Every process creates that many
  # files and exits; 40 processes with 1,500 files each are the burst of 60,000 events.
  cat > "$T/burst.py" <<'PY'
import os, sys, time
procs, files, pause = int(sys.argv[1]), int(sys.argv[2]), float(sys.argv[3])
base = "/tmp/ye-burst-%d" % os.getpid()
os.makedirs(base)
for p in range(procs):                      # one process per 1,500 files: under the sensor's limit per process
    if os.fork() == 0:
        d = "%s/%d" % (base, p)
        os.mkdir(d)
        for i in range(files):
            os.close(os.open("%s/f%d" % (d, i), os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600))
        os._exit(0)
    os.wait()
    time.sleep(pause)
PY
  # count.py <since>: what became of the events. It prints eight numbers: events in the sensor's
  # file, of them in the journal, of them in /var/log/syslog, the sensor's own count of what it
  # could not hand over, the messages journald says it could not forward, journal entries not
  # filed as expected, events in /var/log/syslog at the first look, and events that rsyslogd
  # caused itself. srun reads them into SF SJ SS SC SM SO S1 SR.
  cat > "$T/count.py" <<'PY'
import glob, json, os, re, subprocess, sys, time
since = sys.argv[1]
own, counted, by_rsyslog = [], 0, 0
for f in sorted(glob.glob("/var/log/yelloweye/events-*.json")):
    for line in open(f, encoding="utf-8", errors="replace"):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        own.append((e["ReportId"], e["ActionType"], e.get("TimeGenerated", "")))
        by_rsyslog += e.get("InitiatingProcessFileName") == "rsyslogd"      # rsyslog's own doing, recorded like anyone's
        if e["ActionType"] == "SensorHeartbeat":
            counted = max(counted, int(json.loads(e["AdditionalFields"]).get("OutputErrors", 0) or 0))
ids = {o[0] for o in own}
def run(*a):
    return subprocess.run(a, capture_output=True, text=True).stdout
def filed():
    """ReportIds in rsyslog's file, and how many of its yelloweye lines do not hold a whole event."""
    try:
        text = open("/var/log/syslog", encoding="utf-8", errors="replace").read()
    except OSError:
        return set(), 0
    got, cut = set(), 0
    for m in re.finditer(r"yelloweye\[\d+\]:? ?(\{.*)$", text, re.M):
        try:
            got.add(json.loads(m.group(1))["ReportId"])
        except (ValueError, KeyError):
            cut += 1
    return got, cut
# rsyslog writes when it gets to it: the file is read once at once and again when it has
# stopped growing (10 s at most), and both numbers are reported
first, _ = filed()
waited, size = 0.0, -1
while waited < 10:
    try:
        now = os.path.getsize("/var/log/syslog")
    except OSError:
        now = 0
    if now == size:
        break
    size = now
    time.sleep(1); waited += 1
sids, cut = filed()
# --all: without it journalctl prints a field of more than 4,096 bytes as null, and an event that long would count as not kept
jr = run("journalctl", "-t", "yelloweye", "--since", since, "--no-pager", "--all", "-o", "json", "--output-fields=MESSAGE,PRIORITY,SYSLOG_FACILITY,_SYSTEMD_UNIT")
jids, odd = set(), 0
for line in jr.splitlines():
    try:
        j = json.loads(line)
        jids.add(json.loads(j["MESSAGE"])["ReportId"])
        odd += not (j.get("PRIORITY") == "6" and j.get("SYSLOG_FACILITY") == "16" and j.get("_SYSTEMD_UNIT") == "yelloweyed.service")
    except (ValueError, KeyError, TypeError):
        odd += 1
jown = run("journalctl", "-u", "systemd-journald", "--since", since, "--no-pager", "-o", "cat")
missed = sum(int(m) for m in re.findall(r"Forwarding to syslog missed (\d+) messages", jown))
# what is not in rsyslog's file, for whoever reads a failed row: which events, and what journald and rsyslog said meanwhile
with open("/run/ye-syslog-missing.txt", "w") as out:
    gone = [(n, o) for n, o in enumerate(own) if o[0] not in sids]
    out.write("%d events in the sensor's file; %d of them in /var/log/syslog at the first look, %d once the file had stopped growing (%d s); %d yelloweye lines there hold no whole event; journald's notes in this time: forwards missed %d (a note counts what was missed since the note before it, at most every 30 s, so it can include an earlier run)\n"
              % (len(own), len(ids & first), len(ids & sids), waited, cut, missed))
    for n, o in gone[:200]:
        out.write("  not in /var/log/syslog: event %d of %d, %s at %s\n" % (n + 1, len(own), o[1], o[2]))
    if len(gone) > 200:
        out.write("  ... and %d more\n" % (len(gone) - 200))
    nojournal = [(n, o) for n, o in enumerate(own) if o[0] not in jids]
    out.write("%d of them in the journal (%d entries there not filed as expected)\n" % (len(ids & jids), odd))
    for n, o in nojournal[:40]:
        out.write("  not in the journal: event %d of %d, %s at %s\n" % (n + 1, len(own), o[1], o[2]))
    if len(nojournal) > 40:
        out.write("  ... and %d more\n" % (len(nojournal) - 40))
    out.write("journald about itself:\n" + "".join("  " + l + "\n" for l in jown.splitlines()[-12:]))
    out.write("rsyslog about itself:\n" + "".join("  " + l + "\n" for l in run("journalctl", "-u", "rsyslog", "--since", since, "--no-pager", "-o", "cat").splitlines()[-12:]))
print(len(ids), len(ids & jids), len(ids & sids), counted, missed, odd, len(ids & first), by_rsyslog)
PY
  # Both scripts go into the guest's /run, and the guest's rsyslog is started.
  gin sh -c 'cat > /run/ye-burst.py' < "$T/burst.py"; gin sh -c 'cat > /run/ye-count.py' < "$T/count.py"
  gin sh -c 'systemctl enable rsyslog >/dev/null 2>&1; systemctl start rsyslog'
  GQ=$(gin cat /proc/sys/net/unix/max_dgram_qlen)
  row "$([[ $GQ == 512 && $(cat /proc/sys/net/unix/max_dgram_qlen) == "$HOSTQ" ]] && echo PASS || echo FAIL)" \
    "the queue between journald and rsyslog is as deep as on a host booted by systemd: net.unix.max_dgram_qlen is 512 in the guest (the kernel's own value, which a new network namespace starts with, is 10); the host's value is as it was" \
    "guest $GQ; host $HOSTQ before the test and $(cat /proc/sys/net/unix/max_dgram_qlen) now; rsyslog's socket: $(gin systemctl show syslog.socket -p Listen --value 2>/dev/null | tr '\n' ' ')"
  # SY: the beginning of a drop-in that starts the sensor with a heartbeat every 2 s and a
  # syslog target. Each run adds the target.
  SY="ExecStart=\nExecStart=/usr/local/lib/yelloweye/yelloweyed --config /etc/yelloweye/yelloweyed.json --out-dir /var/log/yelloweye --heartbeat 2s --syslog"
  # srun <drop-in body> <rsyslog configuration of the test, or ""> <processes of the burst, 0 for none> [seconds to wait for journald's note, or ""] [events to send while rsyslog is stopped]
  # journald writes its note about forwards it missed at most every 30 s, and a note counts what was missed since the one before:
  # a run that reads SM waits those seconds, and so must the run before it if it lost anything
  # sets SF (events in the file) SJ (of them in the journal) SS (in /var/log/syslog once that file has stopped growing; S1: at the first look)
  # SC (the sensor's count of what it could not hand over) SM (journald: forwards missed) SO (journal entries not filed as expected)
  # SR (events that are rsyslog's own doing);
  # $T/syslog-run<n>.txt lists what a run did not find in rsyslog's file
  srun() {
    gin systemctl stop $U; fresh
    gin sh -c "rm -rf /tmp/ye-burst-*; printf '%b' '$2' > /etc/rsyslog.d/20-yelloweye.conf; : > /var/log/syslog; systemctl restart rsyslog"
    dropin "[Service]\n$1"
    local since; since=$(gin date '+%Y-%m-%d %H:%M:%S'); sleep 1
    gin systemctl start $U; waitfor 15 up; sleep 3
    [[ $3 -gt 0 ]] && gin python3 -I /run/ye-burst.py "$3" 1500 0.1 2>> "$T/burst.err"
    if [[ -n ${5:-} ]]; then           # rsyslog does not read for two seconds while the events arrive
      gin sh -c 'kill -STOP $(pgrep -x rsyslogd)'; gin python3 -I /run/ye-burst.py 1 "$5" 0 2>> "$T/burst.err"; sleep 2; gin sh -c 'kill -CONT $(pgrep -x rsyslogd)'
    fi
    sleep 5; gin systemctl stop $U; gin journalctl --sync; sleep 2
    if [[ -n ${4:-} ]]; then sleep "$4"; gin logger -t ye-test "the interval is over"; gin journalctl --sync; sleep 1; fi
    read -r SF SJ SS SC SM SO S1 SR <<<"$(gin python3 -I /run/ye-count.py "$since")"
    SRUN=$((SRUN + 1)); gin cat /run/ye-syslog-missing.txt > "$T/syslog-run$SRUN.txt" 2>/dev/null
  }
  # The first run: no burst. It only shows that the sandbox of the unit reaches /dev/log, and
  # that every event arrives in the journal and in rsyslog's file.
  SRUN=0
  srun "$SY unixgram:/dev/log\n" "" 0
  row "$([[ $(gin systemctl is-active rsyslog) == active && ${SF:-0} -ge 8 && $SJ == "$SF" && $SS == "$SF" && $SO == 0 && $SC == 0 ]] && echo PASS || echo FAIL)" \
    "--syslog unixgram:/dev/log in the unit as shipped: the sandbox reaches journald, every event is in the journal under the unit as program yelloweye at local0.info, and journald hands every one on to rsyslog" \
    "events in the file $SF; in the journal $SJ ($SO not filed as expected); in /var/log/syslog $SS ($S1 at the first look)$([[ $SS == "$SF" ]] || sed -n '2,4p' "$T/syslog-run$SRUN.txt" | tr '\n' ';'); journald's setting: $(gin sh -c 'systemd-analyze cat-config systemd/journald.conf 2>/dev/null | grep -i "^ForwardToSyslog" | tail -n 1') from $(gin sh -c 'grep -l ForwardToSyslog /usr/lib/systemd/journald.conf.d/* /etc/systemd/journald.conf.d/* 2>/dev/null | head -n 1')"
  # The doctor's view of the same target: here, and in a new network namespace, where
  # net.unix.max_dgram_qlen is the kernel's own 10 again.
  gin /usr/local/lib/yelloweye/yelloweyed --doctor --no-live --syslog unixgram:/dev/log > "$T/doctor-syslog.txt" 2>&1
  gin unshare --net /usr/local/lib/yelloweye/yelloweyed --doctor --no-live --syslog unixgram:/dev/log > "$T/doctor-syslog-newnet.txt" 2>&1
  row "$(grep -q "^  ok    syslog target .*journald's socket" "$T/doctor-syslog.txt" && ! grep -q 'syslog queue' "$T/doctor-syslog.txt" && grep -q '^  WARN  syslog queue .*is 10 here' "$T/doctor-syslog-newnet.txt" && echo PASS || echo FAIL)" \
    "the doctor with --syslog unixgram:/dev/log: it says the socket is journald's and has nothing to say about the queue; started in a new network namespace, where the queue length is the kernel's 10 again, it warns" \
    "here: $(grep -m1 'syslog target' "$T/doctor-syslog.txt" | cut -c1-95)...; queue lines: $(grep -c 'syslog queue' "$T/doctor-syslog.txt"). New network namespace: $(grep -m1 'syslog queue' "$T/doctor-syslog-newnet.txt" | cut -c1-110)..."
  # rsyslog is stopped (SIGSTOP) for two seconds while 300 events arrive: fewer than the queue
  # holds, so nothing may be missing. The next run sends 1,200, more than the queue holds, and
  # waits 31 s for journald's note on what it could not forward.
  srun "$SY unixgram:/dev/log\n" "" 0 "" 300
  row "$([[ ${SF:-0} -ge 300 && $SS == "$SF" && $SC == 0 ]] && echo PASS || echo FAIL)" \
    "rsyslog not reading for two seconds while 300 events arrive: journald's hand-over waits in the socket's queue and nothing is missing" \
    "events in the file $SF; in the journal $SJ; in /var/log/syslog $SS; the sensor's count of what it could not hand over: $SC"
  # journald counts every message it could not forward, other programs' too: a few more than the sensor's events are allowed
  srun "$SY unixgram:/dev/log\n" "" 0 31 1200
  row "$([[ ${SF:-0} -ge 1200 && $SJ == "$SF" && $SC == 0 && $((SF - SS)) -ge 600 && $((SF - SS)) -le 760 && $SM -ge $((SF - SS)) && $SM -le $((SF - SS + 5)) ]] && echo PASS || echo FAIL)" \
    "the same with 1,200 events: the queue holds about 512 messages (net.unix.max_dgram_qlen), journald drops the rest without waiting, and its own log is the only place that says how many. The sensor is told nothing" \
    "events in the file $SF; in the journal $SJ; in /var/log/syslog $SS, so $((SF - SS)) are missing there; journald: 'Forwarding to syslog missed $SM messages'; the sensor's count of what it could not hand over: $SC"
  # The burst of 60,000 events through /dev/log, with the unit as shipped.
  srun "$SY unixgram:/dev/log\n" "" 40 31
  row "$([[ ${SF:-0} -ge 60000 && $SC == 0 && $SJ -le $SF && $SS -le $SF ]] && { [[ $SS == "$SF" ]] || [[ $SM -ge $((SF - SS)) ]]; } && echo PASS || echo FAIL)" \
    "a burst of 60,000 events through /dev/log: the file has all of them; what the journal and rsyslog did not get is lost past the sensor, which is told nothing, and journald's own log gives the number it could not hand to rsyslog" \
    "events in the file $SF; kept in the journal $SJ; in /var/log/syslog $SS; journald: 'Forwarding to syslog missed $SM messages'; the sensor's count of what it could not hand over: $SC"
  # The numbers of that run are kept (A_), then the burst is repeated with two settings that
  # look as if they would lift journald's limit per service. Only one of them does.
  A_J=$SJ; A_F=$SF; A_R=$SR
  srun "LogRateLimitIntervalSec=0\n$SY unixgram:/dev/log\n" "" 40
  B_J=$SJ; B_F=$SF
  srun "LogRateLimitBurst=1000000000\n$SY unixgram:/dev/log\n" "" 40
  row "$([[ ${A_F:-0} -ge 60000 && $A_J -lt $A_F && $B_J -lt $B_F && $SJ == "$SF" && $SF -ge 60000 ]] && echo PASS || echo FAIL)" \
    "journald's limit per service applies to these messages. LogRateLimitIntervalSec=0 in the unit does not lift it (systemd reads 0 as 'not set'); a very large LogRateLimitBurst= does" \
    "kept in the journal: $A_J of $A_F with the unit as shipped, $B_J of $B_F with LogRateLimitIntervalSec=0, $SJ of $SF with LogRateLimitBurst=1000000000"
  # The burst past journald: to a socket of the sensor's own that rsyslog reads itself.
  srun "$SY unixgram:/run/yelloweye-syslog.sock\n" 'input(type="imuxsock" Socket="/run/yelloweye-syslog.sock")\n' 40
  row "$([[ ${SF:-0} -ge 60000 && $((SF - SS)) -le $SC && $SJ == 0 ]] && echo PASS || echo FAIL)" \
    "the same burst to a socket rsyslog reads itself (one imuxsock input line), past journald: nothing is missing that the sensor did not count" \
    "events in the file $SF; in /var/log/syslog $SS; the sensor counted $SC it could not hand over; in the journal $SJ"
  # The burst over TCP. The drop-in opens the unit's network sandbox for the loopback address
  # and for nothing else.
  srun "IPAddressDeny=\nIPAddressAllow=localhost\nRestrictAddressFamilies=AF_UNIX AF_NETLINK AF_INET AF_INET6\n$SY tcp:127.0.0.1:5514\n" 'module(load="imtcp")\ninput(type="imtcp" address="127.0.0.1" port="5514")\n' 40
  row "$([[ ${SF:-0} -ge 60000 && $((SF - SS)) -le $SC ]] && echo PASS || echo FAIL)" \
    "the same burst over TCP to rsyslog on the loopback address, with the unit's network sandbox opened for localhost only: nothing is missing that the sensor did not count" \
    "events in the file $SF; in /var/log/syslog $SS; the sensor counted $SC it could not hand over"
  # RHEL's rsyslog does not take what journald forwards: journald is not set to forward there, and
  # rsyslog reads the journal itself (imjournal). So it sees what the journal kept, and it has a
  # limit of its own. Staged with this host's rsyslog and the two module lines of RHEL's
  # rsyslog.conf (plus IgnorePreviousMessages, which stands for the position RHEL's rsyslog has
  # saved): what is tested is journald and rsyslog, not RHEL, and not SELinux.
  if gin sh -c 'ls /usr/lib/*/rsyslog/imjournal.so /usr/lib64/rsyslog/imjournal.so 2>/dev/null | grep -q .'; then
    # rhel_conf <more parameters for imjournal> [<one more line>]
    rhel_conf() { printf 'global(workDirectory="/var/spool/rsyslog")\nmodule(load="imuxsock" SysSock.Use="off")\nmodule(load="imjournal" UsePid="system" StateFile="imjournal.state" IgnorePreviousMessages="on"%s)\n%s\n*.* /var/log/syslog\n' "$1" "${2:-}" | gin sh -c 'cat > /etc/rsyslog.conf'; }
    # The guest's rsyslog.conf is saved, journald is told not to forward, and rsyslog gets the
    # configuration that reads the journal. The line at the end of this block puts all of it back.
    gin sh -c "cp /etc/rsyslog.conf /run/ye-rsyslog.conf; mkdir -p /etc/systemd/journald.conf.d; printf '[Journal]\nForwardToSyslog=no\n' > /etc/systemd/journald.conf.d/zz-ye-test.conf; systemctl restart systemd-journald"
    rhel_conf ""
    srun "$SY unixgram:/dev/log\n" "" 40
    R_F=$SF; R_J=$SJ; R_S=$SS; R_NOTE=$(gin journalctl -u rsyslog --since "-60s" --no-pager -o cat 2>/dev/null | grep -m1 -o 'imjournal.*rate-limiting')
    rhel_conf ' Ratelimit.Interval="0"'
    srun "LogRateLimitBurst=1000000000\n$SY unixgram:/dev/log\n" "" 40
    row "$([[ ${R_F:-0} -ge 60000 && $R_J -lt $R_F && $R_S -le 20000 && $R_S -ge 15000 && -n $R_NOTE && ${SF:-0} -ge 60000 && $SJ == "$SF" && $SS == "$SF" && $SC == 0 ]] && echo PASS || echo FAIL)" \
      "rsyslog reading the journal, as RHEL sets it up (staged with this host's rsyslog): of the burst through /dev/log it files what its own limit lets through, 20,000 messages in 10 minutes, out of what journald's limit left. With both lifted (LogRateLimitBurst= in the unit, Ratelimit.Interval=\"0\" for imjournal) every event arrives" \
      "as set up: events in the file $R_F, kept in the journal $R_J, in rsyslog's file $R_S; rsyslog: '$R_NOTE'. Both limits lifted: $SS of $SF in rsyslog's file, $SJ in the journal"
    row "$([[ ${SR:-0} -ge 1000 && ${A_R:-1} -eq 0 ]] && echo PASS || echo FAIL)" \
      "that road feeds back: rsyslog saves its place in the journal after every 10 messages by writing a file, the sensor records that as file events of rsyslogd, and those are messages again. With journald forwarding instead (the runs above) rsyslog causes no events" \
      "events caused by rsyslogd in the last run: $SR of $SF ($((SR * 100 / (SF - SR))) percent on top; the sensor's limit per process holds it there); in the first burst run, with journald forwarding: $A_R"
    F_R=$SR; F_F=$SF
    rhel_conf "" 'input(type="imuxsock" Socket="/run/yelloweye-syslog.sock")'
    srun "$SY unixgram:/run/yelloweye-syslog.sock\n" "" 40
    row "$([[ ${SF:-0} -ge 60000 && $((SF - SS)) -le $SC && $SJ == 0 && ${SR:-0} -lt $((F_R / 10)) ]] && echo PASS || echo FAIL)" \
      "the way out there is the same as anywhere: one more line in that configuration, a socket of the sensor's own for rsyslog to read (the system socket it has switched off is another one). Every event arrives, none passes the journal, neither limit applies, and the feedback is gone" \
      "events in the file $SF; in rsyslog's file $SS; in the journal $SJ; the sensor counted $SC it could not hand over; events caused by rsyslogd: $SR (through the journal: $F_R of $F_F)"
    gin sh -c "cp /run/ye-rsyslog.conf /etc/rsyslog.conf; rm -f /etc/systemd/journald.conf.d/zz-ye-test.conf; systemctl restart systemd-journald"
  else
    row SKIPPED "rsyslog reading the journal, as RHEL sets it up" "this host's rsyslog has no imjournal module"
  fi
  gin sh -c 'rm -f /etc/rsyslog.d/20-yelloweye.conf; rm -rf /tmp/ye-burst-*; systemctl stop rsyslog syslog.socket' 2>/dev/null
  no_dropin
else
  row SKIPPED "the sensor's syslog output under systemd" "rsyslog is not installed on this host (apt install rsyslog); telemetry/receivers.sh tests the receivers without systemd"
fi

# The installer run again over the running service, a start with --procfs, an orderly stop,
# and the uninstall with the service running.
log "8 life cycle"
gin systemctl start $U; waitfor 15 active; p=$(mainpid)
gin sh -c "cd '$SENSOR' && ./install.sh --enable" > "$T/reinstall.txt" 2>&1; rc=$?
row "$([[ $rc -eq 0 ]] && active && [[ $(mainpid) != "$p" && $(procs) -eq 2 ]] && grep -q 'yelloweyed is running' "$T/reinstall.txt" && echo PASS || echo FAIL)" "install.sh --enable over the running service: the service is restarted on the files just installed" "exit $rc; main pid $p -> $(mainpid); processes $(procs)"
# /run/hostproc is the host's /proc, which inside.sh mounted there. With --procfs the sensor
# looks process ids up in it; its first self-check tells it whether the mount really shows the
# kernel's numbers.
dropin "[Service]\nExecStart=\nExecStart=/usr/local/lib/yelloweye/yelloweyed --config /etc/yelloweye/yelloweyed.json --out-dir /var/log/yelloweye --procfs /run/hostproc\n"
gin systemctl restart $U; waitfor 15 active; sleep 6.5
row "$([[ $(beat PidNamespace) == own && $(beat ProcLookups) == on && $(beat SelfChecksFailed) == 0 ]] && ! jhas 10 'does not show the kernel' && echo PASS || echo FAIL)" \
  "the unit with --procfs on the host's /proc: lookups are on, and the first self-check found the mount to be the host's" "heartbeat: PidNamespace $(beat PidNamespace), ProcLookups $(beat ProcLookups), self-checks passed $(beat SelfChecksPassed) failed $(beat SelfChecksFailed)"
no_dropin; gin systemctl restart $U; waitfor 15 active
gin systemctl stop $U; rc=$?
row "$([[ $rc -eq 0 && $(show ActiveState) == inactive && $(show Result) == success && $(show ExecMainStatus) == 0 && $(procs) -eq 0 && $(beat Reason) == stop ]] && jhas 5 'yelloweyed: stopped after ' && echo PASS || echo FAIL)" \
  "systemctl stop: an orderly stop, exit status 0, a stop heartbeat, nothing left running" "$(show ActiveState), result $(show Result), exit status $(show ExecMainStatus), processes $(procs), last heartbeat: $(beat Reason); $(jsince 5 | grep -m1 'stopped after' | cut -c1-60)"
gin systemctl start $U; waitfor 15 active
n=$(nevents)
gin sh -c "cd '$SENSOR' && ./install.sh --uninstall" > "$T/uninstall.txt" 2>&1; rc=$?
row "$([[ $rc -eq 0 && $(procs) -eq 0 ]] && ! gin test -e /etc/systemd/system/$U.service && ! gin test -e /usr/local/lib/yelloweye/yelloweyed && [[ $(gin systemctl is-enabled $U 2>&1) != enabled && $(nevents) -ge $n ]] && echo PASS || echo FAIL)" \
  "install.sh --uninstall with the service running: stopped, disabled, unit and programs removed, the events kept" "exit $rc; processes $(procs); unit file: $(gin test -e /etc/systemd/system/$U.service && echo there || echo gone); programs: $(gin test -e /usr/local/lib/yelloweye/yelloweyed && echo there || echo gone); event lines kept: $(nevents)"

# With KEEP the guest is left running and the log says how to enter and how to end it.
# Otherwise it is ended here, and the last row checks that nothing of it is left on the host.
if [[ -n ${KEEP:-} ]]; then
  log "KEEP=1: the guest stays up. Enter it: nsenter --target $INIT --mount --pid --cgroup --uts --ipc --net --root --wd /bin/bash   End it: kill -KILL $INIT"
else
  guest_down
  row "$([[ -z $(xc_other_sensor) && ! -d $CG && ! -e /etc/systemd/system/yetest.target && ! -e /etc/systemd/system/$U.service ]] && echo PASS || echo FAIL)" "the guest is ended: no process, no cgroup and no file of it is left on the host" "sensors: '$(xc_other_sensor)'; cgroup: $([[ -d $CG ]] && echo there || echo gone)"
fi
# The exit code is 0 only if no row failed. Skipped rows do not fail the run.
echo
echo "Failures: $FAILS. Skipped: $SKIPS."
[[ $FAILS -eq 0 ]]
