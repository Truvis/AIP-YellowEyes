# shellcheck shell=bash
# lib/sdguest.sh: a systemd of the test's own, as PID 1 of fresh namespaces. Sourced, after xcbase.sh,
# by the tests that install something for real: sensor-security/sensor-systemd.sh and
# sensor-security/oneline.sh.
#
# Its root is an overlay of the host's root whose every write lands in a tmpfs; /proc/sys and /sys
# are read-only in there and no unit of the host's image is started. Nothing on the host changes,
# and when the test ends, the kernel ends every process of the guest with its PID 1.
#
# The caller has set T, a private directory. guest_boot starts the guest and gin runs a command in
# it; with KEEP=1 it is left running at the end.

# FAILS and SKIPS count rows. INIT is the guest's PID 1 as the host numbers it, UNSHARE the
# unshare process that is its parent, CG the cgroup the guest lives in.
FAILS=0; SKIPS=0; INIT=""; UNSHARE=""; CG=""
log() { printf '%s: %s\n' "${LOGNAME_:-systemd}" "$*" >&2; }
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
