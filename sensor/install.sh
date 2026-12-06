#!/usr/bin/env bash
# install.sh: install the reference sensor as a systemd service. Linux, as root.
#
#   sudo ./install.sh              check this host, install binaries, account and unit; start nothing
#   sudo ./install.sh --enable     the same, then enable and start yelloweyed.service and check that it runs
#   sudo ./install.sh --dry-run    check this host and say what would be done; change nothing
#   sudo ./install.sh --uninstall  stop and remove everything except /var/log/yelloweye
#   --force                        with the above: install although the check found a reason not to
#   --as-root                      start the service as root instead of as the account yelloweye (see below)
#
# What it puts where:
#   /usr/local/lib/yelloweye/{yelloweyed,ye-kern}   root:root 0755 (yelloweyed refuses a ye-kern others can write)
#   /etc/systemd/system/yelloweyed.service         the hardened unit from this directory
#   user yelloweye, group yelloweye-logreaders      the service account and the group that may read the logs
#   /etc/systemd/system/yelloweyed.service.d/10-as-root.conf   only with --as-root, or when this systemd
#                                                 cannot give an account CAP_BPF and CAP_PERFMON (older than
#                                                 246: Ubuntu 20.04, RHEL 8). The service then starts as root
#                                                 with CAP_SYS_ADMIN as its only capability, and both programs
#                                                 give that up once the kernel programs are attached.
# The log agent needs to be in yelloweye-logreaders to read /var/log/yelloweye (see DEPLOY-AND-TEST.md).
# When something does not work: TROUBLESHOOTING.md, and 'yelloweyed --doctor' as root.
set -euo pipefail
# Where the kit is (the directory of this script) and where things go. With "set -euo
# pipefail" above, a command that fails ends the installation on the spot, a variable that
# was never set is an error, and a pipeline fails if any part of it does.
HERE=$(cd "$(dirname "$0")" && pwd)
LIB=/usr/local/lib/yelloweye
UNIT=/etc/systemd/system/yelloweyed.service
DROPIN=/etc/systemd/system/yelloweyed.service.d/10-as-root.conf
# die prints a reason to stderr and ends with exit code 1. say prints a line of progress.
die() { echo "install: $*" >&2; exit 1; }
say() { echo "install: $*"; }

# The arguments. MODE is install, dry or uninstall. ENABLE and FORCE are empty or 1. ASROOT is
# empty or the reason why the service will run as root: the reason is printed further down, so
# the variable holds a sentence and not a flag.
MODE=install; ENABLE=""; FORCE=""; ASROOT=""
for a in "$@"; do
  case $a in
    --enable) ENABLE=1 ;;
    --dry-run) MODE=dry ;;
    --uninstall) MODE=uninstall ;;
    --force) FORCE=1 ;;
    --as-root) ASROOT="--as-root was given" ;;
    *) die "unknown argument '$a' (--enable, --dry-run, --uninstall, --force, --as-root)" ;;
  esac
done
# Everything below writes to system directories or talks to the service manager.
[[ $(id -u) -eq 0 ]] || die "run as root"

# The service manager. Everything below is written for systemd; say so instead of failing
# halfway on a host that has another one.
# BY_HAND is the command line that starts the sensor without systemd and gives it what the
# unit gives it: its own account, the two capabilities and no others, and no way to gain more.
BY_HAND="setpriv --reuid yelloweye --regid yelloweye-logreaders --clear-groups --inh-caps +bpf,+perfmon --ambient-caps +bpf,+perfmon --bounding-set -all,+bpf,+perfmon --no-new-privs $LIB/yelloweyed --out-dir /var/log/yelloweye"
if ! command -v systemctl >/dev/null || [[ ! -d /run/systemd/system ]]; then
  die "this host does not run systemd, and this installer only knows systemd. The sensor itself does not need it: copy bin/yelloweyed and bin/ye-kern to $LIB (root:root, 0755), create the account, and start it from your init system like this: $BY_HAND"
fi

# Uninstall: stop and disable the service and remove what an installation put there. The
# logs, the account and the group stay. The logs are evidence, and an account that still owns
# files should not be removed: a later account could get its number and the files with it.
if [[ $MODE == uninstall ]]; then
  systemctl disable --now yelloweyed.service 2>/dev/null || true
  rm -f "$UNIT" "$DROPIN" "$LIB/yelloweyed" "$LIB/ye-kern"
  rmdir "$LIB" "$(dirname "$DROPIN")" 2>/dev/null || true
  systemctl daemon-reload
  say "removed. /var/log/yelloweye, user yelloweye and group yelloweye-logreaders were left in place."
  exit 0
fi

# Install. First what has to be true before anything is copied: the binaries are for this
# machine and they exist.
ARCH=$(uname -m)
[[ $ARCH == x86_64 ]] || die "this build is for x86_64 and this host is $ARCH. The file and kernel modules read x86-64 registers; other architectures are not supported yet."
for f in yelloweyed ye-kern; do [[ -x $HERE/bin/$f ]] || die "$HERE/bin/$f not found: run ./build.sh first"; done
# Say where the binaries come from before root installs and runs them.
for f in yelloweyed ye-kern; do
  [[ $(stat -c %u "$HERE/bin/$f") -eq 0 ]] || echo "install: note: $HERE/bin/$f is not owned by root; make sure nobody else could have replaced it" >&2
done
# Compare the binaries with the list that came with the kit. A difference is not an error: a
# local build with another compiler has other bytes. The line says which of the two is about
# to be installed.
if [[ -f $HERE/bin/SHA256SUMS ]] && command -v sha256sum >/dev/null; then
  if (cd "$HERE/bin" && sha256sum -c --quiet SHA256SUMS >/dev/null 2>&1); then
    say "binaries match bin/SHA256SUMS (the build the kit was tested with)"
  else
    say "binaries differ from bin/SHA256SUMS: a local build (expected after ./build.sh with another toolchain)"
  fi
fi

# Can this systemd give an account the two capabilities? From 246 on it defines CAP_PERFMON and
# CAP_BPF itself. An older one knows the capabilities of the kernel headers it was built with
# and nothing else, by name or by number (src/basic/cap-list.c of 239 and 245 refuse a number
# above the last name they know), so "AmbientCapabilities=CAP_BPF CAP_PERFMON" is ignored there
# and the sensor would end with exit code 10. Ubuntu 20.04's 245 is such a one; whether an
# older one was rebuilt with newer headers shows in its library.
# SDV is the version of systemd as a number: the second word of the first line (awk's +0
# makes a number of it even when something follows the digits). caps_known answers the
# question above: yes from 246 on and when the version cannot be read, otherwise only when
# the name of the capability is found in systemd's own shared library.
SDV=$(systemctl --version 2>/dev/null | awk 'NR==1{print $2+0}')
caps_known() {
  [[ -z $SDV || $SDV -ge 246 ]] && return 0
  grep -qa 'cap_bpf' /usr/lib/systemd/libsystemd-shared-*.so /lib/systemd/libsystemd-shared-*.so 2>/dev/null
}
# A systemd that does not know the two capabilities cannot give them to an account. The
# drop-in that starts the service as root is used then, exactly as with --as-root.
if [[ -z $ASROOT ]] && ! caps_known; then
  ASROOT="systemd $SDV cannot give an account CAP_BPF and CAP_PERFMON (it is older than 246 and does not know them)"
fi
if [[ -n $ASROOT ]]; then
  [[ -f $HERE/yelloweyed-as-root.conf ]] || die "$HERE/yelloweyed-as-root.conf is missing from the kit"
  say "note: $ASROOT. The service will start as root with CAP_SYS_ADMIN as its only capability; yelloweyed and ye-kern give it up once the kernel programs are attached (TROUBLESHOOTING.md, 'Older systemd')."
fi
if [[ -n $SDV && $SDV -lt 247 ]]; then
  say "note: systemd $SDV ignores the unit settings it does not know (ProtectProc= on 245 and 246; on 239 also ProtectClock=, ProtectHostname=, ProtectKernelLogs= and RestrictSUIDSGID=) and says so in its log. The sensor works without them."
fi

# Can this host run it? The doctor checks kernel, BTF, lockdown and the binaries, and loads
# every program once; then it runs the sensor for a few seconds in a private directory and
# looks for one event per module. 0: ready, 3: runs with warnings, 1: cannot run.
say "checking this host (bin/yelloweyed --doctor):"
# The doctor's exit code is the result here, so a failure must not end the script for these
# lines. Its output is shown indented under ours. PIPESTATUS[0] is the doctor's code; $? would
# be sed's.
set +e
"$HERE/bin/yelloweyed" --doctor --out-dir /var/log/yelloweye 2>&1 | sed 's/^/install:   /'
DOC=${PIPESTATUS[0]}
set -e
case $DOC in
  0) ;;
  3) say "the check has warnings (above). Installing anyway: the sensor says in every heartbeat what it cannot do on this host." ;;
  *) if [[ -n $FORCE ]]; then say "the check found a reason the sensor cannot run here (above); installing anyway because of --force"
     else die "the check found a reason the sensor cannot run here (above). Nothing was installed. TROUBLESHOOTING.md has the causes one by one; --force installs anyway."; fi ;;
esac

# --dry-run ends here: the host was checked and nothing was written.
if [[ $MODE == dry ]]; then
  say "dry run, nothing was changed. It would: create group yelloweye-logreaders and user yelloweye (if missing), copy yelloweyed and ye-kern to $LIB, write $UNIT${ASROOT:+ and $DROPIN (the service as root)}${ENABLE:+, enable and start yelloweyed.service}."
  exit 0
fi

# The group that may read the logs, and the account the service runs as. Both are system
# accounts. The user has no home directory and no shell, and its primary group is the readers'
# group, so that the files it creates belong to that group.
getent group yelloweye-logreaders >/dev/null || groupadd --system yelloweye-logreaders
id yelloweye >/dev/null 2>&1 || useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin \
  --gid yelloweye-logreaders yelloweye
# The binaries, owned by root and writable by nobody else: yelloweyed checks exactly that
# before it runs ye-kern (checkKern in daemon/main.go). Then the unit.
install -d -o root -g root -m 0755 "$LIB"
install -o root -g root -m 0755 "$HERE/bin/yelloweyed" "$HERE/bin/ye-kern" "$LIB/"
install -o root -g root -m 0644 "$HERE/yelloweyed.service" "$UNIT"
# The drop-in for a service that runs as root, or the removal of one that an earlier
# installation left behind.
if [[ -n $ASROOT ]]; then
  install -d -o root -g root -m 0755 "$(dirname "$DROPIN")"
  install -o root -g root -m 0644 "$HERE/yelloweyed-as-root.conf" "$DROPIN"
elif [[ -e $DROPIN ]]; then
  rm -f "$DROPIN"; rmdir "$(dirname "$DROPIN")" 2>/dev/null || true      # left by an earlier install that needed it
  say "removed $DROPIN: the service runs as the account yelloweye again"
fi
# Let systemd read the new unit and say what it thinks of it. What verify prints is for the
# reader and does not stop the installation.
systemctl daemon-reload
if command -v systemd-analyze >/dev/null; then
  systemd-analyze verify "$UNIT" 2>&1 | sed 's/^/install: verify: /' || true
fi
# Without --enable this is the end: the service is installed and not started.
if [[ -z $ENABLE ]]; then
  say "installed. Review $UNIT, then: systemctl enable --now yelloweyed.service"
  exit 0
fi

# Start the service and wait up to ten seconds for systemd's verdict, active or failed.
systemctl enable yelloweyed.service
systemctl restart yelloweyed.service || true   # the unit is Type=notify: this returns once the sensor is attached, or has failed
STATE=inactive
for _ in 1 2 3 4 5 6 7 8 9 10; do
  STATE=$(systemctl is-active yelloweyed.service 2>/dev/null || true)
  [[ $STATE == active || $STATE == failed ]] && break
  sleep 1
done
if [[ $STATE == active ]]; then
  journalctl -u yelloweyed.service -n 6 --no-pager -o cat 2>/dev/null | sed 's/^/install:   /' || true
  say "yelloweyed is running. Events are written to /var/log/yelloweye/events-YYYYMMDDHH.json; '$LIB/yelloweyed --doctor' as root tests it end to end."
  exit 0
fi
# It did not start. Show what it said, and translate its exit code: the codes are the ones
# listed in daemon/main.go and kern/ye-kern.c.
CODE=$(systemctl show -p ExecMainStatus --value yelloweyed.service 2>/dev/null || true)
echo "install: yelloweyed did not start (state: $STATE, exit code ${CODE:-unknown}). Its own words:" >&2
journalctl -u yelloweyed.service -n 15 --no-pager -o cat 2>/dev/null | sed 's/^/install:   /' >&2 || true
case ${CODE:-} in
  64) why="a mistake in the ExecStart= arguments of $UNIT" ;;
  2) why="the sensor crashed (the lines above have the Go runtime's report); systemd starts it again" ;;
  10) why="the capabilities did not reach the sensor (CAP_BPF and CAP_PERFMON, or CAP_SYS_ADMIN with --as-root): look for 'capability' in the lines above and in 'journalctl -b', and for a security module that denies bpf" ;;
  11) why="this kernel has no BTF (/sys/kernel/btf/vmlinux)" ;;
  12) why="this kernel lacks something the sensor cannot do without" ;;
  13) why="this kernel's verifier rejected the programs" ;;
  *) why="see the lines above" ;;
esac
die "$why. TROUBLESHOOTING.md lists the causes by exit code; '$LIB/yelloweyed --doctor' as root checks this host."
