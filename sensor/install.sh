#!/usr/bin/env bash
# install.sh: install the reference sensor as a systemd service. Linux, as root.
#
#   sudo ./install.sh              check this host, install binaries, account and unit; start nothing
#   sudo ./install.sh --enable     the same, then enable and start yelloweyed.service and check that it runs
#   sudo ./install.sh --dry-run    check this host and say what would be done; change nothing
#   sudo ./install.sh --uninstall  stop and remove everything except /var/log/yelloweye. Where the sensor has taken
#                                  the place of auditd (replace-auditd.sh), auditd runs again first
#   --force                        with the above: install although the check found a reason not to
#   --as-root                      start the service as root instead of as the account yelloweye (see below)
#   --profile NAME                 minimal, balanced or verbose, in a configuration made from the default
#   --keep-hours N                 delete the sensor's own event files after N hours (default 0: never)
#   --config FILE                  install this configuration instead. It is checked before anything is changed
#   --replace-config               do the last three although there is a configuration already; the old one is kept
#                                  as yelloweyed.json.bak-DATE. Without it the one that is there stays
# ../get.sh fetches the kit and calls this script: the way to install with one line.
#
# What it puts where:
#   /usr/local/libexec/yelloweye/{yelloweyed,ye-kern}   root:root 0755 (yelloweyed refuses a ye-kern others can write)
#   /etc/systemd/system/yelloweyed.service         the hardened unit from this directory
#   /etc/yelloweye/yelloweyed.json                  root:yelloweye-logreaders 0640: what is logged and how it looks.
#                                                 One that is there already is left alone; the new default is
#                                                 then written next to it as yelloweyed.json.new
#   user yelloweye, group yelloweye-logreaders      the service account and the group that may read the logs
#   and in /etc/systemd/system/yelloweyed.service.d/, each only where this host needs it:
#   05-old-systemd.conf   systemd before 239 (RHEL 7, Ubuntu 18.04): what it would misunderstand is taken out
#   10-as-root.conf       with --as-root, or when this systemd cannot give an account CAP_BPF and CAP_PERFMON
#                         (older than 246: Ubuntu 20.04, RHEL 8). The service then starts as root with
#                         CAP_SYS_ADMIN and CAP_AUDIT_READ as its only capabilities, and both programs give
#                         them up once the kernel programs are attached.
#   20-fallback.conf      a kernel that cannot run the BPF programs (RHEL 7, Debian 10, Ubuntu 20.04 with
#                         Linux 5.4): process and logon events only, without BPF.
# auditd is neither needed nor touched (replace-auditd.sh is what puts the sensor in its place). The sensor reads the audit messages about logons and accounts
# where they enter the kernel, whether auditing is on or not. Only with 20-fallback.conf does it depend
# on that setting of the kernel (audit=1, or auditctl -e 1), which this script does not change.
# The log agent needs to be in yelloweye-logreaders to read /var/log/yelloweye (see DEPLOY-AND-TEST.md).
# When something does not work: TROUBLESHOOTING.md, and 'yelloweyed --doctor' as root.
set -euo pipefail
# Where the kit is (the directory of this script) and where things go. With "set -euo
# pipefail" above, a command that fails ends the installation on the spot, a variable that
# was never set is an error, and a pipeline fails if any part of it does.
umask 022
HERE=$(cd "$(dirname "$0")" && pwd)
# libexec and not lib: under the usual SELinux policies what systemd starts from there is a service
# like any other. A program in lib counts as a library and may not connect to anything (syslog over TCP).
# OLDLIB is where the programs were up to v10.
OLDLIB=/usr/local/lib/yelloweye
LIB=/usr/local/libexec/yelloweye
UNIT=/etc/systemd/system/yelloweyed.service
DROPDIR=/etc/systemd/system/yelloweyed.service.d
DROPIN=$DROPDIR/10-as-root.conf
CONF=/etc/yelloweye/yelloweyed.json
# die prints a reason to stderr and ends with exit code 1. say prints a line of progress.
die() { echo "install: $*" >&2; exit 1; }
say() { echo "install: $*"; }

# The arguments. MODE is install, dry or uninstall. ENABLE and FORCE are empty or 1. ASROOT is
# empty or the reason why the service will run as root: the reason is printed further down, so
# the variable holds a sentence and not a flag.
# NEWCONF, PROFILE and KEEP are what --config, --profile and --keep-hours gave, REPLACE is empty or 1.
MODE=install; ENABLE=""; FORCE=""; ASROOT=""; NEWCONF=""; PROFILE=""; KEEP=""; REPLACE=""
value() { [[ $# -ge 2 && -n $2 ]] || die "$1 needs a value"; }
while [[ $# -gt 0 ]]; do
  a=$1; shift
  case $a in
    --enable) ENABLE=1 ;;
    --dry-run) MODE=dry ;;
    --uninstall) MODE=uninstall ;;
    --force) FORCE=1 ;;
    --as-root) ASROOT="--as-root was given" ;;
    --replace-config) REPLACE=1 ;;
    --config) value "$a" "$@"; NEWCONF=$1; shift; [[ -f $NEWCONF && -r $NEWCONF ]] || die "--config: $NEWCONF is not a file that can be read" ;;
    --profile) value "$a" "$@"; PROFILE=$1; shift; [[ $PROFILE == minimal || $PROFILE == balanced || $PROFILE == verbose ]] || die "--profile: '$PROFILE' is not minimal, balanced or verbose" ;;
    --keep-hours) value "$a" "$@"; KEEP=$1; shift; [[ $KEEP =~ ^[0-9]{1,5}$ ]] || die "--keep-hours: '$KEEP' is not a number of hours" ;;
    *) die "unknown argument '$a' (--enable, --dry-run, --uninstall, --force, --as-root, --profile, --keep-hours, --config, --replace-config)" ;;
  esac
done
[[ -z $NEWCONF || -z $PROFILE$KEEP ]] || die "--config brings its own profile and options: leave out --profile and --keep-hours, or --config"
# Everything below writes to system directories or talks to the service manager.
[[ $(id -u) -eq 0 ]] || die "run as root"

# The service manager. Everything below is written for systemd; say so instead of failing
# halfway on a host that has another one.
# BY_HAND is the command line that starts the sensor without systemd and gives it what the
# unit gives it: its own account, the three capabilities and no others, and no way to gain more.
BY_HAND="setpriv --reuid yelloweye --regid yelloweye-logreaders --clear-groups --inh-caps +bpf,+perfmon,+audit_read --ambient-caps +bpf,+perfmon,+audit_read --bounding-set -all,+bpf,+perfmon,+audit_read --no-new-privs $LIB/yelloweyed --out-dir /var/log/yelloweye"
if ! command -v systemctl >/dev/null || [[ ! -d /run/systemd/system ]]; then
  die "this host does not run systemd, and this installer only knows systemd. The sensor itself does not need it: copy yelloweyed and ye-kern from bin/ (bin/aarch64/ on arm64) to $LIB (root:root, 0755), create the account, and start it from your init system like this (before Linux 5.11 with 'ulimit -l unlimited' in front): $BY_HAND. INSTALL.md, 'Without systemd', has it step by step."
fi

# Uninstall: stop and disable the service and remove what an installation put there. The
# configuration, the logs, the account and the group stay. The logs are evidence, and an account that still owns
# files should not be removed: a later account could get its number and the files with it.
if [[ $MODE == uninstall ]]; then
  # Not a moment without a recorder: first auditd, then the end of the sensor.
  if [[ -f /etc/yelloweye/auditd-before ]]; then
    bash "$HERE/replace-auditd.sh" --undo || die "auditd does not run again (above), so the sensor stays. Without either: rm /etc/yelloweye/auditd-before, then this once more"
  fi
  systemctl disable --now yelloweyed.service 2>/dev/null || true
  rm -f "$UNIT" "$DROPDIR"/{05-old-systemd,10-as-root,20-fallback}.conf
  if [[ -L $OLDLIB ]]; then rm -f "$OLDLIB"; else rm -f "$OLDLIB/yelloweyed" "$OLDLIB/ye-kern"; fi
  rm -f "$LIB"/{,.}{yelloweyed,ye-kern}{,.new}
  rmdir "$LIB" "$OLDLIB" "$DROPDIR" 2>/dev/null || true
  systemctl daemon-reload
  say "removed. /etc/yelloweye, /var/log/yelloweye, user yelloweye and group yelloweye-logreaders were left in place."
  exit 0
fi

# Install. First what has to be true before anything is copied: the binaries are for this
# machine and they exist.
ARCH=$(uname -m)
case $ARCH in
  x86_64) BIN=$HERE/bin ;;
  aarch64) BIN=$HERE/bin/aarch64 ;;
  *) die "this host is $ARCH. The sensor is built for x86_64 and aarch64: the kernel programs read the registers of these two." ;;
esac
for f in yelloweyed ye-kern; do [[ -x $BIN/$f ]] || die "$BIN/$f not found: run ./build.sh first"; done
# Say where the binaries come from before root installs and runs them.
for f in yelloweyed ye-kern; do
  [[ $(stat -c %u "$BIN/$f") -eq 0 ]] || echo "install: note: $BIN/$f is not owned by root; make sure nobody else could have replaced it" >&2
done
# Compare the binaries with the list that came with the kit. A difference is not an error: a
# local build with another compiler has other bytes. The line says which of the two is about
# to be installed.
if [[ -f $BIN/SHA256SUMS ]] && command -v sha256sum >/dev/null; then
  if (cd "$BIN" && sha256sum -c --quiet SHA256SUMS >/dev/null 2>&1); then
    say "binaries match bin/SHA256SUMS (the build the kit was tested with)"
  else
    say "binaries differ from bin/SHA256SUMS: a local build (expected after ./build.sh with another toolchain)"
  fi
fi

# The configuration this installation brings: the file of --config, or the default of the kit with
# the profile and the hours put in. It is written to a private directory and read once by the
# daemon that will use it, so that a mistake ends the installation here and not at the start of
# the service. SRC is that file.
WORK=$(mktemp -d /run/yelloweye-install.XXXXXX) || die "cannot make a directory in /run"
trap 'rm -rf "$WORK"' EXIT
SRC=$WORK/yelloweyed.json
cp "${NEWCONF:-$HERE/yelloweyed.json}" "$SRC"
chmod 0600 "$SRC"
# put <line of the default file, a pattern> <the line to put there>: the line has to be there, or the
# default file was changed and this script was not.
A_PROFILE='  "profile": "[a-z]+",'; NO_OPTIONS='  "options": [{][}],'; A_KEEP='  "options": [{] "keep-hours": [0-9]+ [}],'
put() {
  grep -qxE -- "$1" "$SRC" || die "$HERE/yelloweyed.json has no line '$1' any more: give --config FILE instead"
  awk -v old="^$1\$" -v new="$2" '$0 ~ old { print new; next } { print }' "$SRC" > "$SRC.new" && mv "$SRC.new" "$SRC"
}
[[ -z $PROFILE ]] || put "$A_PROFILE" "  \"profile\": \"$PROFILE\","
[[ -z $KEEP || $KEEP -eq 0 ]] || put "$NO_OPTIONS" "  \"options\": { \"keep-hours\": $KEEP },"
# A configuration as it was before these two were put in, to see whether there is more in it.
plain() { sed -E -e "s/^$A_PROFILE\$/PROFILE/" -e "s/^($NO_OPTIONS|$A_KEEP)\$/OPTIONS/" "$1"; }
if [[ -n $NEWCONF$PROFILE$KEEP ]]; then
  "$BIN/yelloweyed" --config "$SRC" --check-config > "$WORK/check" 2>&1 || { sed 's/^/install:   /' "$WORK/check" >&2; die "the configuration has a mistake (above). Nothing was installed."; }
fi

# Can this kernel run the BPF programs? "ye-kern --check" loads each of them once and says so in a
# line of JSON. "proc_only" means: not these, but process events are possible without them. That
# takes other capabilities, which every systemd since 229 can give an account.
FALLBACK=""
# ye-kern ends with a code of its own for every answer but "ready", and with "set -e" and
# "pipefail" that code would end this script here, without a word.
CHECK=$("$BIN/ye-kern" --check --json 2>/dev/null || true)
VERDICT=$(sed -n 's/.*"result":"\([a-z_]*\)".*/\1/p' <<<"$CHECK" | head -n1)
if [[ $VERDICT == proc_only ]]; then
  FALLBACK=1
  say "note: this kernel ($(uname -r)) cannot run the BPF programs. The sensor will report processes and logons only, and no file, network or kernel events (sensor/yelloweyed-fallback.conf says which kernels can do more)."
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
  [[ -n $FALLBACK ]] && { [[ $SDV -ge 229 ]]; return; }     # the fallback needs none of the two
  grep -qa 'cap_bpf' /usr/lib/systemd/libsystemd-shared-*.so /lib/systemd/libsystemd-shared-*.so 2>/dev/null
}
# A systemd that does not know the two capabilities cannot give them to an account. The
# drop-in that starts the service as root is used then, exactly as with --as-root.
if [[ -z $ASROOT ]] && ! caps_known; then
  ASROOT="systemd $SDV cannot give an account CAP_BPF and CAP_PERFMON (it is older than 246 and does not know them)"
  [[ -n $FALLBACK ]] && ASROOT="systemd $SDV cannot give an account capabilities (AmbientCapabilities= came with 229)"
fi
# CAP_AUDIT_READ is one more question: systemd takes the capabilities apart with libcap, and the one
# of Ubuntu 18.04 (2.25) is too old for this name. systemd then starts the service without it and
# says nothing. So a program that only looks at its own capabilities is started the same way.
audit_read_works() {
  [[ -z $SDV || $SDV -ge 246 || $SDV -lt 232 ]] ||      # systemd-run --wait came with 232
    systemd-run --quiet --wait -p User=nobody -p AmbientCapabilities=CAP_AUDIT_READ -p CapabilityBoundingSet=CAP_AUDIT_READ \
      grep -q '^CapEff:.*2000000000$' /proc/self/status >/dev/null 2>&1
}
if [[ -z $ASROOT ]] && ! audit_read_works; then
  ASROOT="systemd $SDV on this host cannot give an account CAP_AUDIT_READ (its libcap does not know it), and without it there are no messages about logons"
fi
# Some of the programs are kprobes on arm64 before Linux 6.4 (Debian 11 and 12, Ubuntu 22.04) and on
# RHEL 8. Two things leave those to root alone: kernel.perf_event_paranoid above 2, which only Debian
# and Ubuntu have, and every kernel before 5.8, where CAP_PERFMON arrived.
PARANOID=$(cat /proc/sys/kernel/perf_event_paranoid 2>/dev/null || echo 0)
IFS=.- read -r KMAJ KMIN _ <<<"$(uname -r)"
if [[ -z $ASROOT && $CHECK == *'"kprobes":true'* ]]; then
  if [[ $PARANOID -gt 2 ]]; then ASROOT="this kernel gives kprobes to root only (kernel.perf_event_paranoid is $PARANOID), and three of the programs are kprobes here: DNS queries, UDP and the messages about logons"
  elif [[ $KMAJ.$KMIN =~ ^([0-4]\.|5\.[0-7]$) ]]; then ASROOT="this kernel gives kprobes to root only, as all before Linux 5.8 do, and those that report file creations are kprobes here"; fi
fi
if [[ -n $ASROOT ]]; then
  [[ -f $HERE/yelloweyed-as-root.conf ]] || die "$HERE/yelloweyed-as-root.conf is missing from the kit"
  if [[ -n $FALLBACK ]]; then
    say "note: $ASROOT. The service will start as root with CAP_NET_ADMIN, CAP_SYS_PTRACE and CAP_AUDIT_READ as its only capabilities."
  else
    say "note: $ASROOT. The service will start as root with CAP_SYS_ADMIN and CAP_AUDIT_READ as its only capabilities; yelloweyed and ye-kern give them up once the kernel programs are attached (TROUBLESHOOTING.md, 'Older systemd')."
  fi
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
DOCTOR=(--doctor --out-dir /var/log/yelloweye)
if [[ -e $CONF && -z $REPLACE ]]; then DOCTOR+=(--config "$CONF"); else DOCTOR+=(--config "$SRC"); fi
[[ -n $FALLBACK ]] && DOCTOR+=(--fallback)
# An update: the live test would go through the sensor that is running, and what is wrong with that one
# may be what this update puts right.
if systemctl is-active -q yelloweyed.service; then
  DOCTOR+=(--no-live)
  say "the service is running and will be updated, so there is no live test here"
fi
"$BIN/yelloweyed" "${DOCTOR[@]}" 2>&1 | sed 's/^/install:   /'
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
  say "dry run, nothing was changed. It would: create group yelloweye-logreaders and user yelloweye (if missing), copy yelloweyed and ye-kern to $LIB, write $CONF (unless it is there), $UNIT${ASROOT:+ and $DROPIN (the service as root)}${FALLBACK:+ and $DROPDIR/20-fallback.conf (without BPF)}${ENABLE:+, enable and start yelloweyed.service}."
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
# Everything that is replaced is written under another name first and then takes the place of the old
# one. So there is a whole file at any moment, also when the disk is full or the host stops here.
# replace <group> <mode> <from> <to>
replace() {
  local new=${4%/*}/.${4##*/}.new
  { install -o root -g "$1" -m "$2" "$3" "$new" && mv -f "$new" "$4"; } || { rm -f "$new"; die "cannot write $4. What was there is untouched."; }
}
install -d -o root -g root -m 0755 "$LIB"
# The two belong together, so neither gets its place before both are on the disk.
for f in yelloweyed ye-kern; do
  install -o root -g root -m 0755 "$BIN/$f" "$LIB/.$f.new" || { rm -f "$LIB"/.{yelloweyed,ye-kern}.new; die "cannot write to $LIB. What was there is untouched."; }
done
for f in yelloweyed ye-kern; do mv -f "$LIB/.$f.new" "$LIB/$f"; done
# An installation of v10 or earlier: its place becomes a link, because a drop-in or a script of yours
# may name it.
if [[ -d $OLDLIB && ! -L $OLDLIB ]]; then
  rm -f "$OLDLIB/yelloweyed" "$OLDLIB/ye-kern"
  if rmdir "$OLDLIB" 2>/dev/null; then ln -s "$LIB" "$OLDLIB"; say "the programs are in $LIB now; $OLDLIB is a link to it"; fi
fi
replace root 0644 "$HERE/yelloweyed.service" "$UNIT"
# The configuration. It decides what is not logged, so only root may write it, and the sensor
# refuses one that others can. It may name paths of secrets (watch.read), so not everybody may
# read it. The file of this host is never overwritten.
install -d -o root -g root -m 0755 "$(dirname "$CONF")"
if [[ -e $CONF && -n $REPLACE ]] && ! cmp -s "$SRC" "$CONF"; then
  OLD=$CONF.bak-$(date -u +%Y%m%dT%H%M%SZ)
  mv "$CONF" "$OLD"
  say "the configuration that was there is now $OLD"
fi
if [[ ! -e $CONF ]]; then
  replace yelloweye-logreaders 0640 "$SRC" "$CONF"
elif [[ -n $NEWCONF$PROFILE$KEEP ]] && ! cmp -s "$SRC" "$CONF"; then
  say "kept $CONF as it is: --config, --profile and --keep-hours are for a host without one. --replace-config puts the new one in its place."
elif cmp -s "$HERE/yelloweyed.json" "$CONF.new"; then :      # it is there since the last time
elif [[ $(plain "$HERE/yelloweyed.json") != "$(plain "$CONF")" ]]; then
  install -o root -g yelloweye-logreaders -m 0640 "$HERE/yelloweyed.json" "$CONF.new"
  say "kept $CONF as it is; the default of this version is next to it as $(basename "$CONF").new"
fi
# drop <file name in the unit's directory> <file in the kit> <wanted, or empty> <what it means when it
# goes>: a drop-in this host needs, or the removal of one that an earlier installation left.
drop() {
  if [[ -n $3 ]]; then
    install -d -o root -g root -m 0755 "$DROPDIR"
    replace root 0644 "$HERE/$2" "$DROPDIR/$1"
  elif [[ -e $DROPDIR/$1 ]]; then
    rm -f "$DROPDIR/$1"; rmdir "$DROPDIR" 2>/dev/null || true
    say "removed $DROPDIR/$1: $4"
  fi
}
OLDSD=""; if [[ -n $SDV && $SDV -lt 239 ]]; then OLDSD=1; fi
drop 05-old-systemd.conf yelloweyed-old-systemd.conf "$OLDSD" "this systemd understands the whole unit"
drop 10-as-root.conf yelloweyed-as-root.conf "$ASROOT" "the service runs as the account yelloweye again"
drop 20-fallback.conf yelloweyed-fallback.conf "$FALLBACK" "this kernel runs the BPF programs"
# From 235 on systemd makes this directory itself (LogsDirectory=).
[[ -z $OLDSD ]] || install -d -o "$([[ -n $ASROOT ]] && echo root || echo yelloweye)" -g yelloweye-logreaders -m 0750 /var/log/yelloweye
# The files of an installation that ran as the other account: the sensor goes on writing the one of
# this hour. (systemd does it only for a directory that has the wrong owner itself.)
OWNER=$([[ -n $ASROOT ]] && echo root || echo yelloweye); RAN=""
if [[ -d /var/log/yelloweye && -n $(find /var/log/yelloweye -maxdepth 1 -type f -name 'events-*.json' ! -user "$OWNER" -print | head -n 1) ]]; then
  ! systemctl is-active -q yelloweyed.service || { RAN=1; systemctl stop yelloweyed.service || true; }
  chown "$OWNER:yelloweye-logreaders" /var/log/yelloweye
  find /var/log/yelloweye -maxdepth 1 -type f -links 1 -name 'events-*.json' ! -user "$OWNER" -exec chown -h "$OWNER:yelloweye-logreaders" {} +
  say "the event files that are there now belong to $OWNER, as the service does"
fi
# With SELinux, the labels its policy has for these files. install(1) of RHEL 8 gives a unit one
# that systemd may not read ("Unit file yelloweyed.service does not exist").
if command -v restorecon >/dev/null; then
  for f in "$UNIT" "$DROPDIR" "$LIB" "$(dirname "$CONF")"; do [[ ! -e $f ]] || restorecon -R "$f" || true; done
fi
# Let systemd read the new unit and say what it thinks of it. What verify prints is for the
# reader and does not stop the installation.
systemctl daemon-reload
[[ -z $RAN || -n $ENABLE ]] || systemctl start yelloweyed.service || true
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
  64) why="a mistake in $CONF or in the ExecStart= arguments of $UNIT" ;;
  2) why="the sensor crashed (the lines above have the Go runtime's report); systemd starts it again" ;;
  10) why="the capabilities did not reach the sensor (CAP_BPF, CAP_PERFMON and CAP_AUDIT_READ, or CAP_SYS_ADMIN and CAP_AUDIT_READ with --as-root): look for 'capability' in the lines above and in 'journalctl -b', and for a security module that denies bpf" ;;
  11) why="this kernel has no BTF (/sys/kernel/btf/vmlinux)" ;;
  12) why="this kernel lacks something the sensor cannot do without" ;;
  13) why="this kernel's verifier rejected the programs" ;;
  *) why="see the lines above" ;;
esac
die "$why. TROUBLESHOOTING.md lists the causes by exit code; '$LIB/yelloweyed --doctor' as root checks this host."
