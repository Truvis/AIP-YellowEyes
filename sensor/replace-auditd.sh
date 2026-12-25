#!/usr/bin/env bash
# replace-auditd.sh: put the sensor in the place of auditd on this host, or give the place back. As root.
#
#   sudo ./replace-auditd.sh --show    what becomes of each audit rule and what would be done; change nothing
#   sudo ./replace-auditd.sh           do it. The sensor has to be installed and running
#   sudo ./replace-auditd.sh --undo    auditd as it was before. The sensor stays, with the settings it has
#   --force                            although something speaks against it (each reason is printed). It does not
#                                      help where the sensor does not run: a host is not left without a recorder
#   --replace-config                   although the sensor's configuration has settings of your own in it; the
#                                      old file is kept as yelloweyed.json.bak-DATE
#
# What it does: reads the rules the kernel has (auditctl -l), makes the sensor's configuration from them
# (yelloweyed --from-audit), restarts the sensor and waits until it reports. Only then auditd is stopped and
# disabled and its rules are unloaded. Nothing below /etc/audit is changed or removed, and that is what
# --undo needs: auditd reads its rules from there again.
#
# Auditing itself stays on in the kernel, without rules, set at every start by yelloweye-audit.service: changes
# of the firewall, of audit rules and of a network card's mode are only reported while it is on. Its one rule,
# "-a never,task", takes the work for auditing out of the system calls. A baseline that stops the host when an
# audit record is lost (-f 2) would do so for messages that no daemon takes any more, so that becomes -f 1.
#
# A baseline that asks for auditd by name (DISA STIG, CIS, evidence for PCI DSS) goes on asking for it.
#
# Exit codes: 0 done, or there is no auditd here; 1 not done, and why, with auditd as it was; 2 half done, and what is missing.
set -euo pipefail
umask 077

HERE=$(cd "$(dirname "$0")" && pwd)
LIB=/usr/local/libexec/yelloweye
CONF=/etc/yelloweye/yelloweyed.json
BEFORE=/etc/yelloweye/auditd-before        # what --undo needs to know: the units that were enabled, and failure=2
MADE=/etc/yelloweye/from-audit.sum         # the checksum of the configuration as this script made it
UNIT=/etc/systemd/system/yelloweye-audit.service
say() { echo "replace-auditd: $*"; }
die() { echo "replace-auditd: $*" >&2; exit 1; }

MODE="do"; FORCE=""; REPLACE=""
for a in "$@"; do
  case $a in
    --show) MODE=show ;;
    --undo) MODE=undo ;;
    --force) FORCE=1 ;;
    --replace-config) REPLACE=1 ;;
    -h|--help) sed -n '2,/^set -/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
    *) die "unknown argument '$a' (--show, --undo, --force, --replace-config)" ;;
  esac
done
[[ $(id -u) -eq 0 ]] || die "run as root"
if ! command -v systemctl >/dev/null || [[ ! -d /run/systemd/system ]]; then die "this host does not run systemd. README.md, 'Replacing auditd', has the steps"; fi
# Whether there is such a unit. Only a clear "no" counts as one: "systemctl cat" has failed now and then on Fedora 44
# for a unit that was there, and an auditd that is overlooked goes on beside the sensor.
unit() { case $(systemctl show -p LoadState "$1" 2>/dev/null) in LoadState=not-found|LoadState=masked) return 1 ;; esac; }
# Since audit 4 the programs for the rules are a package of their own (audit-rules), and the images of RHEL 10
# and its relatives have auditd without it: AUDITCTL is empty then, and there are no rules.
AUDITCTL=$(PATH=$PATH:/usr/sbin:/sbin command -v auditctl) || AUDITCTL=""
if [[ -z $AUDITCTL ]] && ! unit auditd.service; then
  [[ $MODE != undo ]] || die "auditd is not installed any more"
  say "auditd is not installed here, so there is nothing to replace"; exit 0
fi

# The state of the kernel: 0 off, 1 on, 2 on and locked until the next start.
state() { [[ -z $AUDITCTL ]] || "$AUDITCTL" -s 2>/dev/null | sed -nE 's/.*enabled[ =]([0-9]).*/\1/p' | head -n 1; }
rules() { [[ -z $AUDITCTL ]] || "$AUDITCTL" -l 2>/dev/null; }
# What the kernel does when it loses a record: 0 nothing, 1 a line in its log, 2 stop the host (panic).
failure() { [[ -z $AUDITCTL ]] || "$AUDITCTL" -s 2>/dev/null | sed -nE 's/.*(failure|flag)[ =]([0-9]).*/\2/p' | head -n 1; }
# "Never, for any process" is no rule about anything. It is what this script leaves behind, and what Fedora and
# others ship: a second run must not make a configuration out of it and lose the one made from the rules.
real() { grep -E '^ *-[aAw] ' | grep -cvE '^ *-[aA] +(never,task|task,never) *$' || true; }
units() { grep '\.service$' "$BEFORE" || true; }
# Disable the units that were enabled, and see whether they are: one that is left would be back at the next
# start of the host, with its rules.
disable_units() {
  local u left=""
  while read -r u; do systemctl disable "$u" >/dev/null 2>&1 || true; done < <(units)
  for u in auditd.service audit-rules.service; do [[ $(systemctl is-enabled "$u" 2>/dev/null) != enabled ]] || left+=" $u"; done
  [[ -z $left ]] || { say "still started with this host:$left. 'systemctl disable$left' says why" >&2; return 1; }
}
# auditd's unit refuses "systemctl stop" on many distributions, to have the login id of whoever does it in the
# log. A signal is what their own "service auditd stop" sends.
stop_auditd() {
  systemctl stop auditd.service 2>/dev/null || {
    local pid; pid=$(systemctl show -p MainPID auditd.service | cut -d= -f2)
    [[ ${pid:-0} -eq 0 ]] || kill -TERM "$pid"
  }
  # "deactivating" is not the end: what the unit runs after the daemon (ExecStopPost) is still to come.
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    case $(systemctl is-active auditd.service 2>/dev/null) in active|reloading|deactivating) sleep 1 ;; *) return 0 ;; esac
  done
  return 1
}

if [[ $MODE == undo ]]; then
  [[ -f $BEFORE ]] || die "there is nothing to take back: $BEFORE is not there"
  systemctl disable yelloweye-audit.service >/dev/null 2>&1 || true
  rm -f "$UNIT"; systemctl daemon-reload
  LOCKED=""; [[ $(state) != 2 ]] || LOCKED=1
  if [[ -n $AUDITCTL && -z $LOCKED ]]; then "$AUDITCTL" -D >/dev/null || true; fi
  while read -r u; do systemctl enable "$u" >/dev/null 2>&1 || say "could not enable $u" >&2; done < <(units)
  # Where a unit of its own loads the rules (audit 4), it has run already in this session or not at all.
  if units | grep -qx audit-rules.service; then systemctl restart audit-rules.service || true; fi
  systemctl start auditd.service || { say "auditd does not start: journalctl -u auditd. $BEFORE stays for another try" >&2; exit 2; }
  if rules | grep -qE '^-a (never,task|task,never)' && ! grep -rqsE '^ *-a +(never,task|task,never)' /etc/audit/rules.d /etc/audit/audit.rules; then
    "$AUDITCTL" -d never,task >/dev/null || true
  fi
  # auditd loads the rules when it starts. If it was running all the time, nobody has.
  HAVE=$({ cat /etc/audit/rules.d/*.rules /etc/audit/audit.rules 2>/dev/null || true; } | real)
  if [[ -n $AUDITCTL && $HAVE -gt 0 && $(rules | real) -eq 0 ]]; then
    PATH=$PATH:/usr/sbin:/sbin augenrules --load >/dev/null 2>&1 || "$AUDITCTL" -R /etc/audit/audit.rules >/dev/null 2>&1 || true
    [[ $(rules | real) -gt 0 ]] || { say "auditd runs, but without rules, although /etc/audit has some: sudo augenrules --load says why. $BEFORE stays for another try" >&2; exit 2; }
  fi
  # The files set it as well, if they are where it came from.
  if [[ -z $LOCKED ]] && grep -qx 'failure=2' "$BEFORE"; then "$AUDITCTL" -f 2 >/dev/null || say "could not set auditctl -f 2 again" >&2; fi
  rm -f "$BEFORE"
  say "auditd runs again, with $(rules | real) rules. The sensor was left as it is."
  exit 0
fi

# ---- what speaks against it ----------------------------------------------------------------
NO=()
# Before the installation (get.sh --check) that is no news.
systemctl is-active -q yelloweyed.service || [[ $MODE == show && ! -e /etc/systemd/system/yelloweyed.service ]] || NO+=("the sensor is not running: sudo $HERE/install.sh --enable")
[[ ! -e /etc/systemd/system/yelloweyed.service.d/20-fallback.conf ]] || NO+=("this kernel cannot run the sensor's BPF programs: it reports processes and logons only, and auditd sees more")
for d in /etc/audit/plugins.d /etc/audisp/plugins.d; do
  for f in "$d"/*.conf; do
    [[ -f $f ]] && grep -qiE '^ *active *= *yes' "$f" || continue
    # RHEL and its relatives have this one on many hosts: it hands SELinux's denials to setroubleshoot, which
    # writes an explanation of each into the journal.
    if [[ $f == */sedispatch.conf ]]; then say "setroubleshoot gets SELinux's denials from auditd and will not explain new ones. They are events of the sensor: SecurityPolicyDenied"
    else NO+=("$f is active: another program gets its events from auditd"); fi
  done
done

# ---- the rules -----------------------------------------------------------------------------
WORK=$(mktemp -d /run/yelloweye-audit.XXXXXX) || die "cannot make a directory in /run"
trap 'rm -rf "$WORK"' EXIT
YE=$LIB/yelloweyed; [[ -x $YE ]] || { YE=$HERE/bin/yelloweyed; [[ $(uname -m) != aarch64 ]] || YE=$HERE/bin/aarch64/yelloweyed; }
rules > "$WORK/rules" || die "auditctl -l does not work here"
RULES=$(real < "$WORK/rules")
NEW=""
if [[ $RULES -gt 0 ]]; then
  NEW=$WORK/yelloweyed.json
  "$YE" --from-audit - < "$WORK/rules" > "$NEW" 2> "$WORK/said" || { cat "$WORK/said" >&2; die "the rules could not be taken over (above)"; }
  # How long the files are kept is this host's, and no rule of auditd says it.
  KEEP=$(grep -xE '  "options": [{].*[}],' "$CONF" 2>/dev/null | grep -vxF '  "options": {},' || true)
  [[ -z $KEEP ]] || { awk -v keep="$KEEP" '{ print } $0 == "  \"profile\": \"verbose\"," { print keep }' "$NEW" > "$NEW.2" && mv "$NEW.2" "$NEW"; }
  "$YE" --config "$NEW" --check-config > "$WORK/check" 2>&1 || { cat "$WORK/check" >&2; die "the configuration made from the rules is not accepted (above). Please report it"; }
  sed -n '/^\/\/ [0-9]* rules of auditd/p; /^\/\/ ---- /,/^{/p' "$NEW" | sed '/^{/d; s/^\/\/ \{0,1\}/  /'
  # An exception (never) that is not carried over loses nothing: there is more to see than before.
  LOST=$(sed -nE 's/^\/\/ ---- (not covered|not understood): ([0-9]+)$/\2 \1/p' "$NEW" | paste -sd, - | sed 's/,/, /')
  [[ -z $LOST ]] || NO+=("of the rules above: $LOST")
  MORE=$(sed -nE 's/^\/\/ ---- not carried over: ([0-9]+)$/\1/p' "$NEW")
  [[ -z $MORE ]] || say "$MORE of the exceptions above are not carried over: what auditd left out there is reported. README.md, 'Recipes', shows how a filter drops it"
  # The same test as in install.sh: is there more in the configuration than a profile and how long files are kept?
  plain() { sed -E -e 's/^  "profile": "[a-z]+",$/PROFILE/' -e 's/^  "options": [{]([}]| "keep-hours": [0-9]+ [}]),$/OPTIONS/' "$1"; }
  if [[ -f $CONF && -z $REPLACE && $(plain "$CONF") != "$(plain "$HERE/yelloweyed.json")" ]] && [[ $(cat "$MADE" 2>/dev/null) != "$(sha256sum < "$CONF")" ]]; then
    NO+=("$CONF has settings of your own. Put the two together by hand ($LIB/yelloweyed --from-audit /etc/audit/rules.d prints the new one), or --replace-config")
    [[ -z $FORCE ]] || { NEW=""; say "leaving $CONF as it is: --force does not overwrite it, --replace-config does"; }
  fi
else
  say "the kernel has no audit rules that record anything. The sensor's configuration stays as it is"
fi
LOCKED=""; [[ $(state) != 2 ]] || LOCKED=1
FAILURE=$(failure)
[[ $FAILURE != 2 ]] || say "the kernel is set to stop this host when it loses an audit record (-f 2). Without a daemon to take them that must not stay: it becomes a line in the kernel's log (-f 1)"
for x in ${NO[@]+"${NO[@]}"}; do say "against it: $x"; done
if [[ $MODE == show ]]; then
  say "it would: ${NEW:+put the configuration above in the place of $CONF and restart the sensor, }stop and disable auditd${AUDITCTL:+, unload its rules, keep auditing on without rules (yelloweye-audit.service)}${LOCKED:+. The rules are locked (-e 2), so all but the first happens at the next start of this host}. Nothing was changed."
  exit 0
fi
[[ ${#NO[@]} -eq 0 || -n $FORCE ]] || die "nothing was changed. --force does it all the same"

# ---- first the sensor ----------------------------------------------------------------------
if [[ -n $NEW ]] && ! cmp -s "$NEW" "$CONF"; then
  OLD=$CONF.bak-$(date -u +%Y%m%dT%H%M%SZ)
  [[ ! -f $CONF ]] || cp -p "$CONF" "$OLD"
  install -o root -g yelloweye-logreaders -m 0640 "$NEW" "$CONF.new.$$" && mv -f "$CONF.new.$$" "$CONF"
  sha256sum < "$CONF" > "$MADE"
  ! command -v restorecon >/dev/null || restorecon "$CONF" || true
  # Type=notify: the restart returns once the kernel programs are attached, or have failed.
  if ! systemctl restart yelloweyed.service || ! systemctl is-active -q yelloweyed.service; then
    [[ ! -f $OLD ]] || { mv -f "$OLD" "$CONF"; systemctl restart yelloweyed.service || true; }
    die "the sensor does not run with the new configuration (journalctl -u yelloweyed). The old one is back, and auditd was not touched"
  fi
  say "the sensor runs with the configuration made from $RULES rules; the one before is $OLD"
fi

# ---- then auditd ---------------------------------------------------------------------------
systemctl is-active -q yelloweyed.service || die "the sensor does not run (journalctl -u yelloweyed), and without auditd nothing would record this host: --force does not go that far. auditd was not touched"
if [[ ! -f $BEFORE ]]; then
  { for u in auditd.service audit-rules.service; do if systemctl is-enabled -q "$u" 2>/dev/null; then echo "$u"; fi; done
    [[ $FAILURE != 2 ]] || echo failure=2; } > "$BEFORE"
fi
if [[ -z $AUDITCTL ]]; then
  disable_units || exit 2
  stop_auditd || { say "auditd does not stop. It is disabled" >&2; exit 2; }
  say "done: auditd is stopped and disabled. There is no auditctl on this host, so nothing keeps auditing on from the next start of the host on, and without it changes of the firewall, of audit rules and of a network card's mode are not reported. For those: the kernel parameter audit=1, or install the package audit-rules and run this again"
  exit 0
fi
cat > "$UNIT.new" <<UNIT_FILE
# Made by replace-auditd.sh, which removes it again with --undo.
[Unit]
Description=Kernel auditing on and without rules, for the Yelloweye sensor in the place of auditd
DefaultDependencies=no
After=local-fs.target
Before=sysinit.target yelloweyed.service
ConditionKernelCommandLine=!audit=0
ConditionKernelCommandLine=!audit=off

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$AUDITCTL -f $([[ $FAILURE == 0 ]] && echo 0 || echo 1)
ExecStart=$AUDITCTL -D
ExecStart=$AUDITCTL -a never,task
ExecStart=$AUDITCTL -e 1

[Install]
WantedBy=sysinit.target
UNIT_FILE
chmod 0644 "$UNIT.new"; mv -f "$UNIT.new" "$UNIT"
! command -v restorecon >/dev/null || restorecon "$UNIT" || true
systemctl daemon-reload
systemctl enable yelloweye-audit.service >/dev/null 2>&1
disable_units || exit 2
if [[ -n $LOCKED ]]; then
  say "the audit rules are locked (-e 2), so auditd goes on until this host starts again. From then on the sensor is alone"
  exit 0
fi
# The rules go first: without a daemon the kernel writes what they match to its own log.
systemctl restart yelloweye-audit.service || { say "the rules could not be unloaded: journalctl -u yelloweye-audit. auditd goes on until the next start" >&2; exit 2; }
stop_auditd || { say "auditd does not stop. It is disabled and has no rules any more" >&2; exit 2; }
# And once more: the unit of some distributions (openSUSE) switches auditing off when auditd has ended (audit-stop.rules).
systemctl restart yelloweye-audit.service || { say "auditd is stopped, and auditing could not be switched on again: journalctl -u yelloweye-audit" >&2; exit 2; }
say "done: auditd is stopped and disabled, its rules are unloaded, and /etc/audit is untouched. Back again: sudo $HERE/replace-auditd.sh --undo"
