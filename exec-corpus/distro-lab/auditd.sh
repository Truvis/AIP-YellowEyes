#!/usr/bin/env bash
# auditd.sh PHASE: the guest's side of run.py --auditd. Prints "ok WHAT" or "NO WHAT: WHY" for each check.
#
#   rules    before the installer: a few rules of the kinds that baselines have, loaded by auditd's own tools
#   replace  replace-auditd.sh --show changes nothing, and without it the sensor is in auditd's place
#   after    the same after a restart of the host
#   undo     --undo gives auditd its place back
#   line     after the one line with --replace-auditd: the sensor is in auditd's place again
#   gone     after the one line with --uninstall: auditd is back, and the sensor is not there
set -uo pipefail
export PATH=$PATH:/usr/sbin:/sbin
KIT=/opt/yelloweye; CONF=/etc/yelloweye/yelloweyed.json; LOG=/var/log/yelloweye; NOTE=/root/auditd-rules
check() { if [[ $2 == 0 ]]; then echo "ok $1"; else echo "NO $1: ${3:-}"; fi; }
is() { [[ "$1" == "$2" ]]; echo $?; }
# Since audit 4 auditctl is a package of its own, and some images have auditd without it: no rules then.
TOOL=$(command -v auditctl)
count() { [[ -z $TOOL ]] && { echo 0; return; }; auditctl -l | grep -cE '^-[aw]'; }
enabled() { auditctl -s | sed -nE 's/.*enabled[ =]([0-9]).*/\1/p'; }
failure() { auditctl -s | sed -nE 's/.*(failure|flag)[ =]([0-9]).*/\2/p'; }
# An act each rule is about, and whether the events of the sensor since then have the key as a tag.
tagged() {
  [[ -n $TOOL ]] || return 0
  local from; from=$(cat $LOG/events-*.json | wc -l)
  runuser -u lab -- sh -c 'cat /etc/shadow' >/dev/null 2>&1
  python3 -c 'import os; os.close(os.open("/etc/group", os.O_WRONLY | os.O_APPEND))' 2>/dev/null || (: >> /etc/group)
  touch /root/lab-file; chmod 0600 /root/lab-file; rm /root/lab-file
  sleep 3
  cat $LOG/events-*.json | tail -n +$((from + 1)) > /run/lab-events
  grep -F '\"Tags\":\"' /run/lab-events | grep -F 'lab_identity' | grep -qF '"FolderPath":"/etc/group"'; check "$1: /etc/group opened for writing has the key of its rule" $? "$(grep -cF '/etc/group' /run/lab-events) events about it"
  grep -F '"FileModeChanged"' /run/lab-events | grep -F '/root/lab-file' | grep -qF 'lab_perm'; check "$1: a chmod has the key of its rule" $? "$(grep -cF 'FileModeChanged' /run/lab-events) changes of a mode"
}
alone() {
  systemctl is-active -q auditd; check "$1: auditd does not run" "$(is $? 3)" "$(systemctl is-active auditd)"
  check "$1: it is not started with the host" "$(systemctl is-enabled auditd 2>/dev/null | grep -qx enabled; is $? 1)"
  if [[ -z $TOOL ]]; then
    check "$1: the sensor runs" "$(systemctl is-active -q yelloweyed; echo $?)" "$(systemctl is-active yelloweyed)"
    check "$1: no unit has failed" "$(is "$(systemctl list-units --state=failed --no-legend 'yelloweye*' 'audit*' | wc -l)" 0)" "$(systemctl list-units --state=failed --no-legend | tr '\n' ';')"
    return
  fi
  check "$1: the one rule left is the one that takes the work out" "$(auditctl -l | grep -E '^-' | tr -d '\n' | grep -qxE -- '-a (never,task|task,never)'; echo $?)" "$(auditctl -l | head -n 3)"
  check "$1: auditing itself is on" "$(is "$(enabled)" 1)" "enabled $(enabled)"
  check "$1: a lost record does not stop the host" "$(is "$(failure)" 1)" "failure $(failure)"
  check "$1: the sensor runs" "$(systemctl is-active -q yelloweyed; echo $?)" "$(systemctl is-active yelloweyed)"
  check "$1: no unit has failed" "$(is "$(systemctl list-units --state=failed --no-legend 'yelloweye*' 'audit*' | wc -l)" 0)" "$(systemctl list-units --state=failed --no-legend | tr '\n' ';')"
}
case $1 in
  rules)
    [[ $(systemctl show -p LoadState auditd.service) == LoadState=loaded ]] || { echo "NO auditd is on this image: $(systemctl show -p LoadState auditd.service 2>&1)"; exit 0; }
    if [[ -z $TOOL ]]; then echo 0 > $NOTE; check "auditd runs, without auditctl and so without rules" "$(systemctl is-active -q auditd; echo $?)" "$(systemctl is-active auditd)"; exit 0; fi
    # augenrules takes the last -f it finds, and the file of the distribution (audit.rules) has -f 1.
    cat > /etc/audit/rules.d/zz-lab.rules <<'RULES'
-b 8192
-f 2
-w /etc/group -p wa -k lab_identity
-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F key=lab_perm
-a always,exit -F arch=b64 -S adjtimex,settimeofday -F key=lab_time
-a always,exit -F path=/usr/bin/su -F perm=x -F auid>=1000 -F auid!=unset -F key=lab_su
RULES
    augenrules --load >/dev/null 2>&1; systemctl start auditd
    count > $NOTE; check "auditd runs with rules" "$([[ $(count) -ge 4 && $(failure) == 2 ]] && systemctl is-active -q auditd; echo $?)" "$(count) rules, failure $(failure), $(systemctl is-active auditd)"
    ;;
  replace)
    # Where the kernel cannot run the sensor's programs, auditd sees more: the script has to refuse.
    if [[ -e /etc/systemd/system/yelloweyed.service.d/20-fallback.conf ]]; then
      before=$(sha256sum < $CONF); out=$(bash $KIT/sensor/replace-auditd.sh 2>&1); check "it refuses on a kernel without BPF" "$(is $? 1)" "$(tail -n 2 <<<"$out" | tr '\n' ' ')"
      check "and says why" "$(grep -q 'auditd sees more' <<<"$out"; echo $?)" "$(tail -n 2 <<<"$out" | tr '\n' ' ')"
      check "auditd and the configuration are as they were" "$([[ $(sha256sum < $CONF) == "$before" && $(count) == "$(cat $NOTE)" ]] && systemctl is-active -q auditd; echo $?)"
      exit 0
    fi
    before=$(sha256sum $CONF /etc/audit/rules.d/* /etc/audit/audit.rules | sha256sum)
    out=$(bash $KIT/sensor/replace-auditd.sh --show 2>&1); rc=$?
    check "--show ends well" $rc "$(tail -n 3 <<<"$out" | tr '\n' ' ')"
    check "--show has changed nothing" "$([[ $(sha256sum $CONF /etc/audit/rules.d/* /etc/audit/audit.rules | sha256sum) == "$before" && $(count) == "$(cat $NOTE)" ]] && systemctl is-active -q auditd; echo $?)"
    check "--show has every rule in its list" "$(is "$(grep -cE '^ *-:[0-9]+ ' <<<"$out")" "$(cat $NOTE)")" "$(grep -cE '^ *-:[0-9]+ ' <<<"$out") of $(cat $NOTE)"
    find /etc/audit -type f -exec sha256sum {} + | sort > $NOTE.sums
    out=$(bash $KIT/sensor/replace-auditd.sh 2>&1); rc=$?
    check "it ends well" $rc "$(tail -n 4 <<<"$out" | tr '\n' ' ')"
    check "/etc/audit is untouched" "$(find /etc/audit -type f -exec sha256sum {} + | sort | cmp -s - $NOTE.sums; echo $?)" "$(wc -l < $NOTE.sums) files before"
    check "how long the files are kept has stayed" "$(grep -q '"keep-hours": 72' $CONF; echo $?)"
    alone "now"; tagged "now"
    was=$(sha256sum < $CONF)
    out=$(bash $KIT/sensor/replace-auditd.sh 2>&1); check "a second time does no harm" $? "$(tail -n 2 <<<"$out" | tr '\n' ' ')"
    check "a second time leaves the configuration alone" "$(is "$(sha256sum < $CONF)" "$was")"
    alone "again"
    ;;
  after|undo|line|gone) [[ ! -e /etc/systemd/system/yelloweyed.service.d/20-fallback.conf ]] || { check "$1: auditd still runs" "$(systemctl is-active -q auditd; echo $?)"; exit 0; } ;;&
  after) alone "after a restart"; tagged "after a restart" ;;
  line) alone "the one line"; tagged "the one line" ;;
  gone)
    check "uninstalled: auditd runs, and is started with the host" "$(systemctl is-active -q auditd && systemctl is-enabled -q auditd; echo $?)" "$(systemctl is-active auditd) $(systemctl is-enabled auditd)"
    check "uninstalled: with the rules it had" "$(is "$(count)" "$(cat $NOTE)")" "$(count) of $(cat $NOTE)"
    [[ -z $TOOL ]] || check "uninstalled: with -f 2, as it was" "$(is "$(failure)" 2)" "failure $(failure)"
    check "uninstalled: the sensor is gone" "$([[ ! -e /etc/systemd/system/yelloweyed.service && ! -e /etc/systemd/system/yelloweye-audit.service && ! -e /etc/yelloweye/auditd-before ]]; echo $?)"
    ;;
  undo)
    out=$(bash $KIT/sensor/replace-auditd.sh --undo 2>&1); check "--undo ends well" $? "$(tail -n 3 <<<"$out" | tr '\n' ' ')"
    check "auditd runs, and is started with the host" "$(systemctl is-active -q auditd && systemctl is-enabled -q auditd; echo $?)" "$(systemctl is-active auditd) $(systemctl is-enabled auditd)"
    check "with the rules it had" "$(is "$(count)" "$(cat $NOTE)")" "$(count) of $(cat $NOTE)"
    [[ -z $TOOL ]] || check "with -f 2, as it was" "$(is "$(failure)" 2)" "failure $(failure)"
    check "the sensor runs" "$(systemctl is-active -q yelloweyed; echo $?)"
    check "nothing of it is left" "$([[ ! -e /etc/systemd/system/yelloweye-audit.service && ! -e /etc/yelloweye/auditd-before ]]; echo $?)"
    bash $KIT/sensor/replace-auditd.sh --undo >/dev/null 2>&1; check "a second --undo says that there is nothing to undo" "$(is $? 1)"
    ;;
esac
