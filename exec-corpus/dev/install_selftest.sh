#!/usr/bin/env bash
# dev/install_selftest.sh: the installer's own logic, on a host without systemd.
#
#   sudo ./dev/install_selftest.sh
#
# sensor/install.sh needs a running systemd, which a test VM may not have. This runs it in a
# mount namespace of its own where /run/systemd/system exists, /usr/local, /var/log and
# /etc/systemd/system are empty tmpfs mounts, /etc is a copy, and systemctl and journalctl are
# stand-ins that record how they were called and answer as told. So it tests what install.sh decides and
# says (preflight, dry run, refusal, the reading of a failed start), and nothing about systemd
# itself: whether the unit starts under a real systemd is for a real host.
# LAB VM ONLY: root, util-linux (unshare, setpriv). Nothing outside the namespace is changed
# except a work directory under $XC_BASE.
# No -e: every check prints a row and the next one runs. umask 022: the files this test stages
# (the stand-ins, the copied kit) are readable by all, inside a base directory that only root
# can enter.
set -uo pipefail
umask 022
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=../lib/xcbase.sh
. "$HERE/../lib/xcbase.sh"
[[ $(id -u) -eq 0 ]] || xc_die "run as root on a lab VM"
xc_secure_base create
xc_require_no_sensor
T=$(xc_fresh_dir "$XC_BASE/install")
KIT=$(cd "$HERE/../.." && pwd)
INSTALL=$KIT/sensor/install.sh
[[ -x $KIT/sensor/bin/yelloweyed ]] || xc_die "sensor/bin/yelloweyed not found: run sensor/build.sh"
[[ -d /usr/local && -d /etc/systemd/system && -d /run ]] || xc_die "this host lacks /usr/local, /etc/systemd/system or /run to mount over"
# row <PASS|FAIL|SKIPPED> <check> <detail>: one line of the result table. When a check fails, all that
# the installer said goes to stderr.
FAILS=0
row() { local s=$1; shift; printf '| %s | %s | %s |\n' "$1" "$s" "${2//|//}"; [[ $s == FAIL ]] && { FAILS=$((FAILS + 1)); printf '%s\n--- the output of the check that failed:\n%s\n---\n' "$1" "${out:-}" >&2; }; return 0; }

# The stand-ins. systemctl and journalctl note how they were called (the file "calls") and
# answer from four small files next to them: the version of systemd, the state of the service,
# the exit code of its main process, and the text of the journal. systemd-analyze only notes the
# call. groupadd and useradd note it and write the line that install.sh needs into the copy of
# /etc; without the variable that inns sets they write nothing. answer sets the four files for the next run and empties
# the notes.
mkdir -p "$T/stubs" "$T/empty"
cat > "$T/stubs/systemctl" <<'EOF'
#!/bin/sh
# stand-in: records the call, answers from the files next to it
d=$(dirname "$0")
echo "systemctl $*" >> "$d/calls"
case "$*" in
  --version) echo "systemd $(cat "$d/version") (stand-in)" ;;
  "is-active yelloweyed.service") cat "$d/state"; [ "$(cat "$d/state")" = active ] ;;
  "is-active -q yelloweyed.service") [ -e "$d/running" ]; exit ;;
  "show -p ExecMainStatus --value yelloweyed.service") cat "$d/code" ;;
  "is-active -q auditd.service") [ -e "$d/auditd" ]; exit ;;
  "is-active auditd.service") if [ -e "$d/auditd" ]; then echo active; else echo inactive; exit 3; fi ;;
  "stop auditd.service") rm -f "$d/auditd"; [ ! -e "$d/stoprules" ] || : > "$d/../audit/rules" ;;      # ExecStopPost=auditctl -R audit-stop.rules
  "restart yelloweye-audit.service") sed -n 's/^ExecStart=//p' /etc/systemd/system/yelloweye-audit.service | sh ;;
  "show -p LoadState auditd.service") if [ -e "$d/nounit" ]; then echo LoadState=not-found; else echo LoadState=loaded; fi ;;
  "is-enabled auditd.service") if [ -e "$d/disabled" ]; then echo disabled; exit 1; fi; echo enabled ;;
  "is-enabled -q auditd.service") [ ! -e "$d/disabled" ]; exit ;;
  "disable auditd.service") [ -e "$d/sticky" ] || : > "$d/disabled" ;;
  "enable auditd.service") rm -f "$d/disabled" ;;
  "is-enabled"*" audit-rules.service") exit 1 ;;
  "start auditd.service") [ ! -e "$d/noauditd" ] && : > "$d/auditd"; exit ;;
esac
exit 0
EOF
cat > "$T/stubs/journalctl" <<'EOF'
#!/bin/sh
d=$(dirname "$0")
echo "journalctl $*" >> "$d/calls"
cat "$d/journal"
EOF
printf '#!/bin/sh\necho "systemd-analyze $*" >> "$(dirname "$0")/calls"\n' > "$T/stubs/systemd-analyze"
# systemd-run is asked one question, whether an account gets CAP_AUDIT_READ: yes, unless "noaudit" is there.
printf '#!/bin/sh\nd=$(dirname "$0")\necho "systemd-run $*" >> "$d/calls"\n[ ! -e "$d/noaudit" ]\n' > "$T/stubs/systemd-run"
# shellcheck disable=SC2016
{ printf '#!/bin/sh\necho "groupadd $*" >> "$(dirname "$0")/calls"\n[ -z "$YE_STAGED" ] || echo "yelloweye-logreaders:x:64990:" >> /etc/group\n' > "$T/stubs/groupadd"
  printf '#!/bin/sh\necho "useradd $*" >> "$(dirname "$0")/calls"\n[ -z "$YE_STAGED" ] || echo "yelloweye:x:64991:64990::/nonexistent:/usr/sbin/nologin" >> /etc/passwd\n' > "$T/stubs/useradd"; }
# uname, for the version of another kernel.
printf '#!/bin/sh\nd=$(dirname "$0")\nif [ "$*" = -r ] && [ -e "$d/release" ]; then cat "$d/release"; else exec /usr/bin/uname "$@"; fi\n' > "$T/stubs/uname"
# restorecon, which only a host with SELinux has: that it was asked, and for what.
printf '#!/bin/sh\necho "restorecon $*" >> "$(dirname "$0")/calls"\n' > "$T/stubs/restorecon"
chmod 0755 "$T"/stubs/*
answer() { echo "$1" > "$T/stubs/version"; echo "$2" > "$T/stubs/state"; echo "$3" > "$T/stubs/code"; echo "$4" > "$T/stubs/journal"; : > "$T/stubs/calls"; }

installed() { echo "$1" | sed -n 's/^INSTALLED: *//p' | tr -d ' '; }   # what the run left in the staged directories
# Inside the namespace: a tmpfs over /run (with the directory by which install.sh recognizes
# systemd), over /usr/local, over /var/log, over /etc with a copy of what is there, and over
# /etc/systemd/system; the stand-ins first in PATH; then the command. After it, the lines for the
# checks: what was installed, the drop-ins and the text of the as-root one, the configuration
# with owner, group and mode, and the same of the installed files.
# inns <command...>: run in the staged namespace; prints what was installed after the command
# shellcheck disable=SC2016  # the inner shell expands these
inns() {
  unshare -m bash -c '
    stubs=$1; shift
    mount -t tmpfs none /run && mkdir -p /run/systemd/system || exit 97
    mount -t tmpfs -o size=200m none /usr/local && mkdir /usr/local/lib || exit 97     # one check fills it, and it is memory
    if [ -n "${YE_OLDLIB:-}" ]; then mkdir /usr/local/lib/yelloweye && touch /usr/local/lib/yelloweye/yelloweyed /usr/local/lib/yelloweye/ye-kern; fi      # as v10 left it
    mount -t tmpfs none /var/log && mkdir /run/etc && cp -a /etc/. /run/etc/ && mount --bind /run/etc /etc || exit 97
    mount -t tmpfs none /etc/systemd/system || exit 97
    export YE_STAGED=1
    if [ -n "${FAKELIB:-}" ]; then mount --bind "$FAKELIB" /usr/lib/systemd || exit 97; fi     # the library directory of another systemd
    PATH=$stubs:$PATH "$@"; rc=$?
    echo "INSTALLED: $(cd / && ls usr/local/libexec/yelloweye 2>/dev/null | tr "\n" " ")$(ls /etc/systemd/system 2>/dev/null | tr "\n" " ")"
    echo "DROPINS: $(ls /etc/systemd/system/yelloweyed.service.d 2>/dev/null | tr "\n" " ")"
    echo "CONFIG: $(cd /etc/yelloweye 2>/dev/null && stat -c %n:%u:%g:%a * | tr "\n" " ")"
    echo "DROPIN: $(grep -v "^#" /etc/systemd/system/yelloweyed.service.d/10-as-root.conf 2>/dev/null | tr "\n" " ")"
    echo "OWNERS: $(stat -c %u:%g:%a /usr/local/libexec/yelloweye/yelloweyed /usr/local/libexec/yelloweye/ye-kern /etc/systemd/system/yelloweyed.service 2>/dev/null | tr "\n" " ")"
    exit $rc' _ "$T/stubs" "$@"
}

echo "# Installer self-test (stand-in systemctl)"
echo
echo "| Check | Result | Detail |"
echo "|---|---|---|"

# 1. Without systemd, as this VM may well be.
if [[ ! -d /run/systemd/system ]]; then
  out=$(bash "$INSTALL" --dry-run 2>&1); rc=$?
  row "$([[ $rc -eq 1 && $out == *"does not run systemd"* && $out == *"setpriv --reuid yelloweye"* ]] && echo PASS || echo FAIL)" \
    "a host without systemd: says so and how to start the sensor without it" "exit $rc; $(echo "$out" | head -n1 | cut -c1-120)"
fi
if setpriv --reuid 65534 --regid 65534 --clear-groups test -r "$INSTALL" 2>/dev/null; then
  out=$(setpriv --reuid 65534 --regid 65534 --clear-groups bash "$INSTALL" 2>&1); rc=$?
  row "$([[ $rc -eq 1 && $out == *"run as root"* ]] && echo PASS || echo FAIL)" "not root: refused" "exit $rc; $out"
else
  row SKIPPED "not root: refused" "uid 65534 cannot read $INSTALL (the kit is under a private directory)"
fi
out=$(bash "$INSTALL" --enable --frobnicate 2>&1); rc=$?
row "$([[ $rc -eq 1 && $out == *"unknown argument '--frobnicate'"* ]] && echo PASS || echo FAIL)" "an unknown argument: refused before anything is done" "exit $rc; $(echo "$out" | cut -c1-110)"

# 2. Dry run: the preflight runs, nothing is installed.
answer 255 active 0 "yelloweyed: started: (stand-in)"
out=$(inns bash "$INSTALL" --dry-run 2>&1); rc=$?
row "$([[ $rc -eq 0 && $out == *"live test: process"* && $out == *"dry run, nothing was changed"* && -z $(installed "$out") ]] && ! grep -q 'daemon-reload\|enable' "$T/stubs/calls" && echo PASS || echo FAIL)" \
  "--dry-run: the doctor runs with its live test, nothing is installed, systemd is not touched" "exit $rc; $(echo "$out" | grep -c 'install:   ') doctor lines; $(echo "$out" | grep 'dry run' | cut -c1-90); $(echo "$out" | grep INSTALLED)"

# 3. Install and enable, the service comes up.
answer 255 active 0 "yelloweyed: started: (stand-in)"
out=$(inns bash "$INSTALL" --enable 2>&1); rc=$?
row "$([[ $rc -eq 0 && $out == *"yelloweyed is running"* && $out == *"INSTALLED: ye-kern yelloweyed yelloweyed.service"* && $out == *"DROPINS: "$'\n'* && $out == *"CONFIG: yelloweyed.json:0:64990:640 "$'\n'* ]] && grep -q 'systemctl enable yelloweyed.service' "$T/stubs/calls" && grep -q 'systemctl restart yelloweyed.service' "$T/stubs/calls" && echo PASS || echo FAIL)" \
  "--enable, the service starts: both binaries, the unit and the configuration (0640, for the sensor's group) installed, enabled, started, reported as running" "exit $rc; $(echo "$out" | grep INSTALLED); $(echo "$out" | grep CONFIG); $(echo "$out" | grep 'is running' | cut -c1-70)"
# With SELinux, the labels have to be right before systemd reads the unit.
row "$(awk '/^restorecon .*yelloweyed.service$/{l=NR} /^restorecon -R \/usr\/local\/libexec\/yelloweye$/{b=NR} /^systemctl daemon-reload/{d=NR} END{exit !(l && b && l < d && b < d)}' "$T/stubs/calls" && echo PASS || echo FAIL)" \
  "SELinux: restorecon for the unit and the programs, and then daemon-reload" "$(grep -c '^restorecon' "$T/stubs/calls") calls"
# An installation of v10 had its programs in another place, which a drop-in may name.
answer 255 active 0 "yelloweyed: started: (stand-in)"
out=$(YE_OLDLIB=1 inns bash -c 'bash "$1" --enable && echo "LINK: $(readlink /usr/local/lib/yelloweye) $(stat -L -c %s:%a /usr/local/lib/yelloweye/yelloweyed)" && bash "$1" --enable >/dev/null && echo "AGAIN: $(readlink /usr/local/lib/yelloweye) $(ls /usr/local/libexec/yelloweye | tr "\n" " ")" && bash "$1" --uninstall && echo "LEFT: $(ls /usr/local/lib /usr/local/libexec | tr "\n" " ")"' _ "$INSTALL" 2>&1); rc=$?
row "$([[ $rc -eq 0 && $out == *"LINK: /usr/local/libexec/yelloweye "*":755"* && $out == *"AGAIN: /usr/local/libexec/yelloweye ye-kern yelloweyed "* && $out == *"LEFT: /usr/local/lib:  /usr/local/libexec: "$'\n'* ]] && echo PASS || echo FAIL)" \
  "over an installation of v10: the programs move, the old path is a link to the new one, --uninstall takes both away" "exit $rc; $(echo "$out" | grep '^LINK\|^AGAIN\|^LEFT' | tr '\n' ' ')"

# 3b. A configuration that is there stays as it is; the new default is put next to it.
answer 255 active 0 "yelloweyed: started: (stand-in)"
# shellcheck disable=SC2016
out=$(inns bash -c 'mkdir /etc/yelloweye && printf "{\"profile\": \"minimal\"}\n" > /etc/yelloweye/yelloweyed.json && chmod 0600 /etc/yelloweye/yelloweyed.json && bash "$1" --enable; rc=$?; echo "KEPT: $(cat /etc/yelloweye/yelloweyed.json)"; exit $rc' _ "$INSTALL" 2>&1); rc=$?
row "$([[ $rc -eq 0 && $out == *'KEPT: {"profile": "minimal"}'* && $out == *"kept /etc/yelloweye/yelloweyed.json as it is"* && $out == *"CONFIG: yelloweyed.json:0:0:600 yelloweyed.json.new:0:64990:640 "* ]] && echo PASS || echo FAIL)" \
  "a configuration of the host's own: not touched, the default of this version is next to it" "exit $rc; $(echo "$out" | grep KEPT); $(echo "$out" | grep CONFIG)"

# 3c. The options that make the configuration. SETTINGS is what the installed file says.
# conf <what is there before, or nothing> <options...>
conf() {
  local before=$1; shift
  answer 255 active 0 "yelloweyed: started: (stand-in)"
  # shellcheck disable=SC2016
  out=$(BEFORE=$before inns bash -c '[ -z "$BEFORE" ] || { mkdir /etc/yelloweye; echo "$BEFORE" > /etc/yelloweye/yelloweyed.json; }
    bash "$@"; rc=$?
    echo "SETTINGS: $(tr -d " \n" < /etc/yelloweye/yelloweyed.json 2>/dev/null)"; echo "BACKUP: $(cat /etc/yelloweye/yelloweyed.json.bak-* 2>/dev/null)"; exit $rc' _ "$INSTALL" "$@" 2>&1); rc=$?
}
brief() { echo "exit $rc; $(echo "$out" | grep -E "$1" | cut -c1-150 | head -n2 | tr '\n' ' ')"; }
conf "" --enable --profile minimal --keep-hours 48
row "$([[ $rc -eq 0 && $out == *'SETTINGS: '*'"profile":"minimal"'*'"keep-hours":48'* && $out == *"yelloweyed.json:0:64990:640"* ]] && echo PASS || echo FAIL)" \
  "--profile and --keep-hours: both are in the configuration that is installed" "$(brief CONFIG)"
conf '{"profile": "verbose"}' --enable --profile minimal
row "$([[ $rc -eq 0 && $out == *'SETTINGS: {"profile":"verbose"}'* && $out == *"--replace-config puts the new one in its place"* ]] && echo PASS || echo FAIL)" \
  "--profile where there is a configuration already: that one stays, and it says how to replace it" "$(brief 'kept /etc')"
conf '{"profile": "verbose"}' --enable --profile minimal --replace-config
row "$([[ $rc -eq 0 && $out == *'SETTINGS: '*'"profile":"minimal"'* && $out == *'BACKUP: {"profile": "verbose"}'* ]] && echo PASS || echo FAIL)" \
  "--replace-config: the new one is in its place, the old one is kept beside it" "$(brief 'is now')"
echo '{"output": {"files": {"format": "ecs"}}, "options": {"keep-hours": 24}}' > "$T/own.json"
conf "" --enable --config "$T/own.json"
row "$([[ $rc -eq 0 && $out == *'SETTINGS: {"output":{"files":{"format":"ecs"}},"options":{"keep-hours":24}}'* && $out == *"yelloweyed.json:0:64990:640"* ]] && echo PASS || echo FAIL)" \
  "--config: that file is installed, for the sensor's group" "$(brief CONFIG)"
echo '{"output": {"files": {"format": "ecs", "drop": ["SHA256"]}}}' > "$T/bad.json"
conf '{"profile": "verbose"}' --enable --config "$T/bad.json" --replace-config
row "$([[ $rc -eq 1 && $out == *"Nothing was installed"* && -z $(installed "$out") && $out == *'SETTINGS: {"profile":"verbose"}'* ]] && echo PASS || echo FAIL)" \
  "--config with a mistake in it: nothing is installed, and the configuration that was there stays" "$(brief 'drop|mistake')"
wrong=""
for bad in "--profile loud" "--keep-hours soon" "--keep-hours" "--config /nonexistent" "--config $T/own.json --profile minimal"; do
  # shellcheck disable=SC2086  # two words are two arguments
  conf "" --enable $bad
  [[ $rc -eq 1 && -z $(installed "$out") ]] || wrong+=" '$bad'"
done
row "$([[ -z $wrong ]] && echo PASS || echo FAIL)" "five wrong uses of these options: refused before anything is done" "accepted:${wrong:- none}"

# Installing again brings the same default: there is nothing to put beside a configuration that is this
# default with the profile and the hours of the first time in it. Not so when there is more in it.
answer 255 active 0 "yelloweyed: started: (stand-in)"
# shellcheck disable=SC2016
out=$(inns bash -c 'bash "$1" --enable --profile minimal --keep-hours 72 && bash "$1" --enable; rc=$?; echo "FIRST: $(ls /etc/yelloweye | tr "\n" " ")"
  echo "{\"profile\": \"minimal\"}" > /etc/yelloweye/yelloweyed.json; bash "$1" --enable; echo "SECOND: $(ls /etc/yelloweye | tr "\n" " ")"; exit $rc' _ "$INSTALL" 2>&1); rc=$?
row "$([[ $rc -eq 0 && $out == *"FIRST: yelloweyed.json "$'\n'* && $out == *"SECOND: yelloweyed.json yelloweyed.json.new "* ]] && echo PASS || echo FAIL)" \
  "installed again: no yelloweyed.json.new while the default is the one the configuration was made from" "$(brief 'FIRST|SECOND')"
# --profile takes the default file as it is, whichever profile that one has.
wrong=""
for has in balanced verbose; do
  rm -rf "${T:?}/default"; mkdir "$T/default"; cp -a "$KIT"/sensor/install.sh "$KIT"/sensor/yelloweyed* "$KIT/sensor/bin" "$T/default/"
  sed -i -E "s/^  \"profile\": \"[a-z]+\",/  \"profile\": \"$has\",/" "$T/default/yelloweyed.json"
  answer 255 active 0 "yelloweyed: started: (stand-in)"
  # shellcheck disable=SC2016
  out=$(inns bash -c 'bash "$1" --enable --profile minimal; rc=$?; grep "^  .profile.:" /etc/yelloweye/yelloweyed.json; exit $rc' _ "$T/default/install.sh" 2>&1); rc=$?
  [[ $rc -eq 0 && $out == *'  "profile": "minimal",'* ]] || wrong+=" $has"
done
row "$([[ -z $wrong ]] && echo PASS || echo FAIL)" "--profile minimal, with a default file that says balanced and one that says verbose: minimal is installed" "wrong with:${wrong:- none}"

# 3d. An update on a disk that is full, with the sensor running: its program is held open, so taking its
# name away gives no space back. What was there has to be whole afterwards.
answer 255 active 0 "yelloweyed: started: (stand-in)"
# shellcheck disable=SC2016
out=$(inns bash -c 'bash "$1" --enable || exit 98; L=/usr/local/libexec/yelloweye; before=$(cat $L/yelloweyed $L/ye-kern | cksum); exec 9< $L/yelloweyed
  cat /dev/zero > /usr/local/fill 2>/dev/null; truncate -s -1M /usr/local/fill
  bash "$1" --enable; rc=$?; [ "$before" = "$(cat $L/yelloweyed $L/ye-kern | cksum)" ] && echo "WHOLE: $(ls -A $L | tr "\n" " ")"; exit $rc' _ "$INSTALL" 2>&1); rc=$?
row "$([[ $rc -eq 1 && $out == *"What was there is untouched"* && $out == *"WHOLE: ye-kern yelloweyed "$'\n'* ]] && echo PASS || echo FAIL)" \
  "an update on a full disk: it fails and says so, and the programs that were there are whole" "$(brief 'untouched|WHOLE')"

# 3e. In the place of auditd, and back. auditctl is a stand-in with the rules in a file next to it.
mkdir "$T/audit"
# shellcheck disable=SC2016
cat > "$T/audit/auditctl" <<'EOF'
#!/bin/sh
d=$(dirname "$0")
echo "auditctl $*" >> "$d/../stubs/calls"
case "$1" in
  -l) cat "$d/rules" ;;
  -s) echo "enabled 1"; echo "failure $(cat "$d/failure")" ;;
  -f) echo "$2" > "$d/failure" ;;
  -D) : > "$d/rules" ;;
  -a) echo "$*" >> "$d/rules" ;;
  -d) grep -v never,task "$d/rules" > "$d/rules.new"; cat "$d/rules.new" > "$d/rules" ;;
  -R) grep '^-[aw]' "$2" > "$d/rules" ;;
esac
EOF
# In the way of the host's own, which would talk to its kernel: the stand-in for auditctl does that work.
printf '#!/bin/sh\nexit 1\n' > "$T/audit/augenrules"; chmod 0755 "$T/audit/augenrules"
chmod 0755 "$T/audit/auditctl"
# staged <a rule>: auditd runs with it, the sensor is about to be installed
staged() { answer 255 active 0 "yelloweyed: started: (stand-in)"; : > "$T/stubs/running"; : > "$T/stubs/auditd"; rm -f "$T/stubs/noauditd" "$T/stubs/disabled" "$T/stubs/sticky" "$T/stubs/stoprules"; echo "$1" > "$T/audit/rules"; echo 1 > "$T/audit/failure"; }
# before <a call> <a later one>: in this order in the calls
before() { awk -v a="$1" -v b="$2" '$0 == a { x = NR } $0 == b && x { ok = 1 } END { exit !ok }' "$T/stubs/calls"; }
REPLACE=$KIT/sensor/replace-auditd.sh
staged '-w /etc/hosts -p wa -k lab_hosts'
# shellcheck disable=SC2016
out=$(PATH=$T/audit:$PATH inns bash -c 'export PATH=$3:$PATH; C=/etc/yelloweye/yelloweyed.json
  bash "$1" --enable --keep-hours 48 && bash "$2" --show && echo "SHOWN: $(grep -c lab_hosts $C) $(ls "$3/../stubs/auditd")" && bash "$2" || exit 98
  echo "TAKEN: $(grep -c "\"tag\": \"lab_hosts\"" $C) $(grep -c "\"keep-hours\": 48" $C) $(tr "\n" " " < /etc/yelloweye/auditd-before)"; grep yelloweye-audit.service "$3/../stubs/calls"; was=$(cksum < $C)
  bash "$2" && [ "$was" = "$(cksum < $C)" ] && echo "AGAIN: the same"' _ "$INSTALL" "$REPLACE" "$T/audit" 2>&1); rc=$?
row "$([[ $rc -eq 0 && $out == *"SHOWN: 0 "*auditd* && $out == *"TAKEN: "[1-9]" 1 auditd.service "* && $out == *"restart yelloweye-audit.service"* && $out == *"AGAIN: the same"* && ! -e $T/stubs/auditd ]] && before "systemctl restart yelloweyed.service" "systemctl stop auditd.service" && echo PASS || echo FAIL)" \
  "replace-auditd.sh: --show changes nothing; the sensor has the rule's key and its hours before auditd stops; a second time changes nothing" "$(brief 'SHOWN|TAKEN|AGAIN')"
staged '-w /etc/hosts -p wa -k lab_hosts'
# shellcheck disable=SC2016
out=$(inns bash -c 'export PATH=$3:$PATH; bash "$1" --enable && bash "$2" && bash "$1" --uninstall; rc=$?; echo "LEFT: $(ls /etc/systemd/system /etc/yelloweye | tr "\n" " ")"; exit $rc' _ "$INSTALL" "$REPLACE" "$T/audit" 2>&1); rc=$?
row "$([[ $rc -eq 0 && -e $T/stubs/auditd && $out != *"LEFT: "*auditd* && $out != *"LEFT: "*yelloweye-audit* ]] && before "systemctl enable auditd.service" "systemctl disable --now yelloweyed.service" && before "systemctl start auditd.service" "systemctl disable --now yelloweyed.service" && echo PASS || echo FAIL)" \
  "--uninstall of a sensor in auditd's place: auditd runs again before the sensor stops" "$(brief LEFT)"
# A host that is to stop when an audit record is lost: not with nobody there to take them. And --undo where auditd
# never stopped: it has not loaded its rules again by itself.
staged '-w /etc/hosts -p wa -k lab_hosts'; echo 2 > "$T/audit/failure"
# shellcheck disable=SC2016
out=$(inns bash -c 'export PATH=$3:$PATH; mkdir -p /etc/audit/rules.d; echo "-w /etc/hosts -p wa -k lab_hosts" | tee /etc/audit/audit.rules > /etc/audit/rules.d/lab.rules
  bash "$1" --enable && bash "$2" --show && echo "SHOWN: $(cat "$3/failure")" && bash "$2" || exit 98; grep -h "^ExecStart=.* -f " /etc/systemd/system/yelloweye-audit.service
  : > "$3/../stubs/auditd"; bash "$2" --undo; rc=$?; echo "BACK: $(cat "$3/failure") $(grep -c lab_hosts "$3/rules") $(grep -c never "$3/rules")"; exit $rc' _ "$INSTALL" "$REPLACE" "$T/audit" 2>&1); rc=$?
row "$([[ $rc -eq 0 && $out == *"stop this host"*"SHOWN: 2"* && $out == *"auditctl -f 1"* && $out == *"with 1 rules"* && $out == *"BACK: 2 1 0"* ]] && echo PASS || echo FAIL)" \
  "replace-auditd.sh on a host with -f 2: it is told, the unit sets -f 1, and --undo puts it back, with the rules, although auditd never stopped" "$(brief 'SHOWN|BACK|ExecStart|with . rules')"
staged '-w /etc/hosts -p wa -k lab_hosts'
# shellcheck disable=SC2016
out=$(inns bash -c 'export PATH=$3:$PATH; bash "$1" --enable && bash "$2" || exit 98; : > "$3/../stubs/noauditd"; bash "$1" --uninstall' _ "$INSTALL" "$REPLACE" "$T/audit" 2>&1); rc=$?
row "$([[ $rc -eq 1 && $(installed "$out") == *yelloweyed* && $out == *"so the sensor stays"* ]] && ! grep -qx "systemctl disable --now yelloweyed.service" "$T/stubs/calls" && echo PASS || echo FAIL)" \
  "--uninstall where auditd does not start any more: the sensor stays, and the reason is given" "$(brief 'sensor stays')"
staged '-w /etc/hosts -p wa -k lab_hosts'; : > "$T/stubs/stoprules"
# shellcheck disable=SC2016
out=$(inns bash -c 'export PATH=$3:$PATH; bash "$1" --enable && bash "$2" || exit 98; echo "LEFT: $(cat "$3/rules")"' _ "$INSTALL" "$REPLACE" "$T/audit" 2>&1); rc=$?
row "$([[ $rc -eq 0 && $out == *"LEFT: -a never,task"* ]] && echo PASS || echo FAIL)" \
  "replace-auditd.sh where auditd's unit switches auditing off after auditd: it is on again, with the one rule" "exit $rc: $(brief 'LEFT')"
# Two that are easily missed: a unit that stays enabled, and the plugin that many hosts with SELinux have.
staged '-w /etc/hosts -p wa -k lab_hosts'; : > "$T/stubs/sticky"
# shellcheck disable=SC2016
out=$(inns bash -c 'export PATH=$3:$PATH; bash "$1" --enable || exit 98; bash "$2"' _ "$INSTALL" "$REPLACE" "$T/audit" 2>&1); rc=$?
row "$([[ $rc -eq 2 && $out == *"still started with this host: auditd.service"* && $out != *"done: auditd"* ]] && echo PASS || echo FAIL)" \
  "replace-auditd.sh where auditd cannot be disabled: it says so, and does not say done" "exit $rc: $(brief 'still started')"
staged '-w /etc/hosts -p wa -k lab_hosts'
# shellcheck disable=SC2016
out=$(inns bash -c 'export PATH=$3:$PATH; mkdir -p /etc/audit/plugins.d; echo "active = yes" > /etc/audit/plugins.d/sedispatch.conf; bash "$1" --enable && bash "$2" && echo "TAKEN" && bash "$2" --undo || exit 98
  echo "active = yes" > /etc/audit/plugins.d/other.conf; bash "$2"' _ "$INSTALL" "$REPLACE" "$T/audit" 2>&1); rc=$?
row "$([[ $rc -eq 1 && $out == *"will not explain new ones"*"done: auditd"*TAKEN*"against it: /etc/audit/plugins.d/other.conf is active"* && $out != *"against it: "*sedispatch* ]] && echo PASS || echo FAIL)" \
  "replace-auditd.sh where a plugin of auditd is active: refused, except for the one of setroubleshoot, about which it tells" "exit $rc: $(brief 'explain|against it')"
wrong=""
staged '-a always,exit -F arch=b64 -S close -F exit=-EIO -F key=lab_close'
# shellcheck disable=SC2016
out=$(inns bash -c 'export PATH=$3:$PATH; bash "$1" --enable || exit 98; was=$(cksum < /etc/yelloweye/yelloweyed.json); bash "$2"; rc=$?; [ "$was" = "$(cksum < /etc/yelloweye/yelloweyed.json)" ] && echo "SAME"; exit $rc' _ "$INSTALL" "$REPLACE" "$T/audit" 2>&1); rc=$?
[[ $rc -eq 1 && $out == *"1 not covered"* && $out == *SAME* && -e $T/stubs/auditd ]] || wrong+=" a rule that is not covered"
staged '-W /etc/hosts -p wa -k lab_hosts
-w /etc/hosts -p wa -k lab_hosts'
# shellcheck disable=SC2016
out=$(inns bash -c 'export PATH=$3:$PATH; bash "$1" --enable || exit 98; bash "$2"' _ "$INSTALL" "$REPLACE" "$T/audit" 2>&1); rc=$?
[[ $rc -eq 1 && $out == *"1 not understood"* && -e $T/stubs/auditd ]] || wrong+=" a rule that is not understood"
# An exception that is not carried over is no reason: nothing is lost by it. A change made afterwards is one.
staged '-a never,exit -F arch=b64 -S adjtimex -F uid=0
-w /etc/hosts -p wa -k lab_hosts'
# shellcheck disable=SC2016
out=$(inns bash -c 'export PATH=$3:$PATH; bash "$1" --enable || exit 98; bash "$2" && echo "// mine" >> /etc/yelloweye/yelloweyed.json && echo "-w /etc/group -p wa -k lab_group" > "$3/rules" && bash "$2"' _ "$INSTALL" "$REPLACE" "$T/audit" 2>&1); rc=$?
[[ $rc -eq 1 && $out == *"1 of the exceptions above"*"done: auditd is stopped"*"settings of your own"* ]] || wrong+=" a configuration made from rules and changed since"
staged '-w /etc/hosts -p wa -k lab_hosts'
# shellcheck disable=SC2016
out=$(inns bash -c 'export PATH=$3:$PATH; bash "$1" --enable || exit 98; rm -f "$3/../stubs/running"; echo > "$3/rules"; bash "$2" --force' _ "$INSTALL" "$REPLACE" "$T/audit" 2>&1); rc=$?
[[ $rc -eq 1 && $out == *"--force does not go that far"* && -e $T/stubs/auditd ]] || wrong+=" a sensor that does not run"
staged '-w /etc/hosts -p wa -k lab_hosts'
# shellcheck disable=SC2016
out=$(inns bash -c 'export PATH=$3:$PATH; echo "{\"profile\": \"minimal\", \"options\": {\"heartbeat\": \"5m\"}}" > "$3/own.json"; bash "$1" --enable --config "$3/own.json" || exit 98; bash "$2"; rc=$?; cat /etc/yelloweye/yelloweyed.json; exit $rc' _ "$INSTALL" "$REPLACE" "$T/audit" 2>&1); rc=$?
[[ $rc -eq 1 && $out == *"settings of your own"* && $out == *'"heartbeat": "5m"'* && -e $T/stubs/auditd ]] || wrong+=" a configuration with settings of one's own"
row "$([[ -z $wrong ]] && echo PASS || echo FAIL)" "replace-auditd.sh refuses, and auditd and the configuration stay: a rule that is not covered or not understood, settings of one's own, a sensor that does not run even with --force" "not refused:${wrong:- none}"
if ! PATH=$PATH:/usr/sbin:/sbin command -v auditctl >/dev/null; then
  # The images of RHEL 10 and its relatives: auditd runs, and the package with auditctl is not there.
  staged ''
  # shellcheck disable=SC2016
  out=$(inns bash -c 'bash "$1" --enable && bash "$2" && echo "TAKEN: $(ls "$3/auditd" 2>/dev/null) $(ls /etc/systemd/system | tr "\n" " ")" && bash "$2" --undo' _ "$INSTALL" "$REPLACE" "$T/stubs" 2>&1); rc=$?
  row "$([[ $rc -eq 0 && $out == *"TAKEN:  yelloweyed.service "* && $out == *"no auditctl on this host"* && -e $T/stubs/auditd ]] && echo PASS || echo FAIL)" "replace-auditd.sh where auditd runs and auditctl is not installed: auditd stops, the reader is told what is missing, and --undo starts it again" "$(brief 'TAKEN|no auditctl')"
  staged ''; rm -f "$T/stubs/auditd"; : > "$T/stubs/nounit"
  # shellcheck disable=SC2016
  out=$(inns bash -c 'bash "$1" --enable && bash "$2"' _ "$INSTALL" "$REPLACE" 2>&1); rc=$?
  row "$([[ $rc -eq 0 && $out == *"nothing to replace"* ]] && echo PASS || echo FAIL)" "replace-auditd.sh on a host without auditd: nothing to do, and no error" "exit $rc"
else row SKIPPED "replace-auditd.sh on a host without auditd: nothing to do, and no error" "auditctl is installed here"; fi
rm -f "$T/stubs/running" "$T/stubs/auditd" "$T/stubs/noauditd" "$T/stubs/nounit" "$T/stubs/disabled" "$T/stubs/sticky" "$T/stubs/stoprules"

# 3f. A kernel whose programs are partly kprobes (arm64 before 6.4) on a distribution that leaves
# kprobes to root. ye-kern is a stand-in that adds the word to the real answer; the setting is staged.
KP=$T/kprobes; KSUB=bin; [[ $(uname -m) != aarch64 ]] || KSUB=bin/aarch64
mkdir -p "$KP/$KSUB"
cp "$KIT"/sensor/install.sh "$KIT"/sensor/yelloweyed*.service "$KIT"/sensor/yelloweyed*.conf "$KIT"/sensor/yelloweyed*.json "$KP/"
cp "$KIT/sensor/$KSUB/yelloweyed" "$KP/$KSUB/"; cp "$KIT/sensor/$KSUB/ye-kern" "$KP/$KSUB/real"
printf '#!/bin/sh\ncase "$*" in *--json*) "$(dirname "$0")/real" "$@" | sed "s/\\"kprobes\\":false/\\"kprobes\\":true/" ;; *) exec "$(dirname "$0")/real" "$@" ;; esac\n' > "$KP/$KSUB/ye-kern"
chmod 0755 "$KP/$KSUB"/*
for level in 4 2; do
  echo "$level" > "$T/paranoid"
  answer 255 active 0 "yelloweyed: started: (stand-in)"
  # shellcheck disable=SC2016
  out=$(inns bash -c 'mount --bind "$1" /proc/sys/kernel/perf_event_paranoid && bash "$2" --enable' _ "$T/paranoid" "$KP/install.sh" 2>&1); rc=$?
  if [[ $level -gt 2 ]]; then
    row "$([[ $rc -eq 0 && $out == *"gives kprobes to root only (kernel.perf_event_paranoid is 4)"* && $out == *"DROPINS: 10-as-root.conf "* ]] && echo PASS || echo FAIL)" \
      "a kernel with kprobes for some programs, perf_event_paranoid 4: the service starts as root, and it says why" "$(brief 'DROPINS|note:')"
  else
    row "$([[ $rc -eq 0 && $out != *"kprobes to root"* && $out == *"DROPINS: "$'\n'* ]] && echo PASS || echo FAIL)" \
      "the same with perf_event_paranoid 2: the service has its own account" "$(brief DROPINS)"
  fi
done

# RHEL 8, with a systemd that knows the two capabilities (8.10 has one now): its kernel gives kprobes to
# root whatever the setting says.
echo 2 > "$T/paranoid"; echo 4.18.0-553.el8_10.x86_64 > "$T/stubs/release"
answer 255 active 0 "yelloweyed: started: (stand-in)"
# shellcheck disable=SC2016
out=$(inns bash -c 'mount --bind "$1" /proc/sys/kernel/perf_event_paranoid && bash "$2" --enable' _ "$T/paranoid" "$KP/install.sh" 2>&1); rc=$?
row "$([[ $rc -eq 0 && $out == *"gives kprobes to root only, as all before Linux 5.8 do"* && $out == *"DROPINS: 10-as-root.conf "* ]] && echo PASS || echo FAIL)" \
  "the same on Linux 4.18: the service starts as root, and it says why" "$(brief 'DROPINS|note:')"
rm -f "$T/stubs/release"

# 3g. An update of a service that runs: the check does not go through the old sensor.
answer 255 active 0 "yelloweyed: started: (stand-in)"; : > "$T/stubs/running"
out=$(inns bash "$INSTALL" --enable 2>&1); rc=$?; rm -f "$T/stubs/running"
row "$([[ $rc -eq 0 && $out == *"the service is running and will be updated"* && $out == *"not asked for (--no-live)"* && $out == *"kernel programs"* && $out == *"INSTALLED: ye-kern yelloweyed yelloweyed.service"* ]] && echo PASS || echo FAIL)" \
  "over a running service: every program is loaded once, the live test through the old sensor is left out" "exit $rc; $(echo "$out" | grep 'live test ' | cut -c1-90)"

# 4. Install and enable, the service fails with each exit code that has a meaning.
# Each pair is an exit code and what the installer has to say about it. The stand-in systemctl
# reports the service as failed with that code, and the stand-in journal holds a line of the
# sensor's that the installer has to show.
for pair in "10:capabilities did not reach" "11:no BTF" "12:lacks something the sensor cannot do without" "13:verifier rejected" "64:a mistake in /etc/yelloweye/yelloweyed.json or in the ExecStart" "2:the sensor crashed"; do
  code=${pair%%:*}; want=${pair#*:}
  answer 255 failed "$code" "yelloweyed: ye-kern could not start (exit $code): (stand-in)"
  out=$(inns bash "$INSTALL" --enable 2>&1); rc=$?
  row "$([[ $rc -eq 1 && $out == *"did not start (state: failed, exit code $code)"* && $out == *"$want"* && $out == *"(stand-in)"* && $out == *"TROUBLESHOOTING.md"* ]] && echo PASS || echo FAIL)" \
    "--enable, the service ends with exit code $code: says what that means and shows the sensor's own words" "exit $rc; $(echo "$out" | grep '^install: .*TROUBLESHOOTING' | cut -c1-120)"
done

# 5. A systemd that cannot give an account CAP_BPF and CAP_PERFMON. Before 246 systemd knows
# only the capabilities of the kernel headers it was built with (Ubuntu 20.04's 245 does not
# know the two: its library has no "cap_bpf"). Staged with the version the stand-in reports
# and a library directory that has the name or has not. The installer must then start the
# service as root with a drop-in, say so, and take the drop-in away again when it is not needed.
# Two library directories: a file under the name of systemd's shared library that holds the
# capability names an old build knows, and one that holds the two new names as well. The
# installer looks for the name cap_bpf in that library when systemd is older than 246.
mkdir -p "$T/lib-old" "$T/lib-rebuilt"
printf 'cap_audit_read\0cap_sys_admin\0' > "$T/lib-old/libsystemd-shared-245.so"
printf 'cap_audit_read\0cap_bpf\0cap_perfmon\0cap_sys_admin\0' > "$T/lib-rebuilt/libsystemd-shared-245.so"
WANT_DROPIN="[Service] User=root SecureBits= AmbientCapabilities= CapabilityBoundingSet= CapabilityBoundingSet=CAP_SYS_ADMIN CAP_AUDIT_READ "
answer 245 active 0 "yelloweyed: started: (stand-in)"
out=$(FAKELIB=$T/lib-old inns bash "$INSTALL" --dry-run 2>&1); rc=$?
row "$([[ $rc -eq 0 && $out == *"systemd 245 cannot give an account CAP_BPF and CAP_PERFMON"* && $out == *"start as root with CAP_SYS_ADMIN and CAP_AUDIT_READ"* && $out == *"10-as-root.conf (the service as root)"* && $out == *"ignores the unit settings it does not know"* && -z $(installed "$out") ]] && echo PASS || echo FAIL)" \
  "systemd 245 that does not know the two capabilities, --dry-run: says that the service will run as root and why, installs nothing" "exit $rc; $(echo "$out" | grep -m1 'cannot give' | cut -c1-140)"
answer 245 active 0 "yelloweyed: started: (stand-in)"
out=$(FAKELIB=$T/lib-old inns bash "$INSTALL" --enable 2>&1); rc=$?
row "$([[ $rc -eq 0 && $out == *"INSTALLED: ye-kern yelloweyed yelloweyed.service yelloweyed.service.d"* && $out == *"DROPIN: $WANT_DROPIN"* && $out == *"yelloweyed is running"* ]] && echo PASS || echo FAIL)" \
  "the same, --enable: the drop-in is installed (root, CAP_SYS_ADMIN and CAP_AUDIT_READ as the only capabilities, ambient set and secure bits cleared)" "exit $rc; $(echo "$out" | grep INSTALLED); $(echo "$out" | grep DROPIN)"
answer 245 active 0 "yelloweyed: started: (stand-in)"
out=$(FAKELIB=$T/lib-rebuilt inns bash "$INSTALL" --enable 2>&1); rc=$?
row "$([[ $rc -eq 0 && $out != *"cannot give an account"* && $out == *"INSTALLED: ye-kern yelloweyed yelloweyed.service "* && $out != *"yelloweyed.service.d"* && $out == *"ignores the unit settings it does not know"* ]] && echo PASS || echo FAIL)" \
  "systemd 245 whose library knows the two (rebuilt with newer headers): the account yelloweye as usual, and the note on ignored settings" "exit $rc; $(echo "$out" | grep INSTALLED); $(echo "$out" | grep -c 'cannot give') line(s) about capabilities"
# The same systemd with a libcap that does not know CAP_AUDIT_READ, as on Ubuntu 18.04.
answer 245 active 0 "yelloweyed: started: (stand-in)"
: > "$T/stubs/noaudit"
out=$(FAKELIB=$T/lib-rebuilt inns bash "$INSTALL" --enable 2>&1); rc=$?
rm -f "$T/stubs/noaudit"
row "$([[ $rc -eq 0 && $out == *"cannot give an account CAP_AUDIT_READ"* && $out == *"DROPINS: 10-as-root.conf "* ]] && echo PASS || echo FAIL)" \
  "the same, but it cannot give an account CAP_AUDIT_READ: the service starts as root, and it says why" "exit $rc; $(echo "$out" | grep DROPINS)"
# systemd 219 (RHEL 7): it does not know the names in SystemCallFilter=, ProtectSystem=strict or
# LogsDirectory=, and does without them.
answer 219 active 0 "yelloweyed: started: (stand-in)"
out=$(FAKELIB=$T/lib-old inns bash -c 'bash "$1" --enable; rc=$?; echo "LOG: $(stat -c %u:%g:%a /var/log/yelloweye)"; exit $rc' _ "$INSTALL" 2>&1); rc=$?
row "$([[ $rc -eq 0 && $out == *"DROPINS: 05-old-systemd.conf 10-as-root.conf "* && $out == *"LOG: 0:64990:750"* ]] && echo PASS || echo FAIL)" \
  "systemd 219: the drop-in for old versions is installed as well, and the installer makes the log directory" "exit $rc; $(echo "$out" | grep DROPINS); $(echo "$out" | grep LOG:)"
answer 255 active 0 x
out=$(inns bash "$INSTALL" --enable 2>&1); rc=$?
row "$([[ $rc -eq 0 && $out != *"cannot give an account"* && $out != *"ignores the unit settings"* && $out != *"yelloweyed.service.d"* ]] && echo PASS || echo FAIL)" "systemd 255: no drop-in and no note" "exit $rc; $(echo "$out" | grep INSTALLED)"
answer 255 active 0 x
# shellcheck disable=SC2016  # the inner shell expands these
out=$(inns bash -c 'bash "$1" --enable --as-root && echo "FIRST: $(ls /etc/systemd/system | tr "\n" " ")" && bash "$1" --enable && echo "SECOND: $(ls /etc/systemd/system | tr "\n" " ")" && bash "$1" --enable --as-root >/dev/null && bash "$1" --uninstall && echo "THIRD: $(ls /etc/systemd/system | tr "\n" " ")"' _ "$INSTALL" 2>&1); rc=$?
row "$([[ $rc -eq 0 && $out == *"note: --as-root was given"* && $out == *"FIRST: yelloweyed.service yelloweyed.service.d "* && $out == *"removed /etc/systemd/system/yelloweyed.service.d/10-as-root.conf"* && $out == *"SECOND: yelloweyed.service "* && $out != *"SECOND: yelloweyed.service yelloweyed.service.d"* && $out == *"THIRD: "$'\n'* ]] && echo PASS || echo FAIL)" \
  "--as-root on a current systemd installs the drop-in; installing again without it removes the drop-in and says so; --uninstall leaves neither" \
  "exit $rc; $(echo "$out" | grep -E '^(FIRST|SECOND|THIRD):' | tr '\n' ' '); $(echo "$out" | grep -c 'removed .*10-as-root') removal line"

# 6. A kernel without BTF, staged: the installer sets the sensor up without BPF, and says so.
answer 255 active 0 x
# shellcheck disable=SC2016
nobtf=(unshare -m bash -c 'mount --bind "$1" /sys/kernel/btf || exit 97; shift; exec "$@"' _ "$T/empty")
if "${nobtf[@]}" true 2>/dev/null; then
  out=$("${nobtf[@]}" bash -c "$(declare -f inns); T='$T'; inns bash '$INSTALL' --enable" 2>&1); rc=$?   # the staged namespace inside the one without BTF
  row "$([[ $rc -eq 0 && $out == *"cannot run the BPF programs. The sensor will report processes and logons only"* && $out == *"DROPINS: 20-fallback.conf "$'\n'* && $out == *"live test: process"* ]] && echo PASS || echo FAIL)" \
    "a kernel without BTF: the drop-in for the fallback is installed, and the installer says what will be missing" "exit $rc; $(echo "$out" | grep DROPINS); $(echo "$out" | grep -m1 'cannot run the BPF' | cut -c1-120)"
else
  row SKIPPED "a kernel without BTF" "cannot hide /sys/kernel/btf in a private mount namespace here"
fi

# 6b. A host the sensor cannot run on: a stand-in for ye-kern whose programs the verifier refuses.
# Nothing is installed unless forced.
KITFILES=("$KIT"/sensor/install.sh "$KIT"/sensor/yelloweyed*.service "$KIT"/sensor/yelloweyed*.conf "$KIT"/sensor/yelloweyed*.json)
BINS=$KIT/sensor/bin; [[ $(uname -m) != aarch64 ]] || BINS=$KIT/sensor/bin/aarch64
SUB=bin; [[ $(uname -m) != aarch64 ]] || SUB=bin/aarch64
CK=$T/cannot
mkdir -p "$CK/$SUB"
cp "${KITFILES[@]}" "$CK/" && cp "$BINS/yelloweyed" "$CK/$SUB/"
printf '#!/bin/sh\necho "ye-kern: the verifier rejected ye_exec (stand-in)" >&2\nexit 13\n' > "$CK/$SUB/ye-kern"; chmod 0755 "$CK/$SUB/ye-kern"
answer 255 active 0 x
out=$(inns bash "$CK/install.sh" --enable 2>&1); rc=$?
row "$([[ $rc -eq 1 && $out == *"FAIL "* && $out == *"Nothing was installed"* && -z $(installed "$out") ]] && ! grep -q 'enable' "$T/stubs/calls" && echo PASS || echo FAIL)" \
  "the check finds a reason the sensor cannot run: nothing is installed, and it says why" "exit $rc; $(echo "$out" | grep -m1 'FAIL ' | cut -c1-90); $(echo "$out" | grep 'Nothing was installed' | cut -c1-110); $(echo "$out" | grep INSTALLED)"
answer 255 failed 13 "yelloweyed: ye-kern could not start (exit 13): (stand-in)"
out=$(inns bash "$CK/install.sh" --enable --force 2>&1); rc=$?
row "$([[ $rc -eq 1 && $out == *"installing anyway because of --force"* && $out == *"INSTALLED: ye-kern yelloweyed yelloweyed.service"* && $out == *"exit code 13"* ]] && echo PASS || echo FAIL)" \
  "--force installs anyway, and the failed start is reported" "exit $rc; $(echo "$out" | grep INSTALLED)"

# 7. A kit another account unpacked: the usual way one arrives (tar as a user, then sudo). The
# check must not refuse it, installer and doctor must say whose files these are, and what gets
# installed is root's. The copy lies in $T, which nobody but root can reach.
UK=$T/userkit
mkdir -p "$UK/$SUB"
cp "${KITFILES[@]}" "$UK/" && cp "$BINS/yelloweyed" "$BINS/ye-kern" "$BINS/SHA256SUMS" "$UK/$SUB/"
chown -R 65534:65534 "$UK"
if [[ $(stat -c %u "$UK/$SUB/yelloweyed" "$UK/$SUB/ye-kern" 2>/dev/null | tr '\n' ' ') == "65534 65534 " ]]; then
  answer 255 active 0 "yelloweyed: started: (stand-in)"
  out=$(inns bash "$UK/install.sh" --dry-run 2>&1); rc=$?
  row "$([[ $rc -eq 0 && $out == *"$SUB/ye-kern is not owned by root"* && $out == *"loader owner"*"uid 65534"* && $out == *"live test: process"* && $out == *"dry run, nothing was changed"* && -z $(installed "$out") ]] && echo PASS || echo FAIL)" \
    "a kit another account unpacked, --dry-run: not refused; installer and doctor both say whose files these are" \
    "exit $rc; $(echo "$out" | grep -m1 'ye-kern is not owned by root' | cut -c1-70); $(echo "$out" | grep -m1 'loader owner' | sed 's/^install: *//' | cut -c1-80); $(echo "$out" | grep -m1 -E 'Nothing was installed|dry run' | cut -c1-60)"
  answer 255 active 0 "yelloweyed: started: (stand-in)"
  out=$(inns bash "$UK/install.sh" --enable 2>&1); rc=$?
  row "$([[ $rc -eq 0 && $out == *"INSTALLED: ye-kern yelloweyed yelloweyed.service"* && $out == *"OWNERS: 0:0:755 0:0:755 0:0:644"* ]] && echo PASS || echo FAIL)" \
    "installed from that kit: both programs and the unit belong to root, whoever owned the copies" "exit $rc; $(echo "$out" | grep INSTALLED); $(echo "$out" | grep OWNERS)"
else
  row SKIPPED "a kit another account unpacked" "cannot give files to uid 65534 here"
fi

# 8. Nothing of this reached the real host.
row "$([[ ! -e /etc/systemd/system/yelloweyed.service && ! -e /usr/local/libexec/yelloweye ]] && [[ -z $(xc_other_sensor) ]] && echo PASS || echo FAIL)" \
  "the host itself is unchanged: no unit, no binaries, no sensor left running" "unit: $([[ -e /etc/systemd/system/yelloweyed.service ]] && echo present || echo absent), sensors: '$(xc_other_sensor)'"
echo
echo "Failures: $FAILS"
[[ $FAILS -eq 0 ]]
