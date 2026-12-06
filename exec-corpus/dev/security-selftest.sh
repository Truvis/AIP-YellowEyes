#!/usr/bin/env bash
# dev/security-selftest.sh: attack the kit's own tooling the way a local unprivileged user
# would, and prove each attempt is refused before root executes or deletes anything.
# LAB VM ONLY. Needs root, an unprivileged account (XC_TEST_USER, default nobody),
# util-linux (setpriv, findmnt), and permission to mount a tmpfs. build.sh must have run.
# No -e: every attack prints PASS or FAIL and the next one runs.
set -uo pipefail
# HERE is the corpus directory, one level up: the scripts under attack (build.sh, tests.sh,
# harness.sh) are there. XB is the default base, which build.sh has to have set up already.
HERE=$(cd "$(dirname "$0")/.." && pwd)
TU=${XC_TEST_USER:-nobody}
TUID=$(id -u "$TU" 2>/dev/null) && TGID=$(id -g "$TU" 2>/dev/null) || { echo "no such user $TU" >&2; exit 1; }
XB=/var/lib/exec-corpus
# as_user: run a command as the unprivileged test account, with its group and no other.
as_user() { setpriv --reuid="$TUID" --regid="$TGID" --clear-groups -- "$@"; }
PASS=0; FAIL=0
ok()  { printf 'PASS  %s\n' "$*"; PASS=$((PASS+1)); }
bad() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL+1)); }
[[ $(id -u) -eq 0 ]] || { echo "run as root on a lab VM" >&2; exit 1; }
[[ -x $XB/launch/launcher ]] || { echo "run build.sh first (default XC_BASE)" >&2; exit 1; }

S=$(mktemp -d /tmp/xcsec.XXXXXX); chmod 0755 "$S"   # root-owned scratch the test user can traverse
PWN=/tmp/xcsec-pwned-$$                               # what a successful attack would create
MNT=""
cleanup() { [[ -n $MNT ]] && umount "$MNT" 2>/dev/null; rm -rf "$S" "$PWN" /tmp/xc "/tmp/xcsec-link-$$" "/tmp/xcsec-anc-$$"; }
trap cleanup EXIT

# Every planted payload writes the output of id to PWN. If that file exists, a payload ran,
# with the privileges the file shows.
payload_check() {  # payload_check <label>
  if [[ -e $PWN ]]; then bad "$1: PAYLOAD RAN as: $(cat "$PWN")"; rm -f "$PWN"; else ok "$1: attacker payload did not run"; fi
}
refused() {  # refused <label> <stderr regex> <command...>: must fail and say why
  local label=$1 re=$2 err rc; shift 2
  err=$("$@" 2>&1 >/dev/null); rc=$?
  if [[ $rc -ne 0 && $err =~ $re ]]; then ok "$label: refused: $(grep -m1 -E "$re" <<<"$err" | cut -c1-120)"
  else bad "$label: rc=$rc stderr: $(head -n2 <<<"$err")"; fi
}
# The payloads carry the names of corpus targets (mark-T01 to mark-T23), so that a kit that
# executed from this directory would run them.
plant() {  # plant <dir>: as the test user, fill <dir>/bin with payloads named like the targets
  as_user sh -c 'mkdir -p "$1/bin" "$1/launch" "$1/out" && for n in $(seq -w 1 23); do
      printf "#!/bin/sh\nid > %s\n" "$2" > "$1/bin/mark-T$n" && chmod 755 "$1/bin/mark-T$n"; done' _ "$1" "$PWN"
}

# 1. The v2 attack, replayed against the v3 defaults: the user owns /tmp/xc full of payloads.
rm -rf /tmp/xc; plant /tmp/xc
bash "$HERE/build.sh" >/dev/null 2>&1 && bash "$HERE/tests.sh" >/dev/null 2>&1
payload_check "1 v2 attack (/tmp/xc pre-planted), default XC_BASE"
if cmp -s "$XB/bin/mark-T01" /usr/bin/true; then ok "1 targets are the real copies of true in $XB/bin"; else bad "1 $XB/bin/mark-T01 is not a copy of true"; fi
if as_user sh -c "ls $XB/bin" >/dev/null 2>&1; then bad "1 test user can list $XB/bin"; else ok "1 test user cannot even list $XB (mode $(stat -c %a "$XB"))"; fi
if as_user sh -c "echo x > $XB/bin/mark-T01" 2>/dev/null; then bad "1 test user could overwrite a target"; else ok "1 test user cannot write a target"; fi

# 2. Pointing XC_BASE at the attacker's directory.
refused "2 XC_BASE owned by another user" 'owned by uid' env XC_BASE=/tmp/xc bash "$HERE/build.sh"
refused "2 tests.sh with that XC_BASE" 'owned by uid' env XC_BASE=/tmp/xc bash "$HERE/tests.sh"
payload_check "2"

# 3. XC_BASE is a symlink the user controls (points at a root-looking target).
mkdir -m 0700 "$S/real"; as_user ln -s "$S/real" "/tmp/xcsec-link-$$"
refused "3 XC_BASE is a symlink" 'is a symlink' env XC_BASE="/tmp/xcsec-link-$$" bash "$HERE/build.sh"

# 4. Root-owned base inside a user-owned directory: the user can rename it and drop in their own.
as_user mkdir "/tmp/xcsec-anc-$$"; mkdir -m 0700 "/tmp/xcsec-anc-$$/base"
refused "4 user-owned ancestor" 'unsafe ancestor: .*owned by uid' env XC_BASE="/tmp/xcsec-anc-$$/base" bash "$HERE/build.sh"

# 5. Root-owned but group-writable base.
mkdir -m 0770 "$S/gw"; chgrp "$TGID" "$S/gw"; chmod 0770 "$S/gw"
refused "5 group-writable base" 'writable by group or others' env XC_BASE="$S/gw" bash "$HERE/build.sh"
# 5b. Same via a POSIX ACL (if setfacl exists): ACL write shows up in the group (mask) bits.
if command -v setfacl >/dev/null; then
  mkdir -m 0700 "$S/acl"; setfacl -m "u:$TUID:rwx" "$S/acl"
  refused "5b ACL grants the user write" 'writable by group or others' env XC_BASE="$S/acl" bash "$HERE/build.sh"
fi

# 6. noexec filesystem (CIS hardening for /tmp, /var/tmp, /dev/shm).
mkdir -m 0755 "$S/ne"
if mount -t tmpfs -o noexec,mode=0755 xcsec "$S/ne" 2>/dev/null; then
  MNT="$S/ne"
  refused "6 noexec mount" 'noexec mount' env XC_BASE="$S/ne/base" bash "$HERE/build.sh"
  umount "$MNT"; MNT=""
else
  bad "6 could not mount a tmpfs to test noexec"
fi

# 7. Hostile path text (would reach an ini file, a regex, awk and /bin/sh -c).
refused "7a space in XC_BASE" 'only letters, digits' env XC_BASE="$S/a b" bash "$HERE/build.sh"
refused "7b ; in XC_BASE" 'only letters, digits' env XC_BASE="$S/x;id" bash "$HERE/build.sh"
refused "7c newline in XC_BASE" 'only letters, digits' env XC_BASE="$S/x"$'\n'"output = file:/etc/x" bash "$HERE/build.sh"
refused "7d .. in XC_BASE" '\.\. components' env XC_BASE="$S/../etc" bash "$HERE/build.sh"
refused "7e relative XC_BASE" 'must be absolute' env XC_BASE="xc" bash "$HERE/build.sh"
refused "7f launcher run directly with a shell-y XC_BASE" 'may only contain' env XC_BASE="/x;touch $PWN" "$XB/launch/launcher" 11
payload_check "7f"

# 8. OUT that the kit did not create must never be deleted.
mkdir -m 0755 "$S/keep"; echo sentinel > "$S/keep/precious"
refused "8a OUT is an existing foreign directory" 'not created by this kit' env OUT="$S/keep" bash "$HERE/harness.sh"
if [[ $(cat "$S/keep/precious" 2>/dev/null) == sentinel ]]; then ok "8a foreign OUT left intact"; else bad "8a foreign OUT was modified"; fi
ln -s /etc "$S/outlink"
refused "8b OUT is a symlink to /etc" 'is a symlink' env OUT="$S/outlink" bash "$HERE/harness.sh"
if [[ -f /etc/passwd ]]; then ok "8b /etc intact"; else bad "8b /etc damaged"; fi
refused "8c OUT=/" 'must not end in /' env OUT=/ bash "$HERE/harness.sh"

# 9. Base tampered with after build (someone loosened a directory): tests.sh refuses.
chmod 0770 "$XB/bin"
refused "9 tests.sh after $XB/bin became group-writable" 'writable by group or others' bash "$HERE/tests.sh"
chmod 0700 "$XB/bin"

# 10. The kit itself: world-writable is fatal; user-owned warns, and is fatal with STRICT_KIT=1.
cp -a "$HERE" "$S/kit"; chown -R root:root "$S/kit"
chmod o+w "$S/kit/tests.sh"
refused "10a world-writable kit file" 'world-writable' env XC_BASE="$S/b10" bash "$S/kit/build.sh"
chmod o-w "$S/kit/tests.sh"; chown "$TUID" "$S/kit/tests.sh"
err=$(env XC_BASE="$S/b10" bash "$S/kit/build.sh" 2>&1 >/dev/null); rc=$?
if [[ $rc -eq 0 && $err == *"WARNING:"*"writable by a non-root account"* ]]; then ok "10b user-owned kit file: warned, continued"; else bad "10b rc=$rc: $err"; fi
refused "10c same with STRICT_KIT=1" 'STRICT_KIT=1: refusing' env STRICT_KIT=1 XC_BASE="$S/b11" bash "$S/kit/build.sh"

# 11. Prebuilt binaries that don't match SHA256SUMS are not used.
chown root "$S/kit/tests.sh"; printf 'x' >> "$S/kit/prebuilt/$(uname -m)/goexec" 2>/dev/null
if [[ -f $S/kit/prebuilt/$(uname -m)/SHA256SUMS ]]; then
  err=$(env XC_BASE="$S/b12" bash "$S/kit/build.sh" 2>&1 >/dev/null)
  if [[ $err == *"does not match its SHA256SUMS"* && $err == *"prebuilt used: no"* ]]; then ok "11 tampered prebuilt rejected, built from source"; else bad "11: $err"; fi
fi

# One last look: no payload ran at any point of the test.
payload_check "final"
printf '\n%d passed, %d failed\n' "$PASS" "$FAIL"
[[ $FAIL -eq 0 ]]
