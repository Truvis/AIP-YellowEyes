#!/usr/bin/env bash
# build.sh: stage the marker targets and the launchers under XC_BASE (default
# /var/lib/exec-corpus, a root-owned 0700 directory; see lib/xcbase.sh for the checks).
#
# launcher (dynamic) is always compiled here, against this host's glibc: that is the thing
# under test. The static helpers are portable, so prebuilt/<arch>/ copies are used when present
# and their SHA256SUMS verify; FROM_SOURCE=1 ignores prebuilt/ and compiles everything.
#   Debian/Ubuntu: apt install gcc libc6-dev          (static libc is in libc6-dev)
#   RHEL/Fedora:   dnf install gcc glibc-static       (only needed without prebuilt/)
#   musl (T28):    apt install musl-tools / dnf install musl-gcc  (only needed without prebuilt/)
set -uo pipefail
umask 077
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=lib/xcbase.sh
. "$HERE/lib/xcbase.sh"
ARCH=$(uname -m)
PRE="$HERE/prebuilt/$ARCH"
warn() { printf 'build: %s\n' "$*" >&2; }

[[ $(id -u) -eq 0 ]] || xc_die "run as root (the corpus is staged in a root-owned directory)"
command -v gcc >/dev/null 2>&1 || xc_die "gcc is required (it builds the launcher against this host's libc)"
xc_kit_check "$HERE"
xc_secure_base create
B=$(xc_fresh_dir "$XC_BASE/bin")
OUTD=$(xc_fresh_dir "$XC_BASE/launch")

# The targets: one copy of /usr/bin/true per test, each under a name of its own, so that an
# observer's record can be matched to the test that caused it.
for n in $(seq -w 1 28); do cp /usr/bin/true "$B/mark-T$n"; done
printf '#!/bin/sh\nexit 0\n' > "$B/mark-T24"   # T24 is a script: the kernel's binfmt_script runs /bin/sh
chmod 0700 "$B"/mark-T*

# Prove the filesystem lets us exec before anything depends on it (noexec mounts, fapolicyd,
# SELinux/AppArmor or IPE policy would otherwise make every test look "not run").
cp /usr/bin/true "$OUTD/exec-probe"
"$OUTD/exec-probe" || xc_die "cannot execute files under $XC_BASE (noexec mount, fapolicyd, SELinux/AppArmor or IPE policy?); choose another XC_BASE"
rm -f "$OUTD/exec-probe"

gcc -O2 -Wall -Wextra -o "$OUTD/launcher" "$HERE/src/launcher.c" || xc_die "launcher failed to build"

# The prebuilt static helpers are used only if every one of them matches the checksum list
# that came with the kit.
USE_PRE=0
if [[ ${FROM_SOURCE:-0} != 1 && -f $PRE/SHA256SUMS ]]; then
  if (cd "$PRE" && sha256sum --quiet -c SHA256SUMS >/dev/null 2>&1); then USE_PRE=1
  else warn "prebuilt/$ARCH does not match its SHA256SUMS; building from source instead"; fi
fi

stage() {   # stage <name> <build command...>: verified prebuilt, else build, else warn
  local name=$1; shift
  if [[ $USE_PRE == 1 && -f $PRE/$name ]]; then cp "$PRE/$name" "$OUTD/$name"
  elif "$@" 2>/dev/null; then :
  else rm -f "$OUTD/$name"; warn "$name not available (no verified prebuilt/$ARCH/$name and could not build); its test will show 'not run'"; fi
}
stage launcher_static gcc -O2 -static -o "$OUTD/launcher_static" "$HERE/src/launcher_static.c"
stage goexec bash -c "cd '$HERE/src/goexec' && GOTOOLCHAIN=local CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o '$OUTD/goexec' ."
stage launcher_musl musl-gcc -O2 -static -o "$OUTD/launcher_musl" "$HERE/src/launcher_static.c"
stage uring_ops gcc -O2 -static -o "$OUTD/uring_ops" "$HERE/src/uring_ops.c" -luring
stage fan_watch gcc -O2 -static -o "$OUTD/fan_watch" "$HERE/src/fan_watch.c"

chmod 0700 "$OUTD"/* 2>/dev/null
for f in "$OUTD"/*; do printf '%-44s %s\n' "$f" "$(file -b "$f" 2>/dev/null | cut -d, -f1-2)"; done
printf 'build: staged under %s (prebuilt used: %s)\n' "$XC_BASE" "$([[ $USE_PRE == 1 ]] && echo yes || echo no)" >&2
