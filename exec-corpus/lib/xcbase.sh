# shellcheck shell=bash
# lib/xcbase.sh: the one private, root-owned directory the corpus stages and executes from.
# Sourced by build.sh, tests.sh, harness.sh and uring-check.sh. Linux only (GNU stat, util-linux).
#
# Why this exists: kit v2 used the fixed path /tmp/xc. Any local user could create /tmp/xc
# before root ran build.sh, keep ownership of it, swap a marker target for a script, and have
# tests.sh run that script as root (reproduced: results/v3/lpe-poc-before.txt). Now every path
# the kit executes from or deletes is checked first:
#   - XC_BASE (default /var/lib/exec-corpus) is created with mkdir -m 0700, or, if it already
#     exists, must be a real directory (not a symlink), owned by root, not group/other writable
#   - every ancestor must be owned by root and not group/other writable, except root-owned
#     sticky directories such as /tmp, where other users cannot rename or delete root's entries
#     (POSIX ACLs that grant write show up in the group bits, so they are refused too)
#   - the filesystem must allow exec (CIS-style noexec /tmp, /var/tmp and /dev/shm would
#     otherwise make every test silently fail instead of failing loudly)
#   - paths are limited to letters, digits and . _ / + - so they are safe to put in an ini
#     file, a regex or an awk program

# XC_BASE may be set by the caller and is checked before use (xc_secure_base). XC_PATH_RE is
# the set of characters a path may consist of.
XC_BASE=${XC_BASE:-/var/lib/exec-corpus}
XC_PATH_RE='^/[A-Za-z0-9._/+-]*$'

# xc_die prints a message under the name of the calling script and ends it.
xc_die() { printf '%s: %s\n' "${0##*/}" "$*" >&2; exit 1; }

# xc_sensor KIT: the daemon of the kit for this machine.
xc_sensor() { if [[ $(uname -m) == aarch64 ]]; then echo "$1/sensor/bin/aarch64/yelloweyed"; else echo "$1/sensor/bin/yelloweyed"; fi; }

# A reference sensor that is already running on this host (installed as a service, or left
# from another test). xc_other_sensor prints its pids.
xc_other_sensor() { pgrep -x 'yelloweyed|ye-kern' 2>/dev/null | tr '\n' ' '; }
# For tests that read, count or steal from the sensor's kernel objects: next to another
# instance they would disturb it (its ring buffer) and be confused by it (its maps).
xc_require_no_sensor() {
  local p; p=$(xc_other_sensor)
  [[ -z $p ]] || xc_die "a sensor is already running on this host (pid $p). Stop it first, for example: systemctl stop yelloweyed. This test reads and counts the sensor's kernel objects."
}
# For tests that only add load: say that the other instance will log the load as well.
xc_warn_other_sensor() {
  local p; p=$(xc_other_sensor)
  [[ -z $p ]] || printf '%s: note: another sensor is running (pid %s); it will log this test'"'"'s activity too, floods included\n' "${0##*/}" "$p" >&2
}

# xc_check_dir <dir> <base|ancestor>: prints the reason and returns 1 if unsafe
xc_check_dir() {
  local d=$1 role=$2 uid mode m
  if [[ -L $d ]]; then echo "$d is a symlink"; return 1; fi
  if [[ ! -d $d ]]; then echo "$d is not a directory"; return 1; fi
  read -r uid mode < <(stat -c '%u %a' -- "$d" 2>/dev/null) || { echo "cannot stat $d"; return 1; }
  if [[ $uid != 0 ]]; then echo "$d is owned by uid $uid, not root"; return 1; fi
  # The mode as a number, read as octal. 022 is write permission for group or others, 1000 the
  # sticky bit.
  m=$((8#$mode))
  if (( m & 8#022 )); then
    if [[ $role == ancestor ]] && (( m & 8#1000 )); then return 0; fi
    echo "$d is writable by group or others (mode $mode)"; return 1
  fi
  return 0
}

# xc_canon <path>: print the canonical path after checking the path text and every ancestor.
# The last component itself is not resolved (and must not be a symlink).
xc_canon() {
  local path=$1 parent p c why
  local -a parts
  [[ $path =~ $XC_PATH_RE ]] || { echo "path must be absolute and use only letters, digits and . _ / + - (got '$path')"; return 1; }
  [[ $path != */ && $path != / ]] || { echo "path must not end in / (got '$path')"; return 1; }
  [[ /$path/ != */./* && /$path/ != */../* && $path != *//* ]] || { echo "path must not contain . or .. components or // (got '$path')"; return 1; }
  [[ -L $path ]] && { echo "$path is a symlink"; return 1; }
  # The parent is resolved, symbolic links included, and every directory of the resolved path is
  # checked below. The last component is kept as it was given.
  parent=$(realpath -e -- "$(dirname -- "$path")" 2>/dev/null) || { echo "parent directory of $path does not exist"; return 1; }
  why=$(xc_check_dir / ancestor) || { echo "unsafe ancestor: $why"; return 1; }
  IFS=/ read -r -a parts <<< "${parent#/}"
  p=""
  for c in "${parts[@]}"; do
    [[ -z $c ]] && continue
    p="$p/$c"
    why=$(xc_check_dir "$p" ancestor) || { echo "unsafe ancestor: $why"; return 1; }
  done
  printf '%s/%s\n' "${parent%/}" "$(basename -- "$path")"
}

# xc_exec_allowed <dir>: refuse noexec mounts with a clear message
xc_exec_allowed() {
  local opts
  opts=$(findmnt -no OPTIONS --target "$1" 2>/dev/null) || return 0   # no findmnt: build.sh's exec probe still catches it
  if [[ ,$opts, == *,noexec,* ]]; then
    echo "$1 is on a noexec mount ($opts); set XC_BASE to a directory on a filesystem that allows exec"
    return 1
  fi
}

# xc_secure_base <create|check>: validate XC_BASE (creating it with "create") and export the
# canonical path. Everything else derives from it.
xc_secure_base() {
  local base why
  base=$(xc_canon "$XC_BASE") || xc_die "unsafe XC_BASE: $base"
  if [[ ! -e $base ]]; then
    [[ $1 == create ]] || xc_die "$base does not exist; run build.sh first"
    mkdir -m 0700 -- "$base" || xc_die "cannot create $base"
  fi
  why=$(xc_check_dir "$base" base) || xc_die "unsafe XC_BASE: $why"
  why=$(xc_exec_allowed "$base") || xc_die "$why"
  export XC_BASE=$base
}

# xc_fresh_dir <path>: (re)create a directory the kit owns, never deleting one it does not.
# Ours = carries the .xc-owned marker, or sits directly in the already-validated XC_BASE.
xc_fresh_dir() {
  local d why
  d=$(xc_canon "$1") || xc_die "unsafe path: $d"
  if [[ -e $d ]]; then
    if [[ -d $d && ( -f $d/.xc-owned || $(dirname -- "$d") == "$XC_BASE" ) ]]; then
      why=$(xc_check_dir "$d" base) || xc_die "refusing to reuse $d: $why"
      rm -rf -- "$d" || xc_die "cannot remove $d"
    else
      xc_die "$d exists and was not created by this kit (no .xc-owned marker); refusing to delete it"
    fi
  fi
  mkdir -m 0700 -- "$d" || xc_die "cannot create $d"
  : > "$d/.xc-owned"
  printf '%s\n' "$d"
}

# xc_kit_check <dir>: warn when the kit itself can be changed by a non-root account, because
# root runs it. World-writable kit files are always fatal.
xc_kit_check() {
  local dir=$1 bad ww
  # results/ is left out of both searches: it holds the output of earlier runs, and nothing in
  # it is executed.
  ww=$(find "$dir" -path "$dir/results" -prune -o -perm -0002 ! -type l -print -quit 2>/dev/null)
  [[ -n $ww ]] && xc_die "kit file is world-writable: $ww; fix permissions before running as root"
  bad=$(find "$dir" -path "$dir/results" -prune -o \( ! -user 0 -o -perm -0020 \) ! -type l -print -quit 2>/dev/null)
  if [[ -n $bad ]]; then
    printf '%s: WARNING: %s is writable by a non-root account, and root is about to run this kit.\n' "${0##*/}" "$bad" >&2
    printf '%s:          Anything running as that account can change what root executes. Outside a\n' "${0##*/}" >&2
    printf '%s:          disposable lab VM, copy the kit to a root-owned location first (see README).\n' "${0##*/}" >&2
    [[ ${STRICT_KIT:-0} == 1 ]] && xc_die "STRICT_KIT=1: refusing"
  fi
  return 0
}

# xc_host_args <sensor> <file>: sets the array HOST to the options that switch off what this host
# cannot do. A few kernels (some virtual machine monitors build theirs without kprobes and without
# attaching programs to functions) refuse the UDP programs and the one for audit messages. The
# sensor then says that it runs degraded, which is right and is not what most tests are about.
# Where everything loads, HOST stays empty and the sensor is tested as it is installed.
xc_host_args() {
  local missing
  HOST=()
  missing=$("$(dirname "$1")/ye-kern" --check --json 2>/dev/null | python3 -I -c 'import json, sys; print(",".join(json.load(sys.stdin).get("missing", [])))' 2>/dev/null)
  [[ $missing == ye_udp4,ye_udp6 ]] || return 0
  printf '{"modules": ["process", "file", "network", "kernel"], "events": {"ConnectionSuccess.Udp": false, "DnsQuery": false}}\n' > "$2" && chmod 0644 "$2" || return 0
  HOST=(--config "$2")
  printf '%s: this kernel refuses the UDP programs: UDP flows, DNS queries and the logon module are switched off for this test\n' "${0##*/}" >&2
}
