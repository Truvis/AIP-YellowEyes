#!/usr/bin/env bash
# get.sh: install Yelloweye with one line. Linux with systemd, x86_64 or arm64, as root.
#
#   curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-YellowEyes/main/get.sh | sudo bash
#
# With options, behind "bash -s --":
#
#   curl -fsSL https://raw.githubusercontent.com/Truvis/AIP-YellowEyes/main/get.sh | sudo bash -s -- --profile minimal
#
#   --check              look at this host and say what would be done; change nothing
#   --profile NAME       minimal, balanced or verbose (the default: everything on, nothing filtered)
#   --keep-hours N       delete the sensor's own event files after N hours (default 72; 0: never)
#   --config FILE|URL    use this configuration instead of the default one
#   --replace-config     although there is a configuration already (the old one is kept beside the new)
#   --ship DESTINATION   also send the events on: s3, splunk, elastic, ... (shipping/setup.sh --list)
#   --set NAME=VALUE     a setting of that destination, such as S3_BUCKET=my-logs; can be repeated
#   --env-file FILE      a file with such settings, one NAME=VALUE in a line: the place for secrets
#   --replace-auditd     put the sensor in the place of auditd: its configuration is made from the audit rules this
#                        host has, and once it runs with that, auditd is stopped. With --check: what would become
#                        of each rule. --uninstall brings auditd back (sensor/replace-auditd.sh)
#   --as-root, --force   handed to sensor/install.sh, which explains them
#   --uninstall          remove the sensor, and the shipper with its settings and secrets; the sensor's
#                        configuration and the event files stay
#   --ref REF            a branch, a tag or a commit of the repository (default main)
#   --source WHERE       a directory, a .tar.gz or a URL of one instead of GitHub: a mirror, or a host
#                        without a way to the internet
#   --sha256 HEX         what the .tar.gz has to hash to
#
# What it does, in this order: checks that the host has what is needed, fetches the kit, compares
# the binaries with the checksums in it, puts the kit into /opt/yelloweye, and runs
# sensor/install.sh --enable from there. That checks the kernel, installs the service, starts it
# and says whether it runs. With --ship, shipping/setup.sh sets up the way to the destination.
#
# Running it again updates the binaries and the unit, and the shipper where there is one, and leaves
# the configuration alone.
#
# Exit codes: 0 done; 1 not installed, or installed and not running, and why (after --uninstall: not all
# of it is removed). With the sensor installed and running: 3 the destination of --ship has not confirmed
# any events yet; 4 the shipper is not set up, or not updated, and why; 5 auditd is still in its place, and why.
#
# A script that is piped into a root shell can do anything. To read it first, or to install a
# version you chose: INSTALL.md, "Without piping into a shell".
#
# Everything is in functions and the last line starts them, so that a download that breaks off in
# the middle runs nothing.
set -euo pipefail

REPO=Truvis/AIP-YellowEyes
KIT=/opt/yelloweye

say() { printf 'yelloweye: %s\n' "$*"; }
die() { printf 'yelloweye: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

# fetch <url> <file>: with curl or with wget, whichever there is. Both take a proxy from
# https_proxy, which sudo drops: "sudo https_proxy=... bash", or --source.
# An https:// address must not lead to an http:// one: whoever is on the way there could answer. wget has
# no option for that, so what it says about its way is looked at.
fetch() {
  local only=() way
  if have curl; then
    [[ $1 != https://* ]] || only=(--proto-redir "=https")
    curl -fsSL --retry 3 --connect-timeout 20 ${only[@]+"${only[@]}"} -o "$2" -- "$1"
  elif have wget; then
    way=$(wget -S -t 3 -T 20 -O "$2" -- "$1" 2>&1) || { tail -n 3 <<<"$way" >&2; return 1; }
    if [[ $1 == https://* ]] && grep -qiE '^ *Location: *http://' <<<"$way"; then say "$1 leads to an address without encryption" >&2; rm -f "$2"; return 1; fi
  else die "neither curl nor wget is installed; install one of them, or give the kit with --source"; fi
}

# The package that has a missing tool, for the package manager of this host.
how_to_install() {
  if have apt-get; then echo "apt-get install -y $*"
  elif have dnf; then echo "dnf install -y $*"
  elif have yum; then echo "yum install -y $*"
  elif have zypper; then echo "zypper install -y $*"
  elif have pacman; then echo "pacman -S --noconfirm $*"
  else echo "install $*"; fi
}

# What has to be there before anything is fetched. Each finding says what to do about it; all of
# them are listed before the script gives up.
check_host() {
  local bad=0 missing=() t v
  [[ $(uname -s) == Linux ]] || die "this is $(uname -s); the sensor runs on Linux"
  [[ $(id -u) -eq 0 ]] || die "run this as root: curl ... | sudo bash"
  case $(uname -m) in
    x86_64|aarch64) ;;
    *) say "NO   processor: $(uname -m); the sensor is built for x86_64 and aarch64"; bad=1 ;;
  esac
  v=$(uname -r)
  if [[ $v =~ ^([0-9]+)\.([0-9]+) ]] && (( BASH_REMATCH[1] < 3 || (BASH_REMATCH[1] == 3 && BASH_REMATCH[2] < 10) )); then
    say "NO   kernel: $v; 3.10 is the oldest that can report anything"; bad=1
  fi
  if ! have systemctl || [[ ! -d /run/systemd/system ]]; then
    say "NO   service manager: PID 1 is not systemd. The sensor runs without it, but this script and install.sh do not: INSTALL.md, 'Without systemd'"; bad=1
  fi
  for t in tar gzip sha256sum awk sed grep install; do have "$t" || missing+=("$t"); done
  if ! have groupadd || ! have useradd; then missing+=("$(have apt-get && echo passwd || echo shadow-utils)"); fi
  if [[ ${#missing[@]} -gt 0 ]]; then say "NO   tools missing: ${missing[*]} ($(how_to_install "${missing[@]}"))"; bad=1; fi
  [[ $bad -eq 0 ]] || die "this host lacks what is marked NO. Nothing was changed."
  say "host: $(uname -m), Linux $v, $( (. /etc/os-release 2>/dev/null && echo "${PRETTY_NAME:-unknown distribution}") || echo 'unknown distribution'), systemd $(systemctl --version | awk 'NR==1{print $2}')"
}

# Put the kit into $1 (a new, private directory): from --source, or from GitHub.
get_kit() {
  local to=$1 from=$SOURCE archive=$1.tar.gz
  if [[ -n $from && -d $from ]]; then
    [[ -f $from/sensor/install.sh ]] || die "--source: $from is not the kit (no sensor/install.sh in it)"
    [[ -z $SHA256 ]] || die "--sha256 is for an archive, and $from is a directory"
    say "kit: copied from $from"
    tar -C "$from" --exclude=./.git --exclude=node_modules -cf - . | tar -C "$to" --no-same-owner -xf -
    return
  fi
  if [[ -n $from && -f $from ]]; then cp -- "$from" "$archive"
  else
    [[ -n $from ]] || from=https://codeload.github.com/$REPO/tar.gz/$REF
    case $from in http://*|https://*) ;; *) die "--source: $from is neither a file, a directory nor a URL" ;; esac
    say "kit: fetching $from"
    fetch "$from" "$archive" || die "cannot fetch $from. Behind a proxy: sudo https_proxy=http://proxy:3128 bash. Without the internet: --source (INSTALL.md, 'Hosts without the internet')"
  fi
  if [[ -n $SHA256 ]]; then
    [[ $(sha256sum "$archive" | cut -d' ' -f1) == "${SHA256,,}" ]] || die "the archive does not have the checksum given with --sha256. Nothing was installed."
    say "kit: the archive has the checksum given"
  fi
  # GitHub packs everything into one directory named after the repository and the ref.
  tar -C "$to" --strip-components=1 --no-same-owner --no-same-permissions -xzf "$archive" || die "$archive is not a .tar.gz"
  rm -f "$archive"
  [[ -f $to/sensor/install.sh ]] || die "the archive is not the kit (no sensor/install.sh in it)"
}

# The binaries have to be the ones the kit's own list names: what is installed here was not built
# on this host, so a difference is damage and not a local build.
check_binaries() {
  local dir=$1/sensor/bin
  [[ $(uname -m) == aarch64 ]] && dir=$dir/aarch64
  (cd "$dir" && sha256sum -c --quiet SHA256SUMS >/dev/null 2>&1) || die "the binaries do not match $dir/SHA256SUMS: a damaged download. Nothing was installed."
  say "kit: $(sed -n 's/^Reference sensor \([^ ]*\) (ye-kern \([^,]*\),.*/yelloweyed \1, ye-kern \2/p' "$dir/BUILDINFO"), checksums match"
}

uninstall() {
  local bad=""
  [[ ! -f $KIT/shipping/setup.sh ]] || bash "$KIT/shipping/setup.sh" --uninstall || bad="the shipper"
  if [[ -f $KIT/sensor/install.sh ]]; then bash "$KIT/sensor/install.sh" --uninstall || bad+="${bad:+ and }the sensor"
  else die "$KIT/sensor/install.sh is not there. Where the kit was unpacked by hand, run sensor/install.sh --uninstall from it"; fi
  [[ -z $bad ]] || die "$bad could not be removed (above). $KIT stays for the next try"
  if [[ -f $KIT/.from-get.sh ]]; then rm -rf "${KIT:?}"; say "removed $KIT"; else say "left $KIT, which this script did not make"; fi
}

usage() { sed -n '2,/^# Everything is in functions/p' "${BASH_SOURCE[0]:-/dev/null}" 2>/dev/null | sed '$d; s/^# \{0,1\}//' | grep . || echo "usage: https://github.com/$REPO/blob/main/INSTALL.md"; }

main() {
  local mode=install ship="" config="" auditd="" install=() set_=() a
  REF=main; SOURCE=""; SHA256=""; work=""
  local keep=72 keep_given="" profile=""
  need() { [[ $# -ge 2 && -n $2 ]] || die "$1 needs a value"; }
  while [[ $# -gt 0 ]]; do
    a=$1; shift
    case $a in
      --check) mode=check ;;
      --uninstall) mode=uninstall ;;
      --profile) need "$a" "$@"; profile=$1; shift ;;
      --keep-hours) need "$a" "$@"; keep=$1; keep_given=1; shift ;;
      --config) need "$a" "$@"; config=$1; shift ;;
      --replace-config|--as-root|--force) install+=("$a") ;;
      --replace-auditd) auditd=1 ;;
      --ship) need "$a" "$@"; ship=$1; shift ;;
      --set) need "$a" "$@"; [[ $1 == [A-Z]*=* ]] || die "--set wants NAME=VALUE, not '$1'"; set_+=(--set "$1"); shift ;;
      --env-file) need "$a" "$@"; [[ -r $1 ]] || die "--env-file: cannot read $1"; set_+=(--env-file "$(readlink -f "$1")"); shift ;;
      --ref) need "$a" "$@"; REF=$1; shift; [[ $REF =~ ^[A-Za-z0-9._/-]+$ ]] || die "--ref: '$REF' is not the name of a branch, a tag or a commit" ;;
      --source) need "$a" "$@"; SOURCE=$1; shift ;;
      --sha256) need "$a" "$@"; SHA256=$1; shift; [[ $SHA256 =~ ^[0-9a-fA-F]{64}$ ]] || die "--sha256 wants 64 hexadecimal digits" ;;
      -h|--help) usage; exit 0 ;;
      *) die "unknown option '$a' (--check, --profile, --keep-hours, --config, --replace-config, --replace-auditd, --ship, --set, --env-file, --as-root, --force, --uninstall, --ref, --source, --sha256)" ;;
    esac
  done
  [[ -z $config || -z $profile$keep_given ]] || die "--config brings its own profile and options: leave out --profile and --keep-hours, or --config"
  [[ -n $ship || ${#set_[@]} -eq 0 ]] || die "--set and --env-file are settings of a destination: say which with --ship"

  if [[ $mode == uninstall ]]; then
    [[ $(id -u) -eq 0 ]] || die "run this as root"
    uninstall; exit 0
  fi
  check_host

  # A private directory next to where the kit goes: what is checked there is what is moved, and
  # /tmp may be mounted without the right to run programs.
  [[ -d $(dirname "$KIT") ]] || install -d -o root -g root -m 0755 "$(dirname "$KIT")"
  work=$(mktemp -d "$KIT.new.XXXXXX") || die "cannot make a directory in $(dirname "$KIT")"
  # work is global: this runs when main is over
  # The old kit goes back when this ends between the two that change its place below.
  trap '[[ -e $KIT || ! -e ${work:?}.old ]] || mv "${work:?}.old" "$KIT"; rm -rf "${work:?}"; rm -f "${work:?}.tar.gz" "${work:?}.conf" "${work:?}.ship"; [[ ! -e $KIT ]] || rm -rf "${work:?}.old"' EXIT
  get_kit "$work"
  check_binaries "$work"
  chown -R root:root "$work"; chmod -R go-w "$work"; chmod 0755 "$work"

  if [[ -n $config ]]; then
    (umask 077; : > "$work.conf")
    case $config in
      http://*|https://*) fetch "$config" "$work.conf" || die "cannot fetch $config" ;;
      *) [[ -r $config ]] || die "--config: cannot read $config"; cp -- "$config" "$work.conf" ;;
    esac
    install+=(--config "$work.conf")
  else
    # A host that has a configuration keeps it. The 72 hours are for one that has none yet.
    if [[ -n $keep_given || ! -e /etc/yelloweye/yelloweyed.json || " ${install[*]-} " == *" --replace-config "* ]]; then install+=(--keep-hours "$keep"); fi
    [[ -z $profile ]] || install+=(--profile "$profile")
  fi
  if [[ -n $ship ]]; then
    # Settings that are missing or wrong are better found before the sensor is installed. What
    # setup.sh asks for on the terminal it writes down, so that it asks once.
    (umask 077; : > "$work.ship")
    bash "$work/shipping/setup.sh" --check "$ship" --answers "$work.ship" ${set_[@]+"${set_[@]}"} || die "the destination is not set up right (above). Nothing was installed."
    set_+=(--env-file "$work.ship")
  fi
  if [[ $mode == check ]]; then
    bash "$work/sensor/install.sh" --dry-run --enable ${install[@]+"${install[@]}"}
    [[ -z $auditd ]] || bash "$work/sensor/replace-auditd.sh" --show
    say "nothing was changed."
    exit 0
  fi

  # An address can hold a password; the note about where the kit came from is for everybody.
  a=${SOURCE:-$REPO $REF}; if [[ $a == http*://* ]]; then a=${a%%\?*}; a=$(sed 's|^\(https*://\)[^/]*@|\1|' <<<"$a"); fi
  printf 'Made by get.sh from %s. It is replaced as a whole by the next run.\n' "$a" > "$work/.from-get.sh"
  # The kit takes its place. A directory of that name that this script did not make is kept.
  if [[ -e $KIT && ! -f $KIT/.from-get.sh ]]; then
    a=$KIT.before-$(date -u +%Y%m%dT%H%M%SZ); mv "$KIT" "$a"; say "$KIT was there already and not made by this script: it is now $a"
  fi
  rm -rf "${work:?}.old"
  [[ ! -e $KIT ]] || mv "$KIT" "$work.old"
  mv "$work" "$KIT"
  # An archive of Vector that somebody has put into the old one, for a host without the internet, if it is
  # the version this kit wants.
  a=vector-$(sed -n 's/^VERSION=//p' "$KIT/shipping/setup.sh")-$(uname -m)-unknown-linux-musl.tar.gz
  if [[ -f $work.old/shipping/$a && ! -e $KIT/shipping/$a ]]; then ln "$work.old/shipping/$a" "$KIT/shipping/$a" || true; fi
  a=0
  bash "$KIT/sensor/install.sh" --enable ${install[@]+"${install[@]}"} || a=$?
  if [[ $a -ne 0 ]]; then
    # It gave up before it installed anything, or the service did not start. Only then the kit is of use.
    if ! cmp -s /usr/local/libexec/yelloweye/yelloweyed "$KIT/sensor/bin$([[ $(uname -m) == aarch64 ]] && echo /aarch64)/yelloweyed" || [[ ! -f /etc/systemd/system/yelloweyed.service ]]; then
      rm -rf "${KIT:?}"; [[ ! -e $work.old ]] || mv "$work.old" "$KIT"
    fi
    exit 1
  fi
  if [[ -n $auditd ]] && ! bash "$KIT/sensor/replace-auditd.sh"; then
    auditd=bad; say "the sensor is installed and runs, but not in the place of auditd (above). Again: sudo bash $KIT/sensor/replace-auditd.sh" >&2
  fi
  if [[ -e /usr/local/libexec/yelloweye-ship/run.sh ]]; then
    bash "$KIT/shipping/setup.sh" --update ${set_[@]+"${set_[@]}"} || { say "the sensor is installed and runs, but the shipper is not updated (above). Again: sudo bash $KIT/shipping/setup.sh --update" >&2; exit 4; }
  fi
  a=0
  [[ -z $ship ]] || bash "$KIT/shipping/setup.sh" "$ship" ${set_[@]+"${set_[@]}"} || a=$?
  # The codes of this script are its own, whatever the other one ended with.
  case $a in
    0) ;;
    3) say "the sensor is installed and runs. The way to the destination is not proven yet (above)" >&2 ;;
    *) say "the sensor is installed and runs, but the shipper is not set up (above). When that is put right: sudo bash $KIT/shipping/setup.sh $ship ..." >&2; a=4 ;;
  esac
  [[ $auditd != bad || $a -ne 0 ]] || a=5

  say "done. Look at the events:   sudo sh -c 'tail -f /var/log/yelloweye/events-*.json'"
  say "what is logged, and how:    /etc/yelloweye/yelloweyed.json (then: systemctl restart yelloweyed)"
  say "is everything all right?    sudo /usr/local/libexec/yelloweye/yelloweyed --doctor"
  [[ -n $ship ]] || say "send them to a SIEM or S3:  $KIT/shipping/README.md"
  return "$a"
}

# The script itself comes in on stdin, so the programs it starts get an empty one. In braces, so that
# bash runs nothing when the download broke off in these lines.
{
  main "$@" < /dev/null
  exit
}
