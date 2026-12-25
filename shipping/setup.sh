#!/usr/bin/env bash
# setup.sh: send Yelloweye's events on to a SIEM, a bucket or a staging place.
#
#   sudo ./setup.sh s3 --set S3_BUCKET=my-logs --set S3_REGION=eu-central-1
#   sudo ./setup.sh splunk --env-file /root/splunk.env
#
#   --list               the destinations
#   --show DEST          the settings of one
#   DEST                 set it up, start it, and say whether it reaches the destination
#     --set NAME=VALUE     a setting; can be repeated. Every destination that is reached over HTTP also
#                          has HTTPS_PROXY=http://proxy.example.com:3128
#     --env-file FILE      settings from a file, one NAME=VALUE in a line. The place for secrets: what
#                          is on a command line can be read by every user of the host while it runs
#     --name NAME          a second one of the same kind: "s3 --name s3-archive"
#     --receive tcp:ADDRESS:PORT   send on what sensors on other hosts send here as syslog (or udp:),
#                          instead of this host's files
#   --check DEST ...     only look whether the settings are complete
#   --print DEST ...     only write the finished Vector configuration to standard output: for a Vector
#                        of your own, a container, a configuration management
#   --status [NAME]      what runs, how much of the event files has arrived, the last errors
#   --update             bring what is installed to the version of this kit: Vector, run.sh and the unit.
#                        The settings stay, and only what runs is started again. get.sh does it too
#   --remove NAME        stop one and delete its configuration, secrets and state
#   --uninstall          all of them, and the program. The event files are the sensor's and stay
#
# A setting that is missing is asked for when there is a terminal. The program that does the work is
# Vector (https://vector.dev, MPL-2.0): a Vector of version 0.60 or newer that is installed on the
# host, or else the build named below, compared with the checksum here. It gets an account of its own,
# yelloweye-ship, that can read the event files and nothing else of the sensor.
#
# On a host without the internet, put the archive of that build (55 MB, the address is below) next to
# this script, or say where it is: --set VECTOR_URL=/root/vector-....tar.gz
#
#   /etc/yelloweye/ship/NAME.yaml        the configuration. Written anew by every run of this script
#   /etc/yelloweye/ship/NAME.secrets/    one file per secret, readable for root and the account
#   /var/lib/yelloweye-ship/NAME/        what has been delivered: it goes on there after a restart
#   yelloweye-ship@NAME.service          the service
#
# Exit codes: 0 done; 1 not done, and why; 3 it runs, but the destination has not confirmed anything yet,
# or, from --status, something is wrong.
set -euo pipefail

VERSION=0.60.0
# shellcheck disable=SC2034  # read as SUM_$(uname -m)
SUM_x86_64=9584f402e67fea7ff2dd846f0a8bbb56fa32951bded11749093ff3780e1513cf
# shellcheck disable=SC2034
SUM_aarch64=e2984f826aa61bf3ea98fba4cccde2437f645794b2f8a3d45c97df9594dcfbd1
MIRROR=https://packages.timber.io/vector

HERE=$(cd "$(dirname "$0")" && pwd)
T=$HERE/vector
ETC=/etc/yelloweye/ship
STATE=/var/lib/yelloweye-ship
umask 022
# Not /usr/local/lib: under SELinux a program there may not connect to anything (sensor/install.sh).
LIB=/usr/local/libexec/yelloweye-ship
UNIT=/etc/systemd/system/yelloweye-ship@.service
ACCOUNT=yelloweye-ship
READERS=yelloweye-logreaders
ours='^[a-z0-9][a-z0-9-]*$'      # what a destination can be called

say() { printf 'ship: %s\n' "$*"; }
die() { printf 'ship: %s\n' "$*" >&2; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }

destinations() { local f; for f in "$T"/[a-z]*.yaml; do f=${f##*/}; echo "${f%.yaml}"; done; }
title() { sed -n 's/^#: title  *//p' "$T/$1.yaml"; }
list() { local d; for d in $(destinations); do printf '%-12s %s\n' "$d" "$(title "$d")"; done; }

# The settings of a template are in its header: "#: setting NAME=default  text", with "NAME?" for an
# optional one; "secret" and "file" (a file whose contents are copied) are the other kinds.
show() {
  local kind rest name text
  echo "$1: $(title "$1")"
  while read -r _ kind rest; do
    case $kind in setting|secret|file) ;; *) continue ;; esac
    name=${rest%%[[:space:]]*}; text=${rest#"$name"}; text=${text#"${text%%[![:space:]]*}"}
    [[ $kind != secret ]] || text+=" (secret)"
    case $name in
      *=*) printf '  %-26s %-9s %s\n' "${name%%=*}" "" "$text (default: ${name#*=})" ;;
      *\?) printf '  %-26s %-9s %s\n' "${name%\?}" optional "$text" ;;
      *)   printf '  %-26s %-9s %s\n' "$name" required "$text" ;;
    esac
  done < <(grep '^#: ' "$T/$1.yaml")
  proxied "$1" && printf '  %-26s %-9s %s\n' HTTPS_PROXY optional "a proxy on the way to the destination: http://proxy.example.com:3128"
  sed -n 's/^#: note  */  Note: /p' "$T/$1.yaml"
}
# Kafka, syslog and a directory are not reached through a web proxy.
proxied() { [[ $1 != kafka && $1 != syslog && $1 != file ]]; }

declare -A V=() KIND=() GIVEN=()

put() {   # put <where it comes from> NAME=VALUE
  local name=${2%%=*} value=${2#*=}
  [[ $2 == *=* && $name =~ ^[A-Z][A-Z0-9_]*$ ]] || die "$1: wants NAME=VALUE"
  [[ $value != *[$'\001'-$'\037']* ]] || die "$1: the value of $name has a control character in it"
  V[$name]=$value; GIVEN[$name]=$1
}
env_file() {
  local line value n=0
  [[ -r $1 ]] || die "cannot read $1"
  while IFS= read -r line || [[ -n $line ]]; do
    n=$((n + 1)); line=${line%$'\r'}
    case $line in ''|'#'*) continue ;; esac
    line=${line#export }; value=${line#*=}
    case $value in \"*\") value=${value#\"}; value=${value%\"} ;; \'*\') value=${value#\'}; value=${value%\'} ;; esac
    [[ $line == *=* ]] || die "$1, line $n: wants NAME=VALUE"
    put "$1, line $n" "${line%%=*}=$value"
  done < "$1"
}

ask() {
  local a=""
  if [[ ${KIND[$1]} == secret ]]; then
    printf '%s (%s), not shown: ' "$1" "$2" > /dev/tty; IFS= read -rs a < /dev/tty || true; echo > /dev/tty
  else printf '%s (%s): ' "$1" "$2" > /dev/tty; IFS= read -r a < /dev/tty || true; fi
  [[ -z $a ]] || put "the terminal" "$1=$a"
}

# Fill V with the settings the template has: given, asked for, or the default.
settings() {
  local kind rest name text known=" VECTOR_URL " k missing=()
  if proxied "$DEST"; then known+="HTTPS_PROXY "; fi
  while read -r _ kind rest; do
    case $kind in setting|secret|file) ;; *) continue ;; esac
    name=${rest%%[[:space:]]*}; text=${rest#"$name"}; text=${text#"${text%%[![:space:]]*}"}
    k=${name%%=*}; k=${k%\?}; KIND[$k]=$kind; known+="$k "
    [[ -z ${V[$k]-} ]] || continue
    case $name in
      *=*) V[$k]=${name#*=} ;;
      *\?) ;;
      *) [[ -z $ASK ]] || ask "$k" "$text"
         [[ -n ${V[$k]-} ]] || missing+=("$k") ;;
    esac
  done < <(grep '^#: ' "$T/$DEST.yaml")
  for k in "${!GIVEN[@]}"; do [[ $known == *" $k "* ]] || die "$DEST has no setting $k (${GIVEN[$k]}). It has:${known/ VECTOR_URL/}"; done
  while read -r _ _ k name; do
    [[ -z ${V[$k]-} || -z ${V[$name]-} ]] || die "$DEST: $k or $name, not both"
  done < <(grep '^#: either ' "$T/$DEST.yaml")
  [[ ${#missing[@]} -eq 0 ]] || die "$DEST needs ${missing[*]}. Give them with --set NAME=VALUE or, for secrets, --env-file FILE; 'setup.sh --show $DEST' explains them"
  for k in "${!V[@]}"; do
    [[ -n ${V[$k]} ]] || continue
    case $k in
      *_SECONDS|*_BYTES) [[ ${V[$k]} =~ ^[1-9][0-9]*$ ]] || die "$k is a number, not '${V[$k]}'" ;;
      *_TLS) [[ ${V[$k]} == true || ${V[$k]} == false ]] || die "$k is true or false, not '${V[$k]}'" ;;
      VECTOR_URL) [[ ${V[$k]} =~ ^(https?:/)?/[^[:space:]]+$ ]] || die "$k is an address, or the full path of a file, not '${V[$k]}'" ;;
      *_URL|*_ENDPOINT|HTTPS_PROXY) [[ ${V[$k]} =~ ^https?://[^[:space:]]+$ ]] || die "$k is an address that begins with https:// (or http://), not '${V[$k]}'" ;;
      *_DIR) [[ ${V[$k]} =~ ^/[A-Za-z0-9._/-]*[A-Za-z0-9]$ && ${V[$k]} != *..* ]] || die "$k is the full path of a directory (letters, digits, . _ - /), not '${V[$k]}'" ;;
    esac
    # Secrets are put into the text of the configuration by Vector itself, and versions before 0.64
    # do that before they read the YAML.
    if [[ ${KIND[$k]-} == secret ]] && [[ ${V[$k]} == *[\"\\]* || ${V[$k]} == *'{{'* ]]; then
      die "$k has a \", a \\ or {{ in it, which Vector cannot take from a file of secrets. Choose another one"
    fi
    [[ ${KIND[$k]-} != file || -r ${V[$k]} ]] || die "$k: cannot read ${V[$k]}"
  done
  # The unit has a /tmp of its own and does not see /home. A Vector of your own may.
  case $mode:${V[FILE_DIR]-}/ in
    print:*) ;;
    *:/home/*|*:/root/*|*:/run/user/*|*:/tmp/*|*:/var/tmp/*) die "FILE_DIR: the service cannot reach ${V[FILE_DIR]}, it has no access to /home, /root and /run/user and a /tmp and /var/tmp of its own. Take a directory below /srv, for example" ;;
  esac
  # Where nothing looks after the memory (run.sh does, for the files of this host) the templates of the
  # buckets make smaller objects.
  [[ $mode != print && -z $RECEIVE ]] || V[EVENTS_HELD]=1
}

quoted() { local v=${1//\\/\\\\}; printf '%s' "${v//\"/\\\"}"; }

# One line of a template with its @NAME@ replaced. Nothing when the setting is not there:
#   @NAME@          the value                      @NAME:+text@   text, if there is a value
#   @NAME:-text@    text, if there is none
fill() {
  local line=$1 out="" name rest set_="" unset_="" v
  local re='^([^@]*)@([A-Z][A-Z0-9_]*)(:[+-][^@]*)?@(.*)$'
  while [[ $line =~ $re ]]; do
    out+=${BASH_REMATCH[1]}; name=${BASH_REMATCH[2]}; rest=${BASH_REMATCH[3]}; line=${BASH_REMATCH[4]}
    case $rest in
      :+*) [[ -n ${V[$name]-} ]] || return 0; out+=${rest#:+} ;;
      :-*) [[ -z ${V[$name]-} ]] || return 0; out+=${rest#:-} ;;
      *) if [[ -z ${V[$name]-} ]]; then unset_+=" $name"; continue; fi
         [[ -z ${GIVEN[$name]-} ]] || set_+=" $name"
         case ${KIND[$name]-} in
           secret) v="SECRET[yelloweye.$name]" ;;
           file) v=$ETC/$NAME.secrets/$name ;;
           *) v=$(quoted "${V[$name]}") ;;
         esac
         out+=$v ;;
    esac
  done
  if [[ -n $unset_ ]]; then
    [[ -z $set_ ]] || die "$DEST:$set_ also needs$unset_"
    return 0
  fi
  printf '%s\n' "$out$line"
}

render() {
  local line k secrets="" part
  # Vector would read a % in these two as the beginning of a date (vector/http.yaml).
  part='{{ percent }}'
  [[ ${V[HTTP_URL]-} != *%* ]] || { V[HTTP_PERCENT]=true; V[HTTP_URL]=${V[HTTP_URL]//\%/"$part"}; }
  [[ ${V[HTTP_AUTH_VALUE]-} != *%* ]] || V[HTTP_AUTH_VALUE]=${V[HTTP_AUTH_VALUE]//\%/"$part"}
  printf '# %s.yaml: Vector configuration, made by shipping/setup.sh (%s) of Yelloweye. A new run of it replaces\n# this file; to keep changes of your own, give the copy another name and a service of its own.\n' "$NAME" "$DEST"
  printf 'data_dir: %s/%s\n' "$STATE" "$NAME"
  for k in "${!V[@]}"; do [[ ${KIND[$k]-} != secret || -z ${V[$k]} ]] || secrets=1; done
  [[ -z $secrets ]] || printf 'secret:\n  yelloweye: {type: directory, path: %s/%s.secrets, remove_trailing_whitespace: true}\n' "$ETC" "$NAME"
  # For http:// as well: a destination in one's own network can be reached that way too. Not for the
  # addresses at which a machine of a cloud asks for its role: they are inside the machine (run.sh has the
  # same list, for the parts of Vector that do not look here).
  [[ -z ${V[HTTPS_PROXY]-} ]] || printf 'proxy: {http: "%s", https: "%s", no_proxy: ["169.254.169.254", "169.254.170.2", "169.254.170.23", "fd00:ec2::254", "metadata.google.internal", "localhost", "127.0.0.1"]}\n' "$(quoted "${V[HTTPS_PROXY]}")" "$(quoted "${V[HTTPS_PROXY]}")"
  part=_from-files.yaml; [[ -z $RECEIVE ]] || part=_from-syslog.yaml
  { cat "$T/$part" "$T/_events.yaml"
    ! grep -q '^#: fields' "$T/$DEST.yaml" || cat "$T/_fields.yaml"
    grep -v '^#: ' "$T/$DEST.yaml"; } | while IFS= read -r line; do fill "$line" || exit 1; done
}

# Vector: the one of the host, if it is new enough; the kit's archive, if somebody has put it here
# (a host without the internet); or the download.
get_vector() {
  local arch v url f sum own
  arch=$(uname -m); sum=SUM_$arch; sum=${!sum-}
  if have vector; then
    own=$(readlink -f "$(command -v vector)")
    # As the account that will run it. The unit hides /root and /home, so one in there is no use.
    v=$(as_account "$own" --version 2>/dev/null | awk '$1 == "vector" {print $2; exit}' || true)
    if [[ $own == /root/* || $own == /home/* ]]; then say "vector: $own belongs to one user and stays unused"
    elif [[ $v =~ ^0\.([0-9]+) ]] && (( BASH_REMATCH[1] >= 60 )) || [[ $v =~ ^[1-9][0-9]*\. ]]; then
      install -d -o root -g root -m 0755 "$LIB"
      [[ $(readlink "$LIB/vector") == "$own" ]] || ln -sfn "$own" "$LIB/vector"
      say "vector: $v, installed on this host"; return
    elif [[ -n $v ]]; then say "vector: $v of this host is older than 0.60 and stays unused"
    else say "vector: the account $ACCOUNT cannot run $own, which stays unused"; fi
  fi
  if [[ -x $LIB/vector && ! -L $LIB/vector && $("$LIB/vector" --version 2>/dev/null | awk '{print $2}') == "$VERSION" ]]; then say "vector: $VERSION, already there"; return; fi
  [[ -n $sum ]] || die "there is no build of Vector for $arch here; install Vector first (https://vector.dev)"
  f=vector-$VERSION-$arch-unknown-linux-musl.tar.gz
  url=${V[VECTOR_URL]:-$MIRROR/$VERSION/$f}; [[ ! -f $HERE/$f ]] || url=$HERE/$f
  if [[ $url == /* ]]; then cp "$url" "$WORK/v.tgz" || die "cannot read $url"; say "vector: from $url"
  else
    say "vector: fetching $url (55 MB)"
    [[ -z ${V[HTTPS_PROXY]-} ]] || export https_proxy=${V[HTTPS_PROXY]}
    if have curl; then curl -fsSL --retry 3 --connect-timeout 20 -o "$WORK/v.tgz" -- "$url"
    elif have wget; then wget -q -t 3 -T 20 -O "$WORK/v.tgz" -- "$url"
    else die "neither curl nor wget is installed"; fi || die "cannot fetch $url. Behind a proxy: --set HTTPS_PROXY=http://... Without the internet: put $f into $HERE, or --set VECTOR_URL=/the/way/to/it"
  fi
  [[ $(sha256sum "$WORK/v.tgz" | cut -d' ' -f1) == "$sum" ]] || die "$f does not have the checksum in this script. Nothing was installed"
  tar -C "$WORK" -xzf "$WORK/v.tgz" "./vector-$arch-unknown-linux-musl/bin/vector" || die "cannot unpack $f"
  replace root 0755 "$WORK/vector-$arch-unknown-linux-musl/bin/vector" "$LIB/vector"
  say "vector: $VERSION installed in $LIB, checksum matches"
}

# Put a file into its place: replace <group> <mode> <from> <to>. Under a new name first, so that there is a
# whole one at any moment, the old or the new: it may be running, and the disk may be full.
replace() {
  local new=${4%/*}/.${4##*/}.new
  [[ -d ${4%/*} ]] || install -d -o root -g root -m 0755 "${4%/*}" || die "cannot make ${4%/*}"
  { install -o root -g "$1" -m "$2" "$3" "$new" && mv -f "$new" "$4"; } || { rm -f "$new"; die "cannot write $4. What was there is untouched"; }
}

# In a session of its own and without the terminal. What has root's terminal can type into it, and the
# account must not get to be root that way, should somebody have taken it over.
as_account() {
  # shellcheck disable=SC2016  # for the other shell
  if have runuser; then setsid runuser -u "$ACCOUNT" -- "$@" < /dev/null
  else setsid su -s /bin/sh "$ACCOUNT" -c 'exec "$0" "$@"' -- "$@" < /dev/null; fi
}

# What the destination has confirmed (run.sh explains the file). The directory it is in is the
# account's, so it can be anything: no link is followed, nothing is waited for, and it has an end.
position() { dd if="$STATE/$1/${2:-confirmed.json}" iflag=nofollow,nonblock bs=64k count=64 2>/dev/null || true; }
# The bytes of the event files that are in it, and something that changes with it.
confirmed() { position "$@" | sed 's/"position"/\n&/g' | awk -F'[:,}]' '/^"position"/{s += $2} END{printf "%d\n", s}'; }
stamp() { position "$1" | cksum; }

# What all destinations share: run.sh and the unit.
programs() {
  replace root 0755 "$HERE/run.sh" "$LIB/run.sh"
  replace root 0644 "$HERE/yelloweye-ship@.service" "$UNIT"
}
# What the unit of one destination has beside that: dropins <name>.
dropins() {
  local n=/etc/systemd/system/yelloweye-ship@$1.service.d v d others=""
  # What an older systemd does not know it leaves out, which is right for all but two things. The
  # group @system-service came with 239: without it the filter would let nearly nothing through, and
  # Vector could not start. The limits under these names came with 231.
  v=$(systemctl --version | awk 'NR==1{print $2+0}')
  if (( v > 0 && v < 239 )); then
    { printf '[Service]\nSystemCallFilter=\n'; (( v >= 231 )) || printf 'MemoryLimit=512M\nCPUShares=205\n'; } > "$WORK/part"
    replace root 0644 "$WORK/part" "$n/05-old-systemd.conf"
  else rm -f "$n/05-old-systemd.conf"; fi
  # All destinations run under one account. So that one of them does not have the passwords of the others:
  for d in "$ETC"/*.secrets; do [[ ! -d $d || $d == "$ETC/$1.secrets" ]] || others+="InaccessiblePaths=-$d"$'\n'; done
  if [[ -n $others ]]; then
    printf '[Service]\n%s' "$others" > "$WORK/part"
    replace root 0644 "$WORK/part" "$n/20-secrets-of-others.conf"
  else rm -f "$n/20-secrets-of-others.conf"; fi
}
# With SELinux, the labels its policy has for these files: install(1) of RHEL 8 gives a unit one that
# systemd may not read.
labels() {
  local f
  have restorecon || return 0
  for f in "$UNIT" "${UNIT%.service}"*.service.d "$LIB" "$ETC" "$STATE"; do [[ ! -e $f ]] || restorecon -R "$f" || true; done
}

setup() {
  local k s n first errors new before had since
  [[ $(id -u) -eq 0 ]] || die "run this as root"
  { have systemctl && [[ -d /run/systemd/system ]]; } || die "no systemd here. 'setup.sh --print $DEST ...' writes the configuration for a Vector you start yourself"
  [[ -n $RECEIVE ]] || getent group "$READERS" >/dev/null || die "the sensor is not installed here (no group $READERS). Install it first, or use --receive to send on what other hosts send here"
  WORK=$(mktemp -d /var/lib/.yelloweye-ship.XXXXXX); trap 'rm -rf "${WORK:?}"' EXIT
  render > "$WORK/config.yaml"
  s=/usr/sbin/nologin; [[ -x $s ]] || s=/sbin/nologin; [[ -x $s ]] || s=/bin/false
  getent group "$ACCOUNT" >/dev/null || groupadd --system "$ACCOUNT"
  id "$ACCOUNT" >/dev/null 2>&1 || useradd --system --gid "$ACCOUNT" --no-create-home --home-dir / --shell "$s" "$ACCOUNT"
  getent group "$READERS" >/dev/null || groupadd --system "$READERS"
  id -nG "$ACCOUNT" | grep -qw "$READERS" || usermod -aG "$READERS" "$ACCOUNT"
  get_vector
  if [[ $DEST == file ]]; then
    [[ -d ${V[FILE_DIR]} ]] || die "${V[FILE_DIR]} is not a directory (a share has to be mounted when this runs)"
    as_account test -w "${V[FILE_DIR]}" || die "the account $ACCOUNT cannot write to ${V[FILE_DIR]}. For example: chgrp $ACCOUNT ${V[FILE_DIR]} && chmod 2770 ${V[FILE_DIR]}"
  fi
  install -d -o root -g root -m 0755 "$(dirname "$ETC")"
  install -d -o root -g "$ACCOUNT" -m 0750 "$ETC"
  # Root works in $STATE, so it is root's; the account has the directory in it.
  install -d -o root -g root -m 0755 "$STATE"
  install -d -o "$ACCOUNT" -g "$ACCOUNT" -m 0750 "$STATE/$NAME"
  # Everything new is made and tested beside what is there: a mistake must not stop a shipper that
  # works. The secrets are a directory of their own, so that one that is no longer used goes.
  new=$ETC/.$NAME.secrets.new
  trap 'rm -rf "${WORK:?}" "${ETC:?}/.${NAME:?}.secrets.new"; rm -f "${ETC:?}/.${NAME:?}.yaml.new"' EXIT
  rm -rf "${ETC:?}/.${NAME:?}.secrets.new"
  install -d -o root -g "$ACCOUNT" -m 0750 "$new"
  for k in "${!V[@]}"; do
    [[ -n ${V[$k]} ]] || continue
    case ${KIND[$k]-} in
      secret) (umask 077; printf '%s\n' "${V[$k]}" > "$WORK/secret"); install -o root -g "$ACCOUNT" -m 0640 "$WORK/secret" "$new/$k" ;;
      file) install -o root -g "$ACCOUNT" -m 0640 "${V[$k]}" "$new/$k" ;;
    esac
  done
  sed "s|$ETC/$NAME\.secrets|$new|g" "$WORK/config.yaml" > "$WORK/test.yaml"
  install -o root -g "$ACCOUNT" -m 0640 "$WORK/test.yaml" "$ETC/.$NAME.yaml.new"
  as_account "$LIB/vector" validate --no-environment --resolve-secrets --config-yaml "$ETC/.$NAME.yaml.new" > "$WORK/v.txt" 2>&1 || {
    sed 's/^/ship:   /' "$WORK/v.txt" >&2
    die "Vector does not take the configuration (above). $([[ -e $ETC/$NAME.yaml ]] && echo "The one that was there stays as it is" || echo "Nothing was started")"; }
  rm -rf "${ETC:?}/${NAME:?}.secrets"
  rmdir "$new" 2>/dev/null || mv "$new" "$ETC/$NAME.secrets"
  replace "$ACCOUNT" 0640 "$WORK/config.yaml" "$ETC/$NAME.yaml"
  programs
  for n in $(names); do dropins "$n"; done
  n=/etc/systemd/system/yelloweye-ship@$NAME.service.d
  if [[ $DEST == file ]]; then
    printf '[Service]\nReadWritePaths=%s\n' "${V[FILE_DIR]}" > "$WORK/part"
    # A share that is not mounted, after a start of the host for example, is an empty directory that can
    # be written to, and what is written there would count as delivered. So run.sh looks first.
    s=$(stat -c %m "${V[FILE_DIR]}" 2>/dev/null || echo /)
    if [[ $s =~ ^/[A-Za-z0-9._/-]+$ && $(stat -c %d "$s") != "$(stat -c %d "$(dirname "$s")")" ]]; then printf 'Environment="YELLOWEYE_SHIP_MOUNT=%s"\n' "$s" >> "$WORK/part"; fi
    replace root 0644 "$WORK/part" "$n/10-directory.conf"
  else rm -f "$n/10-directory.conf"; fi
  labels
  systemctl daemon-reload
  s=$(systemctl enable "yelloweye-ship@$NAME" 2>&1) || die "systemctl enable yelloweye-ship@$NAME: $s"
  # Stopped first, so that what it still gets delivered with the old settings is not taken for a success
  # of the new ones. What was refused before was refused with the old ones too (run.sh).
  systemctl stop "yelloweye-ship@$NAME"
  rm -f "$STATE/$NAME/refused"
  before=$(stamp "$NAME"); had=$(confirmed "$NAME"); since=$(date +%s)
  systemctl start "yelloweye-ship@$NAME"
  say "yelloweye-ship@$NAME runs: from $([[ -n $RECEIVE ]] && echo "syslog on $RECEIVE" || echo /var/log/yelloweye) to $(title "$DEST")"

  first=$(sed -n 's/^#: first  *//p' "$T/$DEST.yaml")
  if [[ $first == after* ]]; then k=${first#after }; first="after ${V[$k]} seconds"; else k=""; fi
  if [[ -z $RECEIVE && -z $k ]]; then
    # The proof is the position Vector writes down when the destination has confirmed something.
    for ((n = 0; n < 45; n++)); do
      sleep 1
      if [[ $(stamp "$NAME") != "$before" ]]; then
        s=$(confirmed "$NAME"); [[ $s != 0 ]] || continue
        if [[ $had == 0 ]]; then say "delivered: the destination has confirmed the first $s bytes of events"
        else say "delivered: the destination goes on confirming events, $s bytes by now"; fi
        return 0
      fi
    done
  else
    # The first complaint takes a while: one second for keys that are wrong, ten for an address where
    # nobody answers.
    for ((n = 0; n < 15; n++)); do sleep 1; [[ -z $(recent_errors "$NAME" "@$since") ]] || break; done
  fi
  errors=$(recent_errors "$NAME" "@$since")
  if [[ -n $errors || ( -z $RECEIVE && -z $k ) ]]; then
    [[ -z $errors ]] || sed 's/^/ship:   /' <<<"$errors" >&2
    say "the destination has not confirmed anything yet${errors:+ (above)}. The shipper keeps trying, and nothing is lost as long as the sensor keeps its files; 'setup.sh --status $NAME' shows how it goes on" >&2
    exit 3
  fi
  say "no complaint from the destination so far. The first events arrive $first; then look with: setup.sh --status $NAME"
  [[ -z $RECEIVE ]] || say "what comes in here as syslog cannot be read a second time: while the destination does not take it, nobody listens on $RECEIVE, and what was under way is lost. The files on the hosts that send have it"
}

# Bring run.sh, the unit and Vector to the version of this kit. The settings are not needed for that.
update() {
  local before now n
  [[ $(id -u) -eq 0 ]] || die "run this as root"
  [[ -e $LIB/run.sh ]] || { say "there is no shipper here to update"; return 0; }
  WORK=$(mktemp -d /var/lib/.yelloweye-ship.XXXXXX); trap 'rm -rf "${WORK:?}"' EXIT
  before=$(what_runs)
  (get_vector) || say "the Vector that is there stays, and goes on working" >&2
  programs
  for n in $(names); do dropins "$n"; done
  labels
  systemctl daemon-reload
  now=$(what_runs)
  if [[ $now == "$before" ]]; then say "the shipper is up to date"; return 0; fi
  # Those that are not running stay as they are.
  systemctl try-restart 'yelloweye-ship@*.service' || die "the shipper was updated, but does not start again: setup.sh --status"
  say "the shipper is updated, and what was running has been started again"
}
what_runs() { cksum "$LIB/run.sh" "$UNIT" "${UNIT%.service}"*.service.d/*.conf 2>/dev/null || true; ls -lL --time-style=full-iso "$LIB/vector" 2>/dev/null || true; }

# The destinations this script has set up. Not a copy that somebody has given a name it would not take.
names() { local f; for f in "$ETC"/*.yaml; do f=${f##*/}; f=${f%.yaml}; [[ ! $f =~ $ours ]] || echo "$f"; done; }
# Two lines are no news: that Vector leaves out repeats, and that syslog has no answers.
recent_errors() {
  local e
  e=$(journalctl -u "yelloweye-ship@$1" -o cat --no-pager --since "$2" 2>/dev/null | grep -E 'ERROR|WARN' | grep -vF -e 'Internal log [' -e 'acknowledgements are not supported by this source' | cut -c1-500 | tail -n 3 || true)
  # A shipper that does not even start says nothing of that kind: then what systemd says of it.
  [[ -n $e || $(systemctl is-active "yelloweye-ship@$1") == active ]] || e=$(journalctl -u "yelloweye-ship@$1" -o cat --no-pager --since "$2" 2>/dev/null | cut -c1-500 | tail -n 3 || true)
  printf '%s' "$e"
}

status() {
  local n rc=0 total state c e pid f
  [[ $(id -u) -eq 0 ]] || die "run this as root"
  [[ -n $(names) ]] || { say "nothing is set up. 'setup.sh --list' shows the destinations"; exit 1; }
  for n in ${1:-$(names)}; do
    [[ -f $ETC/$n.yaml ]] || die "there is no $n here (there is: $(names | tr '\n' ' '))"
    state=$(systemctl is-active "yelloweye-ship@$n" || true)
    pid=$(systemctl show -p MainPID "yelloweye-ship@$n" | cut -d= -f2)
    # run.sh is the main process and Vector its child.
    say "$n: $state$( [[ $pid == 0 ]] || awk -v p="$pid" 'FNR==1{on=0} /^Pid:/{on=($2==p)} /^PPid:/{on=(on || $2==p)} /^VmRSS:/{if (on) s+=$2} END{if (s) printf ", %d MiB of memory", s/1024}' /proc/[0-9]*/status 2>/dev/null)"
    [[ $state == active ]] || rc=3
    if grep -q '^    include: ' "$ETC/$n.yaml"; then
      # Vector's own file is newer than the copy of run.sh. After a refusal only the copy counts.
      f=yelloweye/checkpoints.json; [[ -s $STATE/$n/$f && ! -e $STATE/$n/refused ]] || f=confirmed.json
      total=$(find /var/log/yelloweye -name 'events-*.json' -printf '%s\n' 2>/dev/null | awk '{s += $1} END{printf "%d\n", s}'); c=$(confirmed "$n" "$f")
      say "$n: $c of $total bytes in the event files confirmed by the destination$(date -r "$STATE/$n/$f" '+, the last of them at %H:%M:%S' 2>/dev/null)"
    fi
    e=$(recent_errors "$n" -1h)
    [[ -z $e ]] || { say "$n: the last errors within one hour:"; sed 's/^/ship:   /' <<<"$e"; rc=3; }
  done
  return $rc
}

remove() {
  [[ $(id -u) -eq 0 ]] || die "run this as root"
  [[ $1 =~ $ours && -f $ETC/$1.yaml ]] || die "there is no $1 here (there is: $(names | tr '\n' ' '))"
  systemctl disable --now "yelloweye-ship@$1" 2>/dev/null || true
  rm -f "${ETC:?}/${1:?}.yaml" "/etc/systemd/system/yelloweye-ship@${1:?}.service.d/"{05-old-systemd,10-directory,20-secrets-of-others}.conf
  rm -rf "${ETC:?}/${1:?}.secrets" "${STATE:?}/${1:?}"
  rmdir "/etc/systemd/system/yelloweye-ship@$1.service.d" 2>/dev/null || true
  systemctl daemon-reload
  say "removed $1"
}

uninstall() {
  local n f
  [[ $(id -u) -eq 0 ]] || die "run this as root"
  for n in $(names); do remove "$n"; done
  [[ -e $UNIT || -e $LIB ]] || return 0
  rm -f "$UNIT" "${UNIT%/*}/.${UNIT##*/}.new" "$LIB"/{,.}{vector,run.sh}{,.new}
  # What a run that was interrupted may have left.
  rm -rf "${ETC:?}"/.*.secrets.new "${ETC:?}"/.*.yaml.new
  for f in "$ETC"/*.secrets; do n=${f##*/}; [[ ! ${n%.secrets} =~ $ours ]] || rm -rf "${f:?}"; done
  rmdir "$LIB" "$STATE" "$ETC" 2>/dev/null || true
  for f in "$ETC"/*; do [[ ! -e $f ]] || say "left $f, which is not from this script"; done
  systemctl daemon-reload
  say "removed the shipper; the account $ACCOUNT was left in place"
}

usage() { sed -n '2,/^set -/p' "$0" | sed '$d; s/^# \{0,1\}//'; }

ASK="" RECEIVE="" NAME="" DEST="" ANSWERS="" WORK="" mode=setup
need() { [[ $# -ge 2 && -n $2 ]] || die "$1 needs a value"; }
known() { [[ $1 =~ ^[a-z0-9-]+$ && -f $T/$1.yaml ]] || die "there is no destination '$1'. There are: $(destinations | tr '\n' ' ')"; }
while [[ $# -gt 0 ]]; do
  a=$1; shift
  case $a in
    --list) list; exit 0 ;;
    --show) need "$a" "$@"; known "$1"; show "$1"; exit 0 ;;
    --check|--print) mode=${a#--} ;;
    --status) rc=0; status "${1-}" || rc=$?; exit $rc ;;
    --remove) need "$a" "$@"; remove "$1"; exit 0 ;;
    --uninstall) uninstall; exit 0 ;;
    --update) mode=update ;;
    --set) need "$a" "$@"; put --set "$1"; shift ;;
    --env-file) need "$a" "$@"; env_file "$1"; shift ;;
    --answers) need "$a" "$@"; ANSWERS=$1; shift ;;     # for get.sh: write down what was asked for
    --name) need "$a" "$@"; NAME=$1; shift; [[ $NAME =~ $ours ]] || die "--name: small letters, digits and -" ;;
    --receive) need "$a" "$@"; RECEIVE=$1; shift
      re='^(tcp|udp):([]0-9A-Za-z.:[-]+:[0-9]+)$'; [[ $RECEIVE =~ $re ]] || die "--receive wants tcp:ADDRESS:PORT or udp:ADDRESS:PORT, for example tcp:0.0.0.0:6514"
      V[RECEIVE_MODE]=${BASH_REMATCH[1]}; V[RECEIVE_ADDRESS]=${BASH_REMATCH[2]} ;;
    -h|--help) usage; exit 0 ;;
    -*) die "unknown option '$a' ('setup.sh --help' lists them)" ;;
    *) [[ -z $DEST ]] || die "one destination at a time: '$DEST' or '$a'"
       known "$a"; DEST=$a ;;
  esac
done
if [[ $mode == update ]]; then
  [[ -z $DEST ]] || die "--update is for all destinations"
  update; exit 0
fi
[[ -n $DEST ]] || { usage; exit 64; }
[[ -n $NAME ]] || NAME=$DEST
if [[ $mode != print ]] && { : > /dev/tty; } 2>/dev/null; then ASK=1; fi
settings
case $mode in
  print) out=$(render) || exit 1; printf '%s\n' "$out" ;;     # all of it or nothing
  # In a shell of its own: render changes the settings, and what was typed is written down below.
  check) (render) > /dev/null || exit 1; say "$DEST: the settings are complete"
    if [[ -n $ANSWERS ]]; then for k in "${!GIVEN[@]}"; do [[ ${GIVEN[$k]} != "the terminal" ]] || printf "%s='%s'\\n" "$k" "${V[$k]}"; done >> "$ANSWERS"; fi ;;
  setup) setup ;;
esac
