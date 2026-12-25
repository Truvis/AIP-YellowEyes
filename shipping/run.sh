#!/bin/bash
# run.sh NAME: what yelloweye-ship@NAME.service starts. Runs Vector and sees to it that nothing the
# destination did not take is counted as delivered.
#
# Vector writes down how far the destination has confirmed the event files, and goes on there after a
# restart. But when a destination refuses a request in a way Vector does not try again (a token that
# ran out, a missing bucket, for some destinations even "503 Service Unavailable"), it drops the
# request, sends the next, and once one of those arrives its position is behind the lost ones. So:
#
#   - The position that counts is a copy, "confirmed.json". A new position is looked at every second
#     and counts only if Vector has not reported anything dropped by then. Vector reports a drop before
#     it writes a position behind it, so the copy is never behind a hole. It goes to the disk once a
#     minute, on a quiet host every ten, and at once when Vector ends or something was dropped.
#   - When something was dropped, Vector is stopped, and this script ends, after a pause that grows
#     from nothing to five minutes. systemd starts it again, at the copy. That repeats until the
#     destination takes the events: nothing is lost while the sensor keeps its files (keep-hours), and
#     all of it arrives afterwards.
#   - Except for events the destination will never take, because it objects to what is in them ("400
#     Bad Request"). From the first such refusal on the events go out in small requests, so that one
#     that is refused takes few with it. When it has been refused for an hour at the same place, it is
#     passed over with the others of its request, and the journal says so and how many they were. That
#     goes on until nothing has been refused for an hour. The first hour is for the other cause of a
#     400, a setting that is wrong. That one shows in that request after request is refused, and that
#     nothing behind them is taken: then nothing is passed over, and all of them are tried again.
#
# What comes in as syslog (setup.sh --receive) cannot be read a second time. There Vector is stopped as
# well when the destination does not take the events: its port closes, and the senders know that nobody
# listens, instead of sending what is thrown away.
#
# For a bucket this script also sees to the memory. Vector keeps every object it is filling there, one
# for each hour that the events are from, until it is full or its time is up. When the files of many
# hours are waiting, that is all of them at once, and more than the service may use. So they go out in
# small objects first, and in those of the usual size as soon as Vector has read them all.
#
# The sensor sees this script as well: every program started here is an event that is written and then
# shipped, which moves the position again. So the loop below starts none but the two that write a copy.
# That is why it reads files, compares and looks at the clock with what bash has itself.
#
# Some events can arrive twice after a restart. ReportId with SensorBootId tells them apart.
set -uo pipefail
# The words below are looked for in small letters, and in Turkish an "I" becomes a different one.
export LC_ALL=C
NAME=${1:?the name of the destination}
VECTOR=${YELLOWEYE_VECTOR:-/usr/local/libexec/yelloweye-ship/vector}
CONF=${YELLOWEYE_SHIP_CONF:-/etc/yelloweye/ship/$NAME.yaml}
DIR=${YELLOWEYE_SHIP_STATE:-/var/lib/yelloweye-ship/$NAME}
POSITION=$DIR/yelloweye/checkpoints.json
COPY=$DIR/confirmed.json
REFUSED=$DIR/refused              # "<checksum of the copy> <refusals since it was taken> <time of the first for the contents, or 0>"
PATIENCE=${YELLOWEYE_SHIP_PATIENCE:-3600}
STILL=${YELLOWEYE_SHIP_STILL:-150}   # seconds without anything delivered; the sensor writes at least once a minute
PAUSE=${YELLOWEYE_SHIP_PAUSE:-10}    # seconds before the third try; twice as many before each further one
CALM=${YELLOWEYE_SHIP_CALM:-60}      # seconds without a refusal after which requests have their usual size again
SAVE=${YELLOWEYE_SHIP_SAVE:-60}      # seconds between two copies on the disk, ten times as many while the position hardly moves.
                                     # What is delivered between them comes twice after a crash
BACKLOG=${YELLOWEYE_SHIP_BACKLOG:-20000000}   # bytes of event files not read yet that are too much for objects of the usual size.
                                     # Vector takes 3.5 KB of memory for an event of 760 bytes, so this is about 100 MB
LOOK=${YELLOWEYE_SHIP_LOOK:-60}      # seconds between two looks at how much that is
LATE=${YELLOWEYE_SHIP_LATE:-600}     # seconds without anything delivered after which it is looked at in usual times as well
ROW=5                                # requests refused one after another that can still be single events. As
                                     # many again for every further hour: then it may be a program that made
                                     # a lot of such events, and not a setting

note() { printf 'yelloweye-ship: %s\n' "$*"; }
place() { if [[ -s $COPY ]]; then cksum < "$COPY" | tr ' ' '-'; else echo start; fi; }
clock() { printf -v now '%(%s)T' -1; }
# Wait, unless the service is stopped meanwhile.
rest() { [[ -n $stopping || $1 -le 0 ]] || { sleep "$1" & wait $!; kill $! 2>/dev/null; }; }

# Go on with other requests than the configuration has: shape <name of the file> <what "batch" says>.
shape() {
  sed -e '/^    batch: /d' -e "s/^    acknowledgements: .*/&\n    batch: {$2}/" "$CONF" > "$DIR/$1"
  # Some destinations look into their secrets here (the connection string of Azure), so those have to be read.
  if "$VECTOR" validate --no-environment --resolve-secrets "$DIR/$1" >/dev/null 2>&1; then CONF=$DIR/$1
  else note "Vector does not take $DIR/$1, the configuration with other requests: going on with those of the usual size"; fi
}

# What is mounted is on another device than the directory it is in.
mounted() { local d; d=$(stat -c %d -- "$1" 2>/dev/null) && [[ $d != "$(stat -c %d -- "$(dirname "$1")")" ]]; }

stopping=""; vector=""; now=0; clock
trap 'stopping=1; [[ -z $vector ]] || kill -TERM "$vector" 2>/dev/null' TERM INT

# A share that is not mounted is an empty directory that takes everything, and what goes in there would
# count as delivered. setup.sh writes the place into the unit.
if [[ -n ${YELLOWEYE_SHIP_MOUNT-} ]] && ! mounted "$YELLOWEYE_SHIP_MOUNT"; then note "nothing is mounted at $YELLOWEYE_SHIP_MOUNT: nothing is written there"; exit 1; fi

# Only for the event files: what comes in as syslog cannot be read a second time.
files=""; if grep -q '^    include: ' "$CONF"; then files=1; fi
# Start at the copy, also after a crash between a drop and the stop below. Vector writes a new
# position under another name first, and would prefer one that a crash has left there.
rm -f "${POSITION%.json}.new.json"
if [[ ! -s $COPY ]]; then rm -f "$POSITION"
elif ! cp -f "$COPY" "$POSITION"; then note "cannot write to $DIR"; rest "$PAUSE"; exit 1; fi

# The configuration has the proxy, but not everything in Vector looks there: what signs in to Google and
# to Microsoft knows only the environment. Where a machine of a cloud asks for its role is an address
# inside the machine, which no proxy can reach.
line=$(grep -m 1 '^proxy: ' "$CONF"); re=' https: "(([^"\\]|\\.)*)"'
if [[ $line =~ $re ]]; then
  line=${BASH_REMATCH[1]}; line=${line//\\\"/\"}; line=${line//\\\\/\\}
  export HTTPS_PROXY=$line NO_PROXY=169.254.169.254,169.254.170.2,169.254.170.23,fd00:ec2::254,metadata.google.internal,localhost,127.0.0.1
fi

since=0; tries=0; small=""; passing=""
if [[ -r $REFUSED ]] && read -r where tries since < "$REFUSED" && [[ $where == "$(place)" && $tries =~ ^[0-9]{1,9}$ && $since =~ ^[0-9]{1,12}$ ]]; then
  if (( since )); then
    small=1; held=$((now - since))
    if (( held >= PATIENCE )); then passing=1; ROW=$((ROW * (PATIENCE ? held / PATIENCE : 1))); fi
  fi
else since=0; tries=0; fi
more=()
if [[ -n $small ]]; then
  # At most 20 events in a request, and a line in the log for every one that is refused.
  shape small.yaml "max_events: 20, timeout_secs: 1"
  more=(--internal-log-rate-limit 0)
  [[ -z $passing ]] || note "the destination has refused what comes next for $PATIENCE seconds because of its contents: passing over it"
fi

# Only the destinations that fill objects have a "batch" like this one.
bulk=""; behind=""
if [[ -n $files && -z $small ]] && grep -q '^    batch: {timeout_secs: [0-9]*, max_bytes: ' "$CONF"; then
  bulk=1
  # How much of the files is still to be read shows only when Vector has them open. So with many of them
  # it starts as if it were all, unless the run before this one has just read them to the end.
  if [[ ! -e $DIR/caught-up ]]; then
    n=0; include=$(sed -n 's/^    include: \["\(.*\)"\].*/\1/p' "$CONF")
    # shellcheck disable=SC2086  # a pattern
    for size in $(stat -Lc %s -- $include 2>/dev/null); do n=$((n + size)); done
    # Measured with the real Vector: at most 1000 events and one second keep it at 75 MB with 2 GB to read,
    # and at 165 MB with 720 files of 400 events each.
    if (( n > BACKLOG )); then behind=1; shape behind.yaml "max_events: 1000, timeout_secs: 1"; fi
  fi
  rm -f "$DIR/caught-up"
fi
# With a single thread, which is what it takes on a host with one CPU, Vector does not get to writing down
# what has been delivered while there is something to read, and what it has to remember grows with it.
if [[ $(nproc 2>/dev/null) == 1 ]]; then export VECTOR_THREADS=2; fi
clock; moved=$now; last=$now; looked=$now

[[ -z $stopping ]] || exit 0
exec {out}< <(exec "$VECTOR" --quiet ${more[@]+"${more[@]}"} --config "$CONF" 2>&1)
vector=$!
[[ -z $stopping ]] || kill -TERM "$vector" 2>/dev/null

dropped=0                 # Vector has reported something dropped, and it has not been looked at yet
state=""                  # one of those was about the destination and not about the events
over=0                    # events passed over since the copy was moved
row=0                     # the most requests refused one after another
declare -A ids=()         # the numbers of the refused requests

# Vector says three things about a request it gives up: why ("dropping the request. reason=..."), its
# number ("request_id=7"), and how many events were in it ("Events dropped intentional=false count=20").
hear() {
  local text=${1,,} why id n
  printf '%s\n' "$1"
  case $text in
    *'dropping the request'*|*'service call failed'*)
      # What is said about the contents comes first: a destination may quote the event there.
      why=${text#*reason=}; [[ $why != "$text" ]] || why=${text#*error=}; [[ $why != "$text" ]] || why=""
      case $why in
        *parsing*|*mapp*|*template*|*encod*|*unprocessable*|*'too large'*) ;;
        *forbidden*|*unauthorized*|*denied*|*credential*|*signature*|*expired*|*'invalid token'*|*security_exception*|*license*|*quota*|*'rate limit'*|*'too many'*|*'not found'*|*not_found*|*nosuchbucket*|\
        *'not allowed'*|*'proxy auth'*|*timeout*|*'timed out'*|*'time-out'*|*connect*|*certificate*|*dns*|*conflict*|*'server error'*|*'bad gateway'*|*unavailable*|*'insufficient storage'*|*cluster_block*|*circuit_break*|*rejected_execution*) state=1 ;;
      esac
      if [[ $text =~ request_id=([0-9]+) ]]; then
        id=${BASH_REMATCH[1]}; ids[$id]=1; n=1
        while [[ -n ${ids[$((id - n))]-} ]]; do n=$((n + 1)); done; id=$((id + 1))
        while [[ -n ${ids[$id]-} ]]; do n=$((n + 1)); id=$((id + 1)); done
        (( n <= row )) || row=$n
      fi ;;
  esac
  case $text in
    *'intentional=false'*)
      dropped=1; if [[ $text =~ count=([0-9]+) ]]; then over=$((over + BASH_REMATCH[1])); else over=$((over + 1)); fi
      # Not every kind of destination numbers its requests.
      (( ${#ids[@]} )) || { nameless=$((${nameless:-0} + 1)); row=$nameless; } ;;
    *'dropping the request'*|*'[events dropped]'*) dropped=1 ;;
  esac
}
# Read what Vector says until it has said nothing for a second or, with "now", until nothing is
# waiting to be read; for $2 seconds at most. 0: that is so, 1: it has ended, 2: it goes on talking.
# Only the first character of a line is waited for with a limit: bash 4.2 (CentOS 7) throws away what
# it has of a line when the time is up.
listen() {
  local first line rc end=$((SECONDS + $2))
  while :; do
    [[ $1 != now ]] || read -t 0 -u "$out" || return 0
    IFS= read -r -n 1 -t 1 -u "$out" first; rc=$?
    if (( rc > 128 )); then return 0; elif (( rc )); then return 1; fi
    line=""; [[ -z $first ]] || { IFS= read -r -u "$out" line; rc=$?; }
    hear "$first$line"
    (( rc == 0 )) || return 1
    # Nothing to wait for when this is the end anyway.
    [[ -n $passing || -z $files$state ]] || (( ! dropped )) || return 0
    (( SECONDS < end )) || return 2
  done
}
good=""; [[ ! -s $COPY ]] || IFS= read -r -d '' good < "$COPY"    # the last position that counts
kept=$good                # the one that is on the disk
saved=0                   # when it was written there
moves=0                   # new positions since then
# The order matters: first the position, then everything Vector has said until now, and it counts if no
# drop was among that.
take() {
  local rc=0 seen=""
  [[ -n $files && -s $POSITION ]] || return 0
  IFS= read -r -d '' seen 2>/dev/null < "$POSITION"
  if [[ -n $seen && $seen != "$good" ]]; then
    listen now 5; rc=$?
    if (( rc != 2 && ! dropped )); then
      good=$seen; moves=$((moves + 1)); moved=$now; since=0; tries=0
      [[ ! -e $REFUSED ]] || rm -f "$REFUSED"
      (( ! over )) || note "passed over $over events in requests that the destination refused because of what is in them"
      over=0; row=0; nameless=0; ids=()
    fi
  fi
  (( now - saved < SAVE * (moves < 10 ? 10 : 1) )) || save
  return $((rc == 1))
}
# The copy is on the disk before it gets its name.
save() {
  [[ $good != "$kept" ]] || return 0
  saved=$now; moves=0
  if { printf '%s' "$good" > "$COPY.new"; } 2>/dev/null && dd if=/dev/null of="$COPY.new" conv=notrunc,fsync 2>/dev/null && mv -f "$COPY.new" "$COPY"; then kept=$good
  else note "cannot write to $DIR"; fi
}
# Bytes of the event files that Vector has not read yet: the length of what it has open, less the place
# it is at in there.
unread() {
  local size mode name key value sum=0
  while read -r size mode name; do
    [[ $mode == 8* ]] || continue      # a file, and not a socket or a pipe
    sum=$((sum + size))
    while read -r key value; do [[ $key != pos: ]] || sum=$((sum - value)); done 2>/dev/null < "/proc/$vector/fdinfo/${name##*/}"
  done < <(stat -Lc '%s %f %n' /proc/"$vector"/fd/* 2>/dev/null)
  echo "$sum"
}
# Stop Vector and let it finish what it has.
finish() { kill -TERM "$vector" 2>/dev/null; while listen silence 60; do :; done; }
# The end of this run after a refusal. $1: "state" (of the destination) or "contents" (of the events).
refused() {
  local n
  # What came in as syslog is nowhere else, so that is still tried.
  if [[ -n $files ]]; then kill -KILL "$vector" 2>/dev/null; else finish; fi
  save; clock
  [[ $1 != contents ]] || (( since )) || since=$now
  tries=$((tries + 1)); printf '%s %s %s\n' "$(place)" "$tries" "$since" > "$REFUSED"
  note "$2"
  n=0; if (( tries > 9 )); then n=$((PAUSE * 30)); elif (( tries > 1 )); then n=$((PAUSE << (tries - 2))); fi
  rest "$((n < PAUSE * 30 ? n : PAUSE * 30))"
  [[ -z $stopping ]] || exit 0
  exit 1
}

alive=1
while (( alive )); do
  listen silence 3; (( $? != 1 )) || alive=0
  clock
  if (( dropped )); then
    if [[ -z $files ]]; then
      if [[ -n $state ]]; then refused state "the destination did not take some events (above), and what came in as syslog cannot be sent again. The port stays closed until the next try"; fi
      over=0; row=0; ids=()
    elif [[ -n $state ]]; then refused state "the destination did not take some events (above). They are sent again from the last confirmed place"
    elif [[ -z $passing ]]; then refused contents "the destination objects to some events (above). They are sent again from the last confirmed place, for $PATIENCE seconds from the first time on"
    elif (( row > ROW )); then refused contents "the destination refuses request after request, so it is not single events: nothing is passed over"; fi
    dropped=0; last=$now
  fi
  take || alive=0
  [[ -z $stopping ]] || continue
  if [[ -n $small ]]; then
    if (( over && now - moved > STILL )); then refused contents "nothing behind the refused events has been delivered for $STILL seconds: nothing is passed over"; fi
    if [[ ! -e $REFUSED ]] && (( now - last > (${passing:-0} ? PATIENCE : CALM) )); then
      note "nothing has been refused for a while: back to requests of the usual size"
      finish; break
    fi
  elif [[ -n $bulk ]] && (( now - looked >= LOOK && (${behind:-0} || now - moved > LATE) )); then
    looked=$now; n=$(unread)
    if [[ -n $behind ]] && (( n <= BACKLOG )); then
      note "the event files have been read to the end: back to objects of the usual size"
      : > "$DIR/caught-up"; finish; break
    elif [[ -z $behind ]] && (( n > BACKLOG )); then
      note "$n bytes of event files are waiting: they go out in smaller objects"
      kill -KILL "$vector" 2>/dev/null; break
    fi
  elif [[ -z $files ]] && (( tries && now - moved > CALM )); then tries=0; rm -f "$REFUSED"; fi
done
wait "$vector" 2>/dev/null
clock; take; save
[[ -z $stopping ]] || exit 0
note "Vector ended"
exit 1
