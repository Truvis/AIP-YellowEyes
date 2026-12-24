#!/bin/bash
# run.sh NAME: what yelloweye-ship@NAME.service starts. Runs Vector and sees to it that nothing the
# destination did not take is counted as delivered.
#
# Vector writes down how far the destination has confirmed the event files, and goes on there after a
# restart. But when a destination refuses a request in a way Vector does not try again (a token that
# ran out, a missing bucket, for some destinations even "503 Service Unavailable"), it drops the
# request, sends the next, and once one of those arrives its position is behind the lost ones. So:
#
#   - The position that counts is a copy, "confirmed.json". It is taken every few seconds, and only
#     if Vector has not reported anything dropped by then. Vector reports a drop before it writes a
#     position behind it, so the copy is never behind a hole.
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
# Some events can arrive twice after a restart. ReportId with SensorBootId tells them apart.
set -uo pipefail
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
ROW=5                                # requests refused one after another that can still be single events. As
                                     # many again for every further hour: then it may be a program that made
                                     # a lot of such events, and not a setting

note() { printf 'yelloweye-ship: %s\n' "$*"; }
place() { if [[ -s $COPY ]]; then cksum < "$COPY" | tr ' ' '-'; else echo start; fi; }
# Wait, unless the service is stopped meanwhile.
rest() { [[ -n $stopping || $1 -le 0 ]] || { sleep "$1" & wait $!; kill $! 2>/dev/null; }; }

stopping=""; vector=""
trap 'stopping=1; [[ -z $vector ]] || kill -TERM "$vector" 2>/dev/null' TERM INT

# Only for the event files: what comes in as syslog cannot be read a second time.
files=""; if grep -q '^    include: ' "$CONF"; then files=1; fi
# Start at the copy, also after a crash between a drop and the stop below. Vector writes a new
# position under another name first, and would prefer one that a crash has left there.
rm -f "${POSITION%.json}.new.json"
if [[ ! -s $COPY ]]; then rm -f "$POSITION"
elif ! cp -f "$COPY" "$POSITION"; then note "cannot write to $DIR"; rest "$PAUSE"; exit 1; fi

since=0; tries=0; small=""; passing=""
if [[ -r $REFUSED ]] && read -r where tries since < "$REFUSED" && [[ $where == "$(place)" && $tries =~ ^[0-9]{1,9}$ && $since =~ ^[0-9]{1,12}$ ]]; then
  if (( since )); then
    small=1; held=$(($(date +%s) - since))
    if (( held >= PATIENCE )); then passing=1; ROW=$((ROW * (PATIENCE ? held / PATIENCE : 1))); fi
  fi
else since=0; tries=0; fi
more=()
if [[ -n $small ]]; then
  # At most 20 events in a request, and a line in the log for every one that is refused.
  sed -e '/^    batch: /d' -e 's/^    acknowledgements: .*/&\n    batch: {max_events: 20, timeout_secs: 1}/' "$CONF" > "$DIR/small.yaml"
  if "$VECTOR" validate --no-environment "$DIR/small.yaml" >/dev/null 2>&1; then CONF=$DIR/small.yaml; fi
  more=(--internal-log-rate-limit 0)
  [[ -z $passing ]] || note "the destination has refused what comes next for $PATIENCE seconds because of its contents: passing over it"
fi
moved=$(date +%s); last=$moved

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
    [[ -n $passing || -z $files ]] || (( ! dropped )) || return 0
    (( SECONDS < end )) || return 2
  done
}
# The order matters: first the copy, then everything Vector has said until now, and it counts if no
# drop was among that. The copy is on the disk before it gets its name.
take() {
  local rc
  [[ -n $files && -s $POSITION ]] && ! cmp -s "$POSITION" "$COPY" || return 0
  dd if="$POSITION" of="$COPY.new" conv=fsync 2>/dev/null || { note "cannot write to $DIR"; return 0; }
  listen now 5; rc=$?
  if (( rc != 2 && ! dropped )); then
    mv -f "$COPY.new" "$COPY"; rm -f "$REFUSED"; moved=$(date +%s); since=0; tries=0
    (( ! over )) || note "passed over $over events in requests that the destination refused because of what is in them"
    over=0; row=0; nameless=0; ids=()
  fi
  return $((rc == 1))
}
# The end of this run after a refusal. $1: "state" (of the destination) or "contents" (of the events).
refused() {
  local n
  kill -KILL "$vector" 2>/dev/null
  [[ $1 != contents ]] || (( since )) || since=$(date +%s)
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
  if (( dropped )) && [[ -n $files ]]; then
    if [[ -n $state ]]; then refused state "the destination did not take some events (above). They are sent again from the last confirmed place"
    elif [[ -z $passing ]]; then refused contents "the destination objects to some events (above). They are sent again from the last confirmed place, for $PATIENCE seconds from the first time on"
    elif (( row > ROW )); then refused contents "the destination refuses request after request, so it is not single events: nothing is passed over"; fi
    dropped=0; last=$(date +%s)
  fi
  take || alive=0
  if [[ -n $small && -z $stopping ]]; then
    now=$(date +%s)
    if (( over && now - moved > STILL )); then refused contents "nothing behind the refused events has been delivered for $STILL seconds: nothing is passed over"; fi
    if [[ ! -e $REFUSED ]] && (( now - last > (${passing:-0} ? PATIENCE : CALM) )); then
      note "nothing has been refused for a while: back to requests of the usual size"
      kill -TERM "$vector" 2>/dev/null; while listen silence 60; do :; done; break
    fi
  fi
done
wait "$vector" 2>/dev/null
take
[[ -z $stopping ]] || exit 0
note "Vector ended"
exit 1
