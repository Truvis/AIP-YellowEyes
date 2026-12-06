#!/usr/bin/env bash
# telemetry/receivers.sh: the sensor's syslog output through the receivers people run.
#
#   sudo ./telemetry/receivers.sh
#
# outage.sh shows what a misbehaving receiver costs, with a stand-in. This test asks the other
# question: does a real rsyslog or syslog-ng take the sensor's messages apart the way the
# sensor meant them, over each transport, and what arrives when the load is high?
# For every receiver installed (rsyslogd, syslog-ng) and every transport (unix socket, UDP,
# TCP) it starts the receiver with a configuration of its own (own socket, loopback ports, own
# files: the host's syslog service and its configuration are not touched), starts the sensor
# with --syslog pointing at it, runs a marked workload (200 programs, 11 with arguments that
# are awkward for a syslog pipeline, one with a 100,000-byte argument, one whose event is
# larger than a syslog message may be, then a burst of new files) and compares what the
# receiver wrote with the sensor's event file. The receiver
# also forwards with the configuration Azure Monitor Agent installs for it, to a listener that
# stands in for the agent's port. The agent itself is not part of this test.
# The header is the traditional one by default. The runs marked "RFC 5424" ask the sensor for
# the newer format (--syslog-format rfc5424): rsyslog reads it as it is installed, a syslog-ng
# network() source only with flags(syslog-protocol), and one run shows what that source makes
# of it without the flag. Another run sends messages longer than rsyslog takes by default
# (--syslog-max 16000). The rows of these two runs are information, not verdicts.
# receivers_score.py decides. Over UDP nobody is told what the receiver dropped, so that
# number is reported and not judged.
# LAB VM ONLY: root, python3, and rsyslogd and/or syslog-ng. Everything lives under
# $XC_BASE/receivers. BURST=20000 by default. KEEP=1 keeps the work files.
# No -e on purpose: a receiver that does not start, or a scorer that fails, becomes a FAIL row
# of the report, and the other runs still take place. umask 077 as in the other tests.
set -uo pipefail
umask 077
HERE=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=../lib/xcbase.sh
. "$HERE/../lib/xcbase.sh"
[[ $(id -u) -eq 0 ]] || xc_die "run as root on a lab VM"
xc_kit_check "$HERE/.."
xc_secure_base create
xc_warn_other_sensor
T=$(xc_fresh_dir "$XC_BASE/receivers")
KIT=$(cd "$HERE/../.." && pwd)
SENSOR_BIN=${SENSOR_BIN:-$KIT/sensor/bin/yelloweyed}
[[ -x $SENSOR_BIN ]] || xc_die "$SENSOR_BIN not found: run sensor/build.sh"
# BURST is the number of files the workload creates at its end, as fast as one process can.
# SPID is the sensor, RPID the receiver under test, LPID the listener that stands in for the
# agent's port.
BURST=${BURST:-20000}
SPID=""; RPID=""; LPID=""
log() { printf 'receivers: %s\n' "$*" >&2; }
# stop takes the NAME of one of the three variables: it ends that process if there is one,
# waits for it and empties the variable (printf -v), so that a second call does nothing.
stop() { [[ -n ${!1} ]] && { kill -TERM "${!1}" 2>/dev/null; wait "${!1}" 2>/dev/null; }; printf -v "$1" ''; }
cleanup() {
  stop SPID; stop RPID; stop LPID
  [[ -z ${KEEP:-} ]] && rm -rf "$T"/*/work "$T"/*/spool
  return 0
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
# free_port asks the kernel for a free loopback port by binding port 0, prints the number and
# lets go of it. Another program could take the port before the receiver binds it; on a lab VM
# that risk is accepted, and a receiver that then fails to start becomes a FAIL row.
free_port() { python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
# settled FILE...: wait until none of the files has grown for 3 seconds (at most 90)
settled() {
  local last="" now i quiet=0
  for i in $(seq 1 180); do
    now=$(stat -c %s "$@" 2>/dev/null | tr '\n' ' ')
    if [[ $now == "$last" ]]; then quiet=$((quiet + 1)); else quiet=0; fi
    [[ $quiet -ge 6 ]] && return 0
    last=$now; sleep 0.5
  done
  return 1
}

# start_rsyslog writes a configuration into the scenario's directory and starts rsyslogd in
# the foreground (-n) with it. First part, the test's own: the three inputs (a socket of its
# own in place of the system's, UDP and TCP on loopback) and a file in which every message is
# one JSON object with the properties rsyslog parsed out of the header, so that the scorer
# sees how the header was taken apart and not only that the text arrived. Second part: the
# forwarding rule Azure Monitor Agent installs, pointed at the stand-in listener.
# (The configuration is a here document; its text is what rsyslogd reads.)
start_rsyslog() {  # the directory; UPORT TPORT APORT are set
  local D=$1
  cat > "$D/rsyslog.conf" <<CONF
global(workDirectory="$D/spool")
module(load="imuxsock" SysSock.Use="off")
input(type="imuxsock" Socket="$D/devlog")
module(load="imudp")
input(type="imudp" address="127.0.0.1" port="$UPORT")
module(load="imtcp")
input(type="imtcp" address="127.0.0.1" port="$TPORT")
template(name="yeparsed" type="list" option.jsonf="on") {
  property(outname="pri" name="pri" format="jsonf")
  property(outname="facility" name="syslogfacility-text" format="jsonf")
  property(outname="severity" name="syslogseverity-text" format="jsonf")
  property(outname="hostname" name="hostname" format="jsonf")
  property(outname="tag" name="syslogtag" format="jsonf")
  property(outname="app" name="app-name" format="jsonf")
  property(outname="procid" name="procid" format="jsonf")
  property(outname="msg" name="msg" format="jsonf")
}
action(type="omfile" file="$D/parsed.log" template="yeparsed")
# From here: /etc/rsyslog.d/10-azuremonitoragent-omfwd.conf as Azure Monitor Agent installs it
# (https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-syslog), with the
# stand-in listener's port in place of 28330.
template(name="AMA_RSYSLOG_TraditionalForwardFormat" type="string" string="<%PRI%>%TIMESTAMP% %HOSTNAME% %syslogtag%%msg:::sp-if-no-1st-sp%%msg%")
*.* action(type="omfwd"
template="AMA_RSYSLOG_TraditionalForwardFormat"
queue.type="LinkedList"
queue.filename="omfwd-azuremonitoragent"
queue.maxFileSize="32m"
queue.maxDiskSpace="1g"
action.resumeRetryCount="-1"
action.resumeInterval="5"
action.reportSuspension="on"
action.reportSuspensionContinuation="on"
queue.size="25000"
queue.workerThreads="100"
queue.dequeueBatchSize="2048"
queue.saveonshutdown="on"
target="127.0.0.1" Port="$APORT" Protocol="tcp")
CONF
  # -i: a pid file of its own, so that the host's rsyslogd, if there is one, is not in the way.
  rsyslogd -n -f "$D/rsyslog.conf" -i "$D/rsyslog.pid" > "$D/receiver.err" 2>&1 & RPID=$!
}

# start_syslog_ng does the same for syslog-ng. The @version line is taken from the installed
# binary, so that the configuration is read by the rules of that version on every
# distribution. The file it writes has seven tab-separated fields per message, which
# receivers_score.py splits again.
# NG_FLAGS, when set by the caller, adds flags(syslog-protocol) to the two network sources.
start_syslog_ng() {
  local D=$1 v
  v=$(syslog-ng --version 2>/dev/null | sed -n 's/^Config version: *//p' | head -n 1)
  cat > "$D/syslog-ng.conf" <<CONF
@version: ${v:-4.0}
options { keep-hostname(yes); stats(freq(0)); };
source s_src {
  unix-dgram("$D/devlog");
  network(ip("127.0.0.1") port($UPORT) transport("udp") ${NG_FLAGS:-});
  network(ip("127.0.0.1") port($TPORT) transport("tcp") ${NG_FLAGS:-});
};
destination d_parsed { file("$D/parsed.log" template("\$PRI\t\$FACILITY\t\$LEVEL\t\$HOST\t\$PROGRAM\t\$PID\t\$MESSAGE\n")); };
log { source(s_src); destination(d_parsed); };
# From here: /etc/syslog-ng/conf.d/azuremonitoragent-tcp.conf as Azure Monitor Agent installs it
# (https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-syslog), with the
# stand-in listener's port in place of 28330.
destination d_azure_mdsd {
	network("127.0.0.1"
	port($APORT)
	log-fifo-size(25000));
};
log {
	source(s_src);
	destination(d_azure_mdsd);
	flags(flow-control);
};
CONF
  # -F: stay in the foreground. --no-caps: run without syslog-ng's own capability handling.
  # Persist file, pid file and control socket are the test's own, so a syslog-ng service of the
  # host and this instance do not touch each other's state.
  syslog-ng -F --no-caps -f "$D/syslog-ng.conf" -R "$D/spool/persist" -p "$D/syslog-ng.pid" -c "$D/spool/ctl" > "$D/receiver.err" 2>&1 & RPID=$!
}

# scenario <receiver> <transport> <label> <format> <what the rows call it> [--expect-cut|--expect-other] [sensor arguments...]
# One run: listener, receiver, sensor, workload, then everything is stopped in the order the
# messages flow, and receivers_score.py appends its rows to rows.md. label names the run's
# directory; format tells the scorer how the receiver wrote its file (jsonf or tsv).
scenario() {
  local recv=$1 kind=$2 label=$3 fmt=$4 called=$5; shift 5
  # An optional --expect-cut or --expect-other is passed on to the scorer; what is left after it
  # are options for the sensor.
  local cut=""; [[ ${1:-} == --expect-* ]] && { cut=$1; shift; }
  local D=$T/$label target i
  mkdir -p "$D/work" "$D/spool"
  log "$label"
  # The listener comes first, because its port goes into the receiver's configuration.
  python3 -I "$HERE/recv_lines.py" "$D/aport" "$D/forwarded.log" & LPID=$!
  for i in $(seq 1 50); do [[ -s $D/aport ]] && break; sleep 0.1; done
  APORT=$(cat "$D/aport"); UPORT=$(free_port); TPORT=$(free_port)
  # start_rsyslog or start_syslog_ng (a function name cannot have the hyphen of "syslog-ng").
  # The loop after it waits up to 10 s until the receiver has its socket and accepts on TCP.
  "start_${recv//-/_}" "$D"
  for i in $(seq 1 100); do
    [[ -S $D/devlog ]] && python3 -I -c 'import socket, sys; socket.create_connection(("127.0.0.1", int(sys.argv[1])), 1).close()' "$TPORT" 2>/dev/null && break
    kill -0 "$RPID" 2>/dev/null || break
    sleep 0.1
  done
  # A receiver that did not come up with the test's configuration is a failure of its own, with
  # the last lines it printed as the detail.
  if ! kill -0 "$RPID" 2>/dev/null || [[ ! -S $D/devlog ]]; then
    echo "| $recv, $kind: the receiver starts with the test's configuration | FAIL | $(tail -n 2 "$D/receiver.err" | tr '\n' ' ' | cut -c1-200) |" >> "$T/rows.md"
    stop RPID; stop LPID; return
  fi
  case $kind in
    unixgram) target="unixgram:$D/devlog" ;;
    udp) target="udp:127.0.0.1:$UPORT" ;;
    tcp) target="tcp:127.0.0.1:$TPORT" ;;
  esac
  # --rate 0: no rate limit, so that the burst reaches the receiver in full. The question here
  # is what the receiver does under load, not what the sensor holds back. The loop waits for the
  # first heartbeat (ActionType is a column of its own, so this pattern needs no backslashes).
  "$SENSOR_BIN" --out-dir "$D/events" --heartbeat 1s --rate 0 --syslog "$target" "$@" 2> "$D/sensor.err" & SPID=$!
  for i in $(seq 1 150); do grep -qs '"ActionType":"SensorHeartbeat"' "$D"/events/events-*.json && break; sleep 0.1; done
  # pid is kept for the scorer: the process id in every syslog header has to be the daemon's.
  # t0 to t4 time the phases; the log line below prints them, which helps to tell a slow
  # receiver from a stuck one.
  local pid=$SPID t0=$SECONDS
  python3 -I "$HERE/recv_load.py" "$D/work" "$BURST" 2> "$D/load.err"
  local t1=$SECONDS
  # the sensor has written the workload once its last program is in the file (heartbeats keep the file growing)
  for i in $(seq 1 300); do grep -qs ' ye-recv-done"' "$D"/events/events-*.json && break; sleep 0.2; done
  sleep 1
  local t2=$SECONDS
  # The order matters. The sensor stops first and hands its queue to the receiver while it
  # does. Then the receiver gets time until its two outputs have stopped growing. Only then is
  # it stopped, and the listener last, so that nothing is cut off on the way.
  stop SPID
  local t3=$SECONDS
  settled "$D/parsed.log" "$D/forwarded.log" || log "$label: the receiver was still writing after 90 s"
  local t4=$SECONDS
  stop RPID; sleep 0.5; stop LPID
  log "$label: workload $((t1 - t0)) s, sensor quiet after $((t2 - t1)) s, sensor stopped in $((t3 - t2)) s, receiver quiet after $((t4 - t3)) s, receiver stopped in $((SECONDS - t4)) s"
  # The scorer prints table rows. Its exit code is not used: a FAIL row is the result. If it
  # wrote anything to stderr (a traceback), that becomes a FAIL row too.
  python3 -I "$HERE/receivers_score.py" --name "$recv" --transport "$called" --events "$D/events" --parsed "$D/parsed.log" --format "$fmt" \
    --forwarded "$D/forwarded.log" --pid "$pid" --burst "$BURST" $cut >> "$T/rows.md" 2> "$D/score.err" || true
  [[ -s $D/score.err ]] && echo "| $recv, $kind: the scorer ran | FAIL | $(tail -n 1 "$D/score.err" | cut -c1-200) |" >> "$T/rows.md"
}

# The runs. For each receiver that is installed: the three transports with the traditional
# header, then the special cases named in the header of this file. RAN collects the receivers'
# names and versions for the report.
: > "$T/rows.md"
RAN=""
if command -v rsyslogd >/dev/null; then
  RAN+="rsyslogd $(rsyslogd -v 2>/dev/null | sed -n '1s/^rsyslogd *\([0-9.]*\).*/\1/p'); "
  for k in unixgram udp tcp; do scenario rsyslog "$k" "rsyslog-$k" jsonf "$k"; done
  for k in udp tcp; do scenario rsyslog "$k" "rsyslog-$k-5424" jsonf "$k, RFC 5424" --syslog-format rfc5424; done
  scenario rsyslog unixgram rsyslog-long jsonf "unixgram, messages of up to 16,000 bytes" --expect-cut --syslog-max 16000
fi
if command -v syslog-ng >/dev/null; then
  RAN+="syslog-ng $(syslog-ng --version 2>/dev/null | sed -n '1s/^syslog-ng [0-9]* (\([0-9.]*\)).*/\1/p'); "
  for k in unixgram udp tcp; do scenario syslog-ng "$k" "syslog-ng-$k" tsv "$k"; done
  for k in udp tcp; do NG_FLAGS='flags(syslog-protocol)' scenario syslog-ng "$k" "syslog-ng-$k-5424" tsv "$k, RFC 5424, the source with flags(syslog-protocol)" --syslog-format rfc5424; done
  scenario syslog-ng tcp syslog-ng-tcp-5424-plain tsv "tcp, RFC 5424, the source as installed" --expect-other --syslog-format rfc5424
fi
[[ -n $RAN ]] || xc_die "neither rsyslogd nor syslog-ng is installed: nothing to test (apt install rsyslog, or syslog-ng-core)"

# The report: the rows of all runs under one heading. The exit code is that of the last
# command: 0 only if no row says FAIL.
P=$(grep -c '| PASS |' "$T/rows.md"); F=$(grep -c '| FAIL |' "$T/rows.md"); I=$(grep -c '| INFO |' "$T/rows.md")
{
  echo "# The sensor's syslog output through real receivers"
  echo
  echo "Receivers: ${RAN%; }. Sensor: $("$SENSOR_BIN" --version 2>/dev/null). Kernel $(uname -r). Burst: $BURST new files. $(date -u +%Y-%m-%dT%H:%MZ)."
  echo "Each receiver ran with a configuration of its own; the forwarding part is the one Azure Monitor Agent installs, pointed at a listener. The agent was not part of the test."
  echo
  echo "| Check | Result | Detail |"
  echo "|---|---|---|"
  cat "$T/rows.md"
  echo
  echo "$((P + F)) checks: $P pass, $F fail; $I rows of information"
} | tee "$T/receivers.md"
[[ $F -eq 0 ]]
