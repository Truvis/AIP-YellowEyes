#!/usr/bin/env python3
"""outage_score.py <dir>: score the scenarios outage.sh produced.

For every scenario: did the sensor start, are the files complete, did the heartbeat keep its
rhythm (the pipeline never waited for syslog), is what syslog did not get accounted for, and
did delivery come back. Writes <dir>/outage-results.md; exit 1 on any failure.
"""
import datetime
import glob
import itertools
import json
import pathlib
import sys

base = pathlib.Path(sys.argv[1])
# The loss expected from each scenario:
#   none  every event has to arrive and the sensor has to count no loss
#   some  the fault has to have cost messages, and the sensor's count has to match what is missing
#   all   nothing arrives, and the count has to match
#   any   loss or not, but the count has to match
#   udp   see the comment at that branch
# The slack is for messages that had left the sensor and were in the receiver's hands when it
# went away. No sender can know about those.
# name: (what the receiver does, loss expected, slack in messages for what a dying receiver takes with it)
SCENARIOS = {
    "ok": ("receives everything", "none", 0),
    "stall": ("stops reading for 6 s; default queue", "none", 0),
    "stall-smallq": ("stops reading for 6 s; queue of 256 messages", "some", 0),
    "restart": ("socket gone for 3 s", "some", 600),
    "late": ("does not exist until 4 s after the sensor started", "some", 0),
    "tcp-stall": ("TCP, stops reading for 6 s; queue of 256", "any", 0),
    "tcp-restart": ("TCP, gone for 3 s", "some", 4096),
    "tcp-deaf": ("TCP port whose connects hang", "all", 0),
    "tcp-blackhole": ("TCP target that refuses", "all", 0),
    "udp-ok": ("UDP, receives everything", "none", 0),
    "udp-restart": ("UDP, port closed for 3 s", "udp", 0),
}
rows, fails = [], 0


# check records one row per scenario and check; fails counts the failures.
def check(name, what, ok, detail):
    global fails
    fails += not ok
    rows.append((name, what, "PASS" if ok else "FAIL", detail))


# ts reads the sensor's time stamps (ISO 8601 with Z).
def ts(s):
    return datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))


for name, (does, loss, slack) in SCENARIOS.items():
    d = base / name
    if not d.is_dir():
        continue
    # meta is what outage.sh noted: whether the start heartbeat appeared, and after how many
    # milliseconds. A sensor that waits for its syslog receiver fails here: the limit is 8 s.
    meta = dict(line.split("=", 1) for line in (d / "meta").read_text().split())
    started = meta.get("started") == "yes"
    check(name, "the sensor starts", started and int(meta.get("start_ms", 99999)) < 8000,
          f"started: {meta.get('started')}, {int(meta.get('start_ms', 0)) / 1000:.1f} s to the first heartbeat ({does})")
    if not started:
        err = (d / "sensor.err").read_text().strip().splitlines()
        check(name, "everything else", False, "not run: " + (err[0][:150] if err else "no message"))
        continue
    # The files: every event, the highest ReportId n, and the SensorDropped counts per reason.
    events = []
    for path in sorted(glob.glob(str(d / "events" / "events-*.json"))):
        with open(path, encoding="utf-8") as fh:
            events += [json.loads(line) for line in fh if line.strip()]
    ids = [e["ReportId"] for e in events]
    n = max(ids)
    dropped = {}
    for e in events:
        if e["ActionType"] == "SensorDropped":
            a = json.loads(e["AdditionalFields"])
            dropped[a["Reason"]] = dropped.get(a["Reason"], 0) + int(a.get("Count", 0))
    # Loss for the reason "output" is what this test provokes: a sink that could not deliver. Any
    # other reason means events were lost before the outputs, and a syslog fault must not do that.
    kernel_loss = {k: v for k, v in dropped.items() if k not in ("output",)}
    check(name, "files complete", sorted(ids) == list(range(1, n + 1)) and not kernel_loss,
          f"{len(ids)} events, ReportId 1 to {n}" + (f"; lost elsewhere: {kernel_loss}" if kernel_loss else "; nothing dropped before the output"))
    # The heartbeat is set to 1 s, and that is what the longest pause is, the one before the end included. 2 s or
    # more mean that one was left out: the daemon's one loop stood still while syslog did not answer, or ye-kern
    # did while it started or stopped. (The limit was 3 s once, and a stop that took 2 s went unnoticed.)
    beats = [ts(e["TimeGenerated"]) for e in events if e["ActionType"] == "SensorHeartbeat"]
    gap = max(((b - a).total_seconds() for a, b in itertools.pairwise(beats)), default=99.0)
    check(name, "heartbeat rhythm kept (1 s)", len(beats) >= 12 and gap < 2.0, f"{len(beats)} heartbeats, longest pause {gap:.1f} s")
    # lost: OutputErrors of the stop heartbeat, the sensor's count as of its last heartbeat. -1 if
    # there is no stop heartbeat, which fails the accounting check.
    stop = [json.loads(e["AdditionalFields"]) for e in events if e["ActionType"] == "SensorHeartbeat" and '"Reason":"stop"' in e["AdditionalFields"]]
    lost = int(stop[-1].get("OutputErrors", -1)) if stop else -1
    # got: the ReportIds that reached the receiver. The text from the first brace on is the event.
    got = set()
    raw = (d / "received.log").read_bytes().split(b"\n")
    for line in raw:
        i = line.find(b"{")
        if i < 0:
            continue
        try:
            got.add(json.loads(line[i:])["ReportId"])
        except (ValueError, KeyError, TypeError):
            pass                                  # a message cut off by a closing connection
    missing = n - len(got)
    # The sensor's last word on loss is the line it writes to stderr when it stops: the stop
    # heartbeat is written before the sinks are closed and cannot count the closing itself.
    final = 0
    for line in (d / "sensor.err").read_text().splitlines():
        if line.startswith("yelloweyed: stopped: ") and "syslog" in line:
            final = int(line.split()[2])
    # exact: the sensor's final count is not higher than what is really missing; what is missing
    # beyond it fits into the slack; and the last heartbeat's count is not higher than the final one.
    exact = final <= missing <= final + slack and lost <= final
    if loss == "none":
        ok = missing == 0 and final == 0
    elif loss == "all":
        ok = len(got) == 0 and exact
    elif loss == "some":
        ok = final > 0 and exact
    elif loss == "udp":
        # UDP tells the sender nothing about delivery. All that can be required is that the
        # outage did cost messages (the scenario worked) and that the sensor claimed no loss
        # that did not happen. How far its count falls short is the finding, not a failure.
        ok = missing > 0 and final <= missing and lost <= final
    else:
        ok = exact
    what = "syslog loss never overstated (UDP: the sender cannot know it)" if loss == "udp" else "syslog loss accounted for"
    check(name, what, ok and lost >= 0,
          f"{len(got)} of {n} received, {missing} missing; the sensor counted {final} lost at exit ({lost} by its last heartbeat)"
          + (f"; up to {slack} more can die with the receiver" if slack else ""))
    # Delivery came back: one of the last events in the files reached the receiver, so the output
    # recovered after the fault and did not stay down for the rest of the run.
    if loss != "all":
        check(name, "delivery came back", bool(got) and max(got) >= n - 3, f"newest ReportId received {max(got) if got else 0} of {n}")

# The report, and the same rows on stdout.
count = {s: sum(1 for r in rows if r[2] == s) for s in ("PASS", "FAIL")}
out = ["# Syslog outages", "", "What a misbehaving syslog receiver costs. The files must stay complete in every case.", "",
       f"**{len(rows)} checks: {count['PASS']} pass, {count['FAIL']} fail.**", "", "| Scenario | Check | Result | Detail |", "|---|---|---|---|"]
out += [f"| {a} | {b} | {c} | {dd.replace('|', '/')} |" for a, b, c, dd in rows]
(base / "outage-results.md").write_text("\n".join(out) + "\n")
for a, b, c, dd in rows:
    print(f"{c:4} {a}: {b}: {dd}")
print(f"\n{len(rows)} checks: {count['PASS']} pass, {count['FAIL']} fail")
sys.exit(1 if fails else 0)
