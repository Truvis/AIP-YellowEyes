#!/usr/bin/env python3
"""health_score.py <dir> <sentinel/tools> [--no-report]: score the situations health.sh produced.

Every health query in sentinel/queries is run, as its Python model (query_model.py), over
the real output of the sensor in situations whose outcome is known. Each query gets cases
that must report (positive), cases that must stay quiet (negative), variations that try to
confuse it, and controls that show a check can fail. Cases a query cannot see by design are
listed as BLIND, not passed over.

Times are scaled where it matters: a run here lasts seconds, so the gap query's slack is
tested at 200 ms where the query in the workspace uses 2 minutes.
"""
import copy
import datetime
import itertools
import json
import pathlib
import random
import sys

# The two arguments: the directory health.sh filled, and the directory with query_model.py,
# which is put on the import path. Everything below runs from top to bottom: this file is a
# list of cases, not a library. A case that raises (a situation that is missing or empty) ends
# the script with a traceback, and health.sh passes the exit code on as a failure.
base = pathlib.Path(sys.argv[1])
sys.path.insert(0, sys.argv[2])
import query_model as q

# Durations for the time arithmetic. rows collects one tuple per check; fails counts the rows
# that say FAIL.
SEC = datetime.timedelta(seconds=1)
MIN = datetime.timedelta(minutes=1)
rows, fails = [], 0


# check records one row. The kinds:
#   positive   the query must report the situation
#   negative   the query must stay quiet
#   variation  a twist that must not change the answer
#   control    shows that a check can fail, or what would happen without a safeguard
#   blind      the query cannot see this by design: the row says BLIND, so the limit is on record
#   info       a number worth knowing; never a failure
def check(query, case, kind, ok, detail):
    """kind: positive, negative, variation, control, blind or info"""
    global fails
    status = "PASS" if ok else "FAIL"
    if kind == "blind":
        status = "BLIND" if ok else "FAIL"
    elif kind == "info":
        status = "INFO"
    fails += status == "FAIL"
    rows.append((query, case, kind, status, detail))


# ev loads the events of a situation with the model's own loader, which gives every event two
# clocks: "_t" is TimeGenerated, the sensor's clock, and "_arrived" stands for
# ingestion_time(), the service's clock. sub is "snapshot" for the copy that was taken while
# the sensor was running.
def ev(name, sub="events"):
    return q.load_events(str(base / name / sub / "events-*.json"))


# end_of is the time of the newest event: the moment the situation ended. The cases put "now",
# the moment the query runs, a chosen time after it.
def end_of(events):
    return max(e["_t"] for e in events)


# have tells whether health.sh produced a situation. Some depend on the host: a Go toolchain
# for build, permission to create a PID namespace for pidns.
def have(name):
    return (base / name / "events").is_dir()


# without returns the events minus those with the given ReportIds (of one session, if boot is
# given). This is how a case loses events.
def without(events, ids, boot=None):
    return [e for e in events if not (e["ReportId"] in ids and (boot is None or e["SensorBootId"] == boot))]


# reasons is the sorted set of Reason values in a list of result rows.
def reasons(rws):
    return sorted({r["Reason"] for r in rws})


# ---- reportid-gaps.kql and reportid-gaps-locate.kql ----------------------------------------
# The gap queries count, per session, the ReportIds that are missing between the lowest and
# the highest one seen. Every case starts from the benign run, which is complete, and takes
# events out or adds copies. The random generator has a fixed seed, so the same events are
# taken out every time the scorer runs on the same data. now is 16 minutes after the last
# event: the query leaves the newest 15 minutes alone (events may still be on their way), so
# the run has to be older than that to be judged.
rng = random.Random(4)
B = ev("benign")
ids = sorted(e["ReportId"] for e in B)
boot = B[0]["SensorBootId"]
dev = B[0]["DeviceName"]
now = end_of(B) + 16 * MIN
G = "reportid-gaps"

r = q.reportid_gaps(B, now)
check(G, "intact session", "negative", r == [] and ids == list(range(1, len(ids) + 1)), f"{len(ids)} events, ids 1 to {ids[-1]}: {len(r)} row(s)")

# Scattered single holes. ids[1:-1]: never the first or the last id. A session that lost its
# beginning or its end has no hole between two ids (the blind case at the end of this section).
drop = set(rng.sample(ids[1:-1], 37))
r = q.reportid_gaps(without(B, drop), now)
check(G, "37 scattered events removed", "positive", len(r) == 1 and r[0]["MissingEvents"] == 37, f"reported {r[0]['MissingEvents'] if r else 0}")

# One run of consecutive ids, up to 200 of them, a third of the way in. The locate query has
# to name exactly its first and its last id.
k = min(200, len(ids) // 5)
s0 = ids[len(ids) // 3]
block = set(range(s0, s0 + k))
r = q.reportid_gaps(without(B, block), now)
check(G, f"{k} consecutive events removed", "positive", len(r) == 1 and r[0]["MissingEvents"] == k, f"reported {r[0]['MissingEvents'] if r else 0}")
loc = q.reportid_gaps_locate(without(B, block), now, dev, boot)
check("reportid-gaps-locate", "the removed block is located", "positive",
      len(loc) == 1 and loc[0]["MissingFrom"] == s0 and loc[0]["MissingTo"] == s0 + k - 1 and loc[0]["MissingEvents"] == k,
      f"{[(x['MissingFrom'], x['MissingTo']) for x in loc]}, removed {s0} to {s0 + k - 1}")
loc = q.reportid_gaps_locate(B, now, dev, boot)
check("reportid-gaps-locate", "intact session", "negative", loc == [], f"{len(loc)} run(s)")

# The same event delivered twice is not a hole, and must not cancel a hole out either: the
# query counts distinct ids and shows the duplicates in a column of their own.
dups = [copy.copy(e) for e in rng.sample(B, 50)]
r = q.reportid_gaps(B + dups, now)
check(G, "50 events delivered twice", "negative", r == [], f"{len(r)} row(s): a duplicate is not a hole")

drop10 = set(rng.sample(ids[1:-1], 10))
dup10 = [copy.copy(e) for e in rng.sample([e for e in B if e["ReportId"] not in drop10], 10)]
r = q.reportid_gaps(without(B, drop10) + dup10, now)
check(G, "10 removed and 10 others delivered twice", "variation", len(r) == 1 and r[0]["MissingEvents"] == 10 and r[0]["DuplicateRows"] == 10,
      f"MissingEvents {r[0]['MissingEvents'] if r else 0}, DuplicateRows {r[0]['DuplicateRows'] if r else 0}: duplicates do not hide holes")

# A second session of the same host, from the flood run, with holes only in that one. The row
# has to name that session: ReportId starts again at 1 every time the sensor starts.
F = ev("flood")
fboot = F[0]["SensorBootId"]
fids = sorted(e["ReportId"] for e in F)
fdrop = set(rng.sample(fids[1:-1], 12))
both = B + without(F, fdrop, fboot)
r = q.reportid_gaps(both, end_of(both) + 16 * MIN)
check(G, "two sessions of one host, holes in one", "variation", len(r) == 1 and r[0]["SensorBootId"] == fboot and r[0]["MissingEvents"] == 12,
      f"{[(x['SensorBootId'][:8], x['MissingEvents']) for x in r]}: ReportId restarts with each session and is compared per session")

# A query window that begins in the middle of the session. Events before the window are not
# looked at, so the holes there are not reported, and the lowest id inside the window is where
# counting starts. The slack (2 minutes in the query) is scaled down to this short run.
times = sorted(e["_t"] for e in B)
t_mid = times[len(times) // 2]
margin = (times[-1] - times[0]) / 10          # the run is short: scale the slack to it
early = [e["ReportId"] for e in B if e["_t"] < t_mid - margin and e["ReportId"] != ids[0]]
late = [e["ReportId"] for e in B if e["_t"] > t_mid + margin and e["ReportId"] != ids[-1]]
if len(early) >= 5 and len(late) >= 7:
    de, dl = set(rng.sample(early, 5)), set(rng.sample(late, 7))
    kw = {"start": now - t_mid, "slack": margin / 5}
    r0 = q.reportid_gaps(B, now, **kw)
    r1 = q.reportid_gaps(without(B, de | dl), now, **kw)
    check(G, "window starts in the middle of a session", "variation", r0 == [] and len(r1) == 1 and r1[0]["MissingEvents"] == 7,
          f"intact: {len(r0)} row(s); 5 holes before the window and 7 inside: reported {r1[0]['MissingEvents'] if r1 else 0} (slack {margin.total_seconds() * 200:.0f} ms)")
else:
    check(G, "window starts in the middle of a session", "info", True, "the run was too short to cut in two")

# The 37 holes again, with "now" only 5 minutes after the run: everything is inside the newest
# 15 minutes, which the query does not judge yet.
r5 = q.reportid_gaps(without(B, drop), end_of(B) + 5 * MIN)
check(G, "holes in the newest 15 minutes", "negative", r5 == [], f"{len(r5)} row(s) 5 minutes after the last event (late arrivals are not reported); 37 once the window covers them")

# ReportId order and TimeGenerated order can differ (a heartbeat is stamped when written, a
# kernel event when it happened). Put the end of the window between such a pair.
order = sorted(B, key=lambda e: e["ReportId"])
pair = next(((a, b) for a, b in itertools.pairwise(order) if a["_t"] > b["_t"]), None)
src = "found in the run"
E = B
if pair is None:  # none in this run: make one by swapping the times of two neighbours
    E = [copy.copy(e) for e in order]
    i = next(i for i in range(len(E) // 2, len(E) - 1) if E[i]["_t"] < E[i + 1]["_t"])
    E[i]["_t"], E[i + 1]["_t"] = E[i + 1]["_t"], E[i]["_t"]
    pair, src = (E[i], E[i + 1]), "made by swapping the times of two neighbours"
a, b = pair
hi = b["_t"] + (a["_t"] - b["_t"]) / 2
# robust is the query as it is, naive the same with the slack set to zero. The control row
# shows the false report that the slack is there to prevent.
robust = q.reportid_gaps(E, hi + 15 * MIN)
naive = q.reportid_gaps(E, hi + 15 * MIN, slack=0 * SEC)
check(G, "window ends between two events written out of time order", "variation", robust == [],
      f"ids {a['ReportId']} and {b['ReportId']} ({src}), {(a['_t'] - b['_t']).total_seconds() * 1000:.3f} ms apart: {len(robust)} row(s)")
check(G, "the same without the slack", "control", len(naive) == 1 and naive[0]["MissingEvents"] >= 1,
      f"reports {naive[0]['MissingEvents'] if naive else 0} missing that are not: the slack in the query is needed")

# The last 100 events removed: the highest id that arrived is then simply lower, and nothing
# is missing below it. That is a limit of the query, and the row records it as BLIND.
tail = set(ids[-100:])
r = q.reportid_gaps(without(B, tail), now)
check(G, "the last 100 events of a session lost", "blind", r == [], "no hole to see: a lost tail is only visible as silence (sensor-silence) or when later events arrive")

# The first 20 events removed. The heartbeats that are left say how long the sensor has been
# running, so the query knows that the session began inside the window, with id 1.
r = q.reportid_gaps(without(B, set(ids[:20])), now)
check(G, "the first 20 events of a session lost", "positive", len(r) == 1 and r[0]["MissingEvents"] == 20 and r[0]["FirstId"] == 1,
      f"reported {r[0]['MissingEvents'] if r else 0}: the time the sensor has been running gives the beginning away")
loc = q.reportid_gaps_locate(without(B, set(ids[:20])), now, dev, boot)
check("reportid-gaps-locate", "the lost beginning is located", "positive",
      len(loc) == 1 and (loc[0]["MissingFrom"], loc[0]["MissingTo"], loc[0]["LastEventBefore"]) == (1, 20, None), f"{[(x['MissingFrom'], x['MissingTo']) for x in loc]}")
# Two ways the running time misleads. A host that was suspended for 26 hours: that time is not in
# it, so the session seems to begin inside the window, and its real first events lie before. A
# host that set its clock after the sensor had started: the first events carry a time in the future.
half = ids[len(ids) // 2]
for shift, what in ((-26 * 60 * MIN, "the host was suspended for 26 hours in the middle of the session"), (5 * 60 * MIN, "the host's clock was 5 hours ahead until the middle of the session")):
    e = [copy.copy(x) for x in B]
    for x in e:
        if x["ReportId"] <= half:
            x["_t"] += shift
    r = q.reportid_gaps(e, now)
    check(G, what, "negative", r == [], f"{len(r)} row(s): a heartbeat outside of the window shows that the session is older than it says")

# ---- sensor-silence.kql --------------------------------------------------------------------
# The silence query reports every host whose newest heartbeat arrived more than 15 minutes
# ago, with the reason that heartbeat gives. Each ending health.sh produced has to come out
# with its own: an orderly stop says "stop"; a daemon killed with SIGKILL leaves an ordinary
# heartbeat ("interval", or "start") as its last word; a killed loader is told as "kern_exit".
S = "sensor-silence"
for name, want, what in (("term", ("stop",), "stopped with SIGTERM"), ("killd", ("interval", "start"), "daemon killed with SIGKILL"),
                         ("killk", ("kern_exit",), "ye-kern killed with SIGKILL")):
    e = ev(name)
    r = q.sensor_silence(e, end_of(e) + 16 * MIN)
    check(S, what, "positive", len(r) == 1 and r[0]["LastReason"] in want, f"LastReason {r[0]['LastReason'] if r else 'no row'} (expected {' or '.join(want)})")
# A sensor that refused to start still wrote one heartbeat before it exited. It has to carry
# the loader's exit code, 12, and the loader's message, which names --strict.
if have("cannot"):
    e = ev("cannot")
    r = q.sensor_silence(e, end_of(e) + 16 * MIN)
    code = int((base / "cannot" / "exit.txt").read_text().strip())
    row = r[0] if len(r) == 1 else {}
    check(S, "a sensor that could not start (--strict, a program missing)", "positive",
          code == 12 and row.get("LastReason") == "kern_exit" and row.get("KernExitCode") == 12 and "--strict" in row.get("KernError", ""),
          f"exit code {code}; LastReason {row.get('LastReason')}, KernExitCode {row.get('KernExitCode')}, KernError '{row.get('KernError', '')[:80]}'")
# An orderly stop must not look like a loader failure: no exit code, no error text.
e = ev("term")
r = q.sensor_silence(e, end_of(e) + 16 * MIN)
check(S, "an orderly stop carries no loader error", "negative", len(r) == 1 and r[0]["KernExitCode"] is None and r[0]["KernError"] == "",
      f"KernExitCode {r[0]['KernExitCode'] if r else '-'}, KernError '{r[0]['KernError'] if r else '-'}'")
# The snapshot of a sensor that was alive: no row 5 seconds and 14 minutes after its last
# event, and one row after 16 minutes. The last is the control: the threshold decides, not the
# data.
e = ev("running", "snapshot")
t = end_of(e)
near, mid, far = (q.sensor_silence(e, t + d) for d in (5 * SEC, 14 * MIN, 16 * MIN))
check(S, "sensor running", "negative", near == [] and mid == [], f"{len(near)} row(s) 5 s after its last event, {len(mid)} after 14 minutes")
check(S, "the same sensor 16 minutes after its last heartbeat", "control", len(far) == 1 and far[0]["LastReason"] in ("interval", "start"),
      f"{len(far)} row(s), LastReason {far[0]['LastReason'] if far else '-'}")
# The host clock is set 20 hours ahead, and then the sensor is killed: its last heartbeats carry
# a time in the future. The events still arrive when they arrive.
# The case moves "_t", the sensor's own time stamps, for the last 40 % of the events and
# leaves "_arrived" as it was: a wrong clock on the host does not change when its data reaches
# the workspace.
e = [copy.copy(x) for x in ev("killd")]
real_end = end_of(e)
cut = sorted(x["ReportId"] for x in e)[len(e) * 6 // 10]
for x in e:
    if x["ReportId"] >= cut:
        x["_t"] += 20 * 60 * MIN
r = q.sensor_silence(e, real_end + 16 * MIN)
old_logic = q.sensor_silence(e, real_end + 16 * MIN, clock="sensor")
check(S, "host clock set 20 hours ahead, then the daemon killed", "variation", len(r) == 1 and r[0]["LastReason"] in ("interval", "start"),
      f"{len(r)} row(s) 16 minutes after the kill: silence is decided on arrival time")
check(S, "the same decided on the sensor's clock", "control", old_logic == [],
      f"{len(old_logic)} row(s): the host would look alive for 20 hours, which is why the query uses ingestion_time()")
# Two sessions of one host, the first ended by a stop heartbeat. The newest heartbeat belongs
# to the second session, which is alive, so there is nothing to report.
e = ev("restart", "snapshot")
sessions = {x["SensorBootId"] for x in e}
r = q.sensor_silence(e, end_of(e) + 5 * SEC)
stops = sum(1 for x in e if x["ActionType"] == "SensorHeartbeat" and q.af(x).get("Reason") == "stop")
check(S, "stopped and started again", "negative", r == [] and len(sessions) == 2 and stops == 1,
      f"{len(sessions)} sessions, {stops} stop heartbeat, {len(r)} row(s): the newest heartbeat counts, whichever session wrote it")

# ---- sensor-integrity.kql ------------------------------------------------------------------
# The integrity query selects the SensorDropped reasons that mean somebody interfered with
# what the sensor sees or sends: object_mismatch (Low), syscall_skipped (Medium), unaccounted
# and selfcheck_failed (High). Its window is one hour; "now" is one minute after each run.
INT = "sensor-integrity"


# integrity returns a situation's events and the query's rows for them.
def integrity(name):
    e = ev(name)
    return e, q.sensor_integrity(e, end_of(e) + MIN)


# The negatives: ordinary work, a flood that only meets the rate limit, an idle sensor and a
# multi-threaded build. None of that is interference, so none of it may give a row.
quiet = ["benign", "flood", "term"] + (["build"] if have("build") else [])
for name in quiet:
    e, r = integrity(name)
    what = {"benign": "ordinary admin, backup and build activity", "flood": "one process floods file events",
            "term": "idle sensor", "build": "go build, cold cache (multi-threaded file creation)"}[name]
    n = sum(1 for x in e if x["ActionType"] in ("FileCreated", "ProcessCreated"))
    check(INT, what, "negative", r == [], f"{len(r)} row(s) over {len(e)} events ({n} file creations and process starts)" + (f": {reasons(r)}" if r else ""))

# The descriptor swap is reported by the default sensor: when the syscall returned, the
# descriptor held another object than the one the syscall had made. The faked syscalls are
# not reported by it: it sees a syscall return success and writes the event. All it knows is
# that the process runs under a seccomp filter, and it marks the events so (SyscallFiltered).
# That is the BLIND row; --verify-entry closes it, in the next case.
e, r = integrity("acts")
mm = [x for x in r if x["Reason"] == "object_mismatch"]
flagged = sum(1 for x in e if q.af(x).get("SyscallFiltered") is True)
check(INT, "descriptor swapped by a second thread", "positive",
      len(mm) >= 1 and all(x["InitiatingProcessFileName"] == "ye-acts" and x["Severity"] == "Low" for x in mm),
      f"{sum(x['Total'] for x in mm)} object_mismatch report(s) in {len(mm)} row(s), process {sorted({x['InitiatingProcessFileName'] for x in mm})}")
check(INT, "seccomp-faked syscalls, default sensor", "blind", not any(x["Reason"] == "syscall_skipped" for x in r) and flagged >= 1,
      f"no row: without --verify-entry the forged events are written, {flagged} of them marked SyscallFiltered")
# With --verify-entry the sensor also sees the entry of every syscall. A result that has no
# entry was made up by the filter: it is reported as syscall_skipped, with the process, and no
# event is written for it.
e, r = integrity("verify")
sk = [x for x in r if x["Reason"] == "syscall_skipped"]
check(INT, "seccomp-faked syscalls, --verify-entry", "positive",
      len(sk) >= 1 and all(x["InitiatingProcessFileName"] == "ye-acts" and x["Severity"] == "Medium" for x in sk),
      f"{sum(x['Total'] for x in sk)} syscall_skipped report(s) about {sorted({a for x in sk for a in x['About']})}, process {sorted({x['InitiatingProcessFileName'] for x in sk})}")
# maptamper printed how many records it took out of the ring ("took N records out of ...").
# The sensor's unaccounted report has to give the same number: records its kernel programs
# submitted that never came out of the ring on its side. selfcheck_failed may appear next to
# it, if the thief took a self-check's events as well.
e, r = integrity("theft")
took = 0
for word in (base / "theft" / "steal.txt").read_text().split("took ")[1:]:
    took += int(word.split()[0])
un = [x for x in r if x["Reason"] == "unaccounted"]
check(INT, "another process reads the ring buffer", "positive",
      took > 0 and len(un) == 1 and un[0]["Total"] == took and un[0]["Severity"] == "High" and set(reasons(r)) <= {"unaccounted", "selfcheck_failed"},
      f"the reader took {took} records; reported unaccounted: {un[0]['Total'] if un else 0}; reasons {reasons(r)}")
# The host clock is set 30 hours back before the ring is read: the reports carry an old time.
# Only the SensorDropped events get the old time, in "_t"; "_arrived" stays. A query with its
# one-hour window on TimeGenerated would never see them, which is what the control row shows.
e = [copy.copy(x) for x in ev("theft")]
real_end = end_of(e)
for x in e:
    if x["ActionType"] == "SensorDropped":
        x["_t"] -= 30 * 60 * MIN
r = q.sensor_integrity(e, real_end + MIN)
old_logic = q.sensor_integrity(e, real_end + MIN, clock="sensor")
check(INT, "host clock set 30 hours back, then the ring read", "variation", any(x["Reason"] == "unaccounted" and x["Total"] == took for x in r),
      f"reasons {reasons(r)}: the window is on arrival time")
check(INT, "the same windowed on the sensor's clock", "control", old_logic == [],
      f"{len(old_logic)} row(s): a one-hour window on TimeGenerated never sees them, which is why the query uses ingestion_time()")
# Under the rate limit of the selfcheck situation the sensor's test events do not come back,
# and it has to say so itself: one selfcheck_failed row, severity High.
e, r = integrity("selfcheck")
sc = [x for x in r if x["Reason"] == "selfcheck_failed"]
check(INT, "the sensor's own test events are held back", "positive", len(sc) == 1 and sc[0]["Severity"] == "High" and sc[0]["Total"] >= 1,
      f"{sc[0]['Total'] if sc else 0} failed self-check(s) reported; reasons {reasons(r)}")

# ---- sensor-loss.kql and sensor-rate-limited.kql -------------------------------------------
# The loss query sums the events lost for want of capacity, per session and reason. Nothing of
# the quiet situations may appear in it; the flood must, with books that balance.
L = "sensor-loss"
for name in ("benign", "acts", "term"):
    e = ev(name)
    r = q.sensor_loss(e, end_of(e) + MIN)
    check(L, {"benign": "ordinary activity", "acts": "descriptor swap and faked syscalls", "term": "idle sensor"}[name], "negative", r == [],
          f"{len(r)} row(s)" + (f": {[(x['Reason'], x['Lost']) for x in r]}" if r else ""))
# The flooding process printed what it did (load.jsonl). What the sensor wrote for that
# process plus what the loss query reports as rate limited has to be exactly that number, and
# the RateLimited counter of the heartbeat has to agree with the query.
e = ev("flood")
r = q.sensor_loss(e, end_of(e) + MIN)
did = json.loads((base / "flood" / "load.jsonl").read_text().splitlines()[0])
written = sum(1 for x in e if x.get("InitiatingProcessId") == did["pid"] and x["ActionType"] in ("FileCreated", "FileDeleted"))
h = q.sensor_health(e, end_of(e) + MIN)
lost = r[0]["Lost"] if r else 0
check(L, "one process floods file events", "positive",
      len(r) == 1 and r[0]["Reason"] == "rate_limit" and written + lost == did["created"] + did["deleted"] and h[0]["RateLimited"] == lost,
      f"{written} written + {lost} reported lost = {written + lost}; the process did {did['created'] + did['deleted']}; heartbeat counter {h[0]['RateLimited']}")
# The rate-limit query names the processes that were held back: here the flooder, by process
# id and name, and nobody in the benign run.
RL = "sensor-rate-limited"
r = q.sensor_rate_limited(e, end_of(e) + MIN)
check(RL, "one process floods file events", "positive", len(r) == 1 and r[0]["InitiatingProcessId"] == did["pid"] and r[0]["InitiatingProcessFileName"] == "ye-acts",
      f"{[(x['InitiatingProcessFileName'], x['InitiatingProcessId'], x['About']) for x in r]}, flooder pid {did['pid']}")
e = ev("benign")
r = q.sensor_rate_limited(e, end_of(e) + MIN)
check(RL, "ordinary activity", "negative", r == [], f"{len(r)} row(s)")
# The build row is information: it says what a real compiler run did to the limits and is
# never a failure.
if have("build"):
    e = ev("build")
    r1, r2 = q.sensor_loss(e, end_of(e) + MIN), q.sensor_rate_limited(e, end_of(e) + MIN)
    made = sum(1 for x in e if x["ActionType"] == "FileCreated")
    check(RL, "go build, cold cache", "info", True,
          f"{made} FileCreated; rate limit reached by {[x['InitiatingProcessFileName'] for x in r2] or 'nobody'}; lost {[(x['Reason'], x['Lost']) for x in r1] or 'nothing'}")

# ---- sensor-health.kql ---------------------------------------------------------------------
# The health query gives one row per host, from its newest heartbeat, with an Attention column
# that is empty when nothing needs a person. The cases check the columns and, above all, what
# does and what does not count as needing attention.
H = "sensor-health"


# health returns the one health row of a situation, or {} if there is not exactly one.
def health(name):
    e = ev(name)
    r = q.sensor_health(e, end_of(e) + MIN)
    return r[0] if len(r) == 1 else {}


# A healthy sensor: nothing to attend to, the self-check passed, the full startup snapshot,
# no --verify-entry, nothing missing.
h = health("benign")
check(H, "ordinary activity", "negative", h.get("Attention") == "" and h.get("SelfCheck") == "file:ok" and h.get("Snapshot") == "full" and h.get("VerifyEntry") is False
      and h.get("ProgramsMissing") == "" and h.get("ModulesMissing") == "" and h.get("ActionsMissing") == "",
      f"Attention '{h.get('Attention')}', SelfCheck {h.get('SelfCheck')}, Snapshot {h.get('Snapshot')}, VerifyEntry {h.get('VerifyEntry')}, ring peak {h.get('RingUsedPct')}%, "
      f"ProgramsMissing '{h.get('ProgramsMissing')}'")
# The sensor that ran without its syscall program. Attention has to say that it runs degraded
# and what it cannot send; the three "missing" columns have to name the program, the module
# and the event types; and the data has to agree: process events, and not one file event.
if have("degraded"):
    h = health("degraded")
    e = ev("degraded")
    files = sum(1 for x in e if x["ActionType"] in ("FileCreated", "FileDeleted", "FileRenamed", "FileModeChanged"))
    procs = sum(1 for x in e if x["ActionType"] == "ProcessCreated")
    check(H, "a kernel program that cannot load (the syscall program, forced)", "positive",
          "runs degraded, cannot send: FileCreated" in h.get("Attention", "") and h.get("ProgramsMissing") == "ye_sys_exit" and "file" in h.get("ModulesMissing", "").split(",")
          and "InboundConnectionAccepted" in h.get("ActionsMissing", "").split(",") and files == 0 and procs > 0,
          f"Attention '{h.get('Attention', '')[:70]}...', ModulesMissing '{h.get('ModulesMissing')}', ProgramsMissing '{h.get('ProgramsMissing')}'; "
          f"the run has {procs} ProcessCreated and {files} file events")
    # A heartbeat from before these fields existed (ref-0.3.0): nothing is claimed, nothing breaks.
    # Snapshot is taken out of the heartbeats as well: the query then falls back to the loader's
    # report inside Kern, where a sensor of that version had it.
    old = [copy.deepcopy(x) for x in ev("benign")]
    for x in old:
        if x["ActionType"] == "SensorHeartbeat":
            a = q.af(x)
            snap = a.pop("Snapshot", None)
            for k in ("ModulesMissing", "ProgramsMissing", "ActionsMissing"):
                a.pop(k, None)
            x["AdditionalFields"] = json.dumps(a)
    r = q.sensor_health(old, end_of(old) + MIN)
    check(H, "heartbeats of a sensor before ref-0.4.0 (no such fields)", "variation",
          len(r) == 1 and r[0]["Attention"] == "" and r[0]["ProgramsMissing"] == "" and r[0]["Snapshot"] == snap == "full",
          f"Attention '{r[0]['Attention'] if r else '-'}', Snapshot '{r[0]['Snapshot'] if r else '-'}' taken from the loader's own report")
# A sensor in a PID namespace of its own cannot look programs up in /proc (ProcLookups off)
# and has to say so in Attention. Its self-check still has to pass.
if have("pidns"):
    h = health("pidns")
    check(H, "a sensor in a PID namespace of its own (a container started without the host's)", "positive",
          "runs in a PID namespace of its own" in h.get("Attention", "") and h.get("PidNamespace") == "own" and h.get("ProcLookups") == "off" and h.get("SelfCheck") == "file:ok",
          f"Attention '{h.get('Attention', '')[:60]}...', PidNamespace {h.get('PidNamespace')}, ProcLookups {h.get('ProcLookups')}, SelfCheck {h.get('SelfCheck')}")


# The situations below cannot be produced on a test host in a few seconds (a journal that was
# restarted, a sensor of an older version), so their heartbeats are made from the benign run's
# by changing fields.
def vary(change):
    """The benign run with its heartbeats' fields changed; returns the one health row (or {})."""
    evs = [copy.deepcopy(x) for x in ev("benign")]
    for x in evs:
        if x["ActionType"] == "SensorHeartbeat":
            a = q.af(x)
            change(a)
            x["AdditionalFields"] = json.dumps(a)
    r = q.sensor_health(evs, end_of(evs) + MIN)
    return r[0] if len(r) == 1 else {}


# Four variations. Lookups switched on in an own PID namespace: nothing to attend to. The
# sensor's own log broken now: attention. Broken earlier and working again: a count to look
# at, no attention. Heartbeats of a version that has none of these fields: empty columns, no
# attention and no error.
h = vary(lambda a: a.update(PidNamespace="own", ProcLookups="on"))
check(H, "the same with the host's /proc given to the sensor (--procfs)", "variation", h.get("Attention") == "" and h.get("PidNamespace") == "own" and h.get("ProcLookups") == "on",
      f"Attention '{h.get('Attention')}': names are looked up in the host's /proc, nothing to attend to")
NEEDS = {"ProgramsMissing": "ye_audit", "ActionsMissing": "", "ActionsNeedAuditing": "LogonFailed,UserAccountCreated"}
h = vary(lambda a: a.update(NEEDS, AuditMessages=0))
check(H, "a kernel that cannot run ye_audit, and no message of the audit system so far", "positive",
      h.get("Attention", "").endswith("these cannot arrive: LogonFailed,UserAccountCreated") and "degraded" not in h["Attention"] and h.get("ActionsNeedAuditing") == NEEDS["ActionsNeedAuditing"], f"Attention '{h.get('Attention')}'")
h = vary(lambda a: a.update(NEEDS, AuditMessages=3))
check(H, "the same with auditing on", "negative", h.get("Attention") == "", f"Attention '{h.get('Attention')}': everything arrives")
h = vary(lambda a: a.update(LogBroken=1, LogLinesDropped=21))
check(H, "a sensor whose own log is not being written (journald was stopped and started)", "positive",
      "its own log is not being written" in h.get("Attention", "") and h.get("LogLinesDropped") == 21,
      f"Attention '{h.get('Attention')}', LogLinesDropped {h.get('LogLinesDropped')}")
h = vary(lambda a: a.update(LogBroken=0, LogLinesDropped=21))
check(H, "log lines were dropped earlier, the log works again", "negative", h.get("Attention") == "" and h.get("LogLinesDropped") == 21,
      f"Attention '{h.get('Attention')}', LogLinesDropped {h.get('LogLinesDropped')}: a count to look at, not a state to attend to")
h = vary(lambda a: [a.pop(k, None) for k in ("PidNamespace", "ProcLookups", "LogBroken", "LogLinesDropped")])
check(H, "heartbeats of a sensor before ref-0.5.0 (no such fields)", "variation", h.get("Attention") == "" and h.get("PidNamespace") == "" and h.get("LogBroken") is None,
      f"Attention '{h.get('Attention')}', PidNamespace '{h.get('PidNamespace')}', LogBroken {h.get('LogBroken')}")
# The other situations as the health row shows them. The rate limit doing its job is no reason
# for attention. --verify-entry shows as a column, with the count of skipped syscalls. The ring
# thief and the failed self-check each put their phrase into Attention.
h = health("flood")
check(H, "one process floods file events", "negative", h.get("Attention") == "" and (h.get("RateLimited") or 0) > 0,
      f"Attention '{h.get('Attention')}', RateLimited {h.get('RateLimited')}: the rate limit doing its job needs no attention")
h = health("verify")
check(H, "--verify-entry and faked syscalls", "positive", h.get("VerifyEntry") is True and (h.get("SyscallsSkipped") or 0) > 0,
      f"VerifyEntry {h.get('VerifyEntry')}, SyscallsSkipped {h.get('SyscallsSkipped')}")
h = health("theft")
check(H, "another process reads the ring buffer", "positive", "ring buffer read by another process" in h.get("Attention", ""),
      f"Attention '{h.get('Attention')}', Unaccounted {h.get('Unaccounted')}")
h = health("selfcheck")
check(H, "the sensor's own test events are held back", "positive", "self-check failed" in h.get("Attention", ""),
      f"Attention '{h.get('Attention')}', SelfCheck {h.get('SelfCheck')}, SelfChecksFailed {h.get('SelfChecksFailed')}")

# ---- the syslog transport: LinuxSensorEventsSyslog -----------------------------------------
# The syslog transport. The benign run went to files and to syslog at once. Here the syslog
# capture goes through a model of the Syslog table (syslog_table: the tag becomes ProcessName,
# semicolons are removed from the text) and through the model of the kit's parser function.
# Every row that comes out is compared, column by column, with the row the file's event gives.
P = "LinuxSensorEventsSyslog"
cols = q.table_columns()
raw = [x for x in (base / "benign-syslog.log").read_bytes().split(b"\n") if x]
ascii_only = all(all(32 <= c < 127 for c in x) for x in raw)
lines = [x.decode("ascii", "replace") for x in raw]
table = q.syslog_table(lines)
got = {(x["SensorBootId"], x["ReportId"]): x for x in q.linux_sensor_events_syslog(table, cols)}
# want: the file's events as table rows, by session and ReportId. A syslog row that differs
# from its file row is accepted only if the sensor marked it as shortened to fit a message.
want = {(x["SensorBootId"], x["ReportId"]): q.row_of(x, cols) for x in B}
same = sum(1 for key, row in want.items() if got.get(key) == row)
cut = sum(1 for key, row in want.items() if key in got and got[key] != row
          and ("Truncated" in got[key]["AdditionalFields"] or any(str(v).endswith("...[truncated]") for v in got[key].values())))
check(P, "every event, through syslog and the parser, equals the file row", "positive", same + cut == len(want) and len(got) == len(want) and same > 0,
      f"{len(want)} events in the files, {len(got)} rows from syslog: {same} identical in all {len(cols) - 2} sensor columns, {cut} shortened to fit a message, {len(want) - same - cut} different")
check(P, "messages are plain ASCII, tagged yelloweye, without a semicolon", "positive",
      ascii_only and all(x["ProcessName"] == "yelloweye" for x in table) and not any(";" in x for x in lines),
      f"{len(lines)} messages")
# Two controls for the semicolon. First, that the run has events with a semicolon in them at
# all (benign.sh runs a pipeline for that); without one the check above would prove nothing.
# Second, the same event sent as plain JSON, the way a sender without the sensor's escaping
# would send it: it has to come out changed, because the table model removes semicolons.
semi = [x for x in B if any(isinstance(v, str) and ";" in v for k, v in x.items() if not k.startswith("_"))]
check(P, "events with a semicolon exist in the run", "control", len(semi) >= 1, f"{len(semi)} event(s), for example {semi[0].get('ProcessCommandLine', semi[0].get('FolderPath', ''))[:60]!r}" if semi else "none")
if semi:
    plain = json.dumps({k: v for k, v in semi[0].items() if not k.startswith("_")})
    broken = q.linux_sensor_events_syslog(q.syslog_table(["<134>Nov 22 00:00:00 yelloweye[1]: " + plain]), cols)
    check(P, "the same event sent without the sensor's \\u003b escaping", "control", bool(broken) and broken[0] != q.row_of(semi[0], cols),
          "arrives changed: Log Analytics removes semicolons from syslog messages, which is why the sensor escapes them")

# ---- report --------------------------------------------------------------------------------
# The report: one table row per check, in the order of this file, and the same on stdout.
count = {s: sum(1 for x in rows if x[3] == s) for s in ("PASS", "FAIL", "BLIND", "INFO")}
out = ["# Health queries against real sensor output", "",
       "Each query in `sentinel/queries` (as its model in `sentinel/tools/query_model.py`) over the output of the reference sensor.", "",
       f"**{len(rows)} checks: {count['PASS']} pass, {count['FAIL']} fail, {count['BLIND']} blind by design, {count['INFO']} informational.**", "",
       "| Query | Situation | Kind | Result | Detail |", "|---|---|---|---|---|"]
for query, case, kind, status, detail in rows:
    out.append(f"| {query} | {case} | {kind} | {status} | {detail.replace('|', '/')} |")
if "--no-report" not in sys.argv[3:]:        # the fault-injection run must not overwrite the real result
    (base / "health-results.md").write_text("\n".join(out) + "\n")
for query, case, kind, status, detail in rows:
    print(f"{status:5} {query}: {case} [{kind}] {detail}")
print(f"\n{len(rows)} checks: {count['PASS']} pass, {count['FAIL']} fail, {count['BLIND']} blind by design, {count['INFO']} informational")
sys.exit(1 if fails else 0)
