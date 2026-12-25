#!/usr/bin/env python3
"""query_cross_check.py <dir> [<sentinel/tools>] [--rounds N] [--seed N] [--query-dir DIR]
[--only NAME]: do the health queries and their Python models say the same?

health_score.py judges the queries by their models (query_model.py). A model is not the query:
a rule that both should have can be in one of them only. This script runs both over the same
events and demands the same rows. The queries are run by sentinel/tools/kqlcheck/kqlrun.js, which
carries out the .kql files themselves.

<dir> is what health.sh left. Three sources of cases:
  1. health_score.py itself. It is run with a stand-in for query_model.py that passes every call
     on and writes it down: the events as they were at that moment (events removed, delivered
     twice, clocks moved), "now", the settings and the answer. Each is then put to the query.
  2. --rounds rounds (default 12) of random changes to the events of every situation: rows lost,
     repeated, late and out of order, hosts that share a name or have no DeviceId, clocks set
     back, fields of AdditionalFields that are absent, null or of another type, and AdditionalFields
     that is no JSON. The random numbers have a fixed seed, so a run can be repeated.
  3. One case that chance hits too rarely: an event that stands for repeats, with a time from half an hour
     before the window of reportid-gaps begins and an id from the middle of it.
All columns of the query have to be there and equal, and the rows in the order the query asks for
(rows that tie may come in any order). A call with a setting the query does not have (the models'
clock="sensor", which is there to be wrong) is counted as not comparable.

Needs node and sentinel/tools/kqlcheck/node_modules (npm install). Exit code 0 only if every
comparison was equal, and at least one was made for every query.
"""
import argparse
import collections
import contextlib
import copy
import datetime
import hashlib
import io
import json
import pathlib
import random
import re
import runpy
import subprocess
import sys
import tempfile
import types

HERE = pathlib.Path(__file__).resolve().parent
ap = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
ap.add_argument("base", type=pathlib.Path)
ap.add_argument("tools", nargs="?", type=pathlib.Path, default=HERE.parent.parent / "sentinel" / "tools")
ap.add_argument("--rounds", type=int, default=12)
ap.add_argument("--seed", type=int, default=1)
ap.add_argument("--query-dir", type=pathlib.Path, help="take the queries from here (a changed copy)")
ap.add_argument("--only", metavar="NAME", help="one query, for example sensor-loss")
opt = ap.parse_args()
sys.path.insert(0, str(opt.tools))
import query_model as q

QUERIES = opt.query_dir or opt.tools.parent / "queries"
UTC = datetime.timezone.utc


# ---- the calls -----------------------------------------------------------------------------

# span writes a duration as KQL. The queries are changed through their let statements only.
def span(d):
    return f"{d // datetime.timedelta(microseconds=1)} * 1microsecond"


# QUERY: model function to (file of the query, let statement for each setting of the model that the
# query has, columns the query sorts by). A setting that is not listed is not comparable, unless
# it has the model's own default.
QUERY = {
    "reportid_gaps": ("reportid-gaps", {"start": lambda d: f"ago({span(d)})", "end": lambda d: f"ago({span(d)})", "slack": span, "repeats": span}, ["MissingEvents"]),
    "reportid_gaps_locate": ("reportid-gaps-locate", {"device": json.dumps, "boot": json.dumps}, ["MissingFrom"]),
    "sensor_silence": ("sensor-silence", {}, ["LastArrived"]),
    "sensor_health": ("sensor-health", {}, ["Attention", "DeviceName"]),
    "sensor_integrity": ("sensor-integrity", {"lookback": span}, ["Severity", "LastSeen"]),
    "sensor_loss": ("sensor-loss", {}, ["Lost"]),
    "sensor_rate_limited": ("sensor-rate-limited", {}, ["Times"]),
}
if opt.only and opt.only not in [v[0] for v in QUERY.values()]:
    ap.error(f"--only {opt.only}: the queries are {', '.join(v[0] for v in QUERY.values())}")
# One entry per call: label, model function, events file, now, lets, the model's rows. skipped
# counts the calls that have no counterpart, by reason.
calls, skipped = [], collections.Counter()
work = pathlib.Path(tempfile.mkdtemp(prefix="query-cross-check-"))
where = "health_score.py"


# store writes events as JSON Lines, with the two clocks of the model as TimeGenerated and
# _arrived, and returns the path. The same events are written once.
def store(events):
    text = "".join(json.dumps(dict({k: v for k, v in e.items() if not k.startswith("_")}, TimeGenerated=e["_t"].isoformat(), _arrived=e["_arrived"].isoformat())) + "\n"
                   for e in events)
    path = work / (hashlib.sha256(text.encode()).hexdigest()[:24] + ".json")
    if not path.exists():
        path.write_text(text)
    return str(path)


# recorded wraps a model function: the call goes through, and is written down.
def recorded(name):
    model = getattr(q, name)
    file, settings, _ = QUERY[name]
    names = model.__code__.co_varnames[:model.__code__.co_argcount]
    defaults = dict(zip(names[len(names) - len(model.__defaults__ or ()):], model.__defaults__ or (), strict=True))

    def call(events, now, *args, **kw):
        if opt.only and file != opt.only:
            return model(events, now, *args, **kw)
        path = store(events)
        rows = model(events, now, *args, **kw)
        kw.update(zip(names[2:], args, strict=False))
        other = [k for k, v in kw.items() if k not in settings and v != defaults.get(k)]
        if other:
            skipped[f"{file}: the query has no setting {other[0]}={kw[other[0]]}"] += 1
        else:
            lets = {k: settings[k](v) for k, v in kw.items() if k in settings}
            calls.append((where, name, path, now, lets, copy.deepcopy(rows)))
        return rows
    return call


# The parser function of the syslog transport takes rows of the Syslog table instead of events.
# The rows carry the present as their TimeGenerated: the model has no window.
SYSLOG_NOW = datetime.datetime(2026, 1, 1, tzinfo=UTC)


def recorded_parser(rows, columns):
    out = q.linux_sensor_events_syslog(rows, columns)
    if opt.only:
        return out
    text = "".join(json.dumps(dict(r, TimeGenerated=SYSLOG_NOW.isoformat())) + "\n" for r in rows)
    path = work / ("syslog-" + hashlib.sha256(text.encode()).hexdigest()[:24] + ".json")
    path.write_text(text)
    calls.append((where, "syslog", str(path), SYSLOG_NOW, {}, copy.deepcopy(out)))
    return out


# ---- 1. what health_score.py asks ----------------------------------------------------------

stand_in = types.ModuleType("query_model")
stand_in.__dict__.update({k: v for k, v in vars(q).items() if not k.startswith("__")})
for fn in QUERY:
    setattr(stand_in, fn, recorded(fn))
stand_in.linux_sensor_events_syslog = recorded_parser
sys.modules["query_model"] = stand_in
argv, sys.argv = sys.argv, ["health_score.py", str(opt.base), str(opt.tools), "--no-report"]
said, code = io.StringIO(), 0
try:
    with contextlib.redirect_stdout(said):
        runpy.run_path(str(HERE / "health_score.py"), run_name="__main__")
except SystemExit as e:
    code = e.code or 0
sys.argv = argv
print(f"health_score.py: {said.getvalue().strip().splitlines()[-1]} (exit code {code}); {len(calls)} calls of the models written down")


# ---- 2. random changes ---------------------------------------------------------------------

# WEIRD is what a member of AdditionalFields can turn into. The sensor writes none of these; an
# older or newer one might, and a query has to do something defined with them. No bool: what
# tolong() makes of one is not documented, and kqlrun.js refuses it.
WEIRD = (None, "", "7", 0, -3, {"a": 1}, [], "text")


def changed(events, rng):
    """A copy of the events with random changes, and a time to ask at."""
    ev = [copy.copy(e) for e in events]
    # Two or three hosts: one keeps its name with another DeviceId, one has none.
    boots = sorted({e["SensorBootId"] for e in ev})
    for e in ev:
        n = (hash_of(e["SensorBootId"], rng.seed_value) + (e["ReportId"] % 3 if len(boots) == 1 and rng.split else 0)) % 3
        if n == 1:
            e["DeviceId"] = "f" * 32
        elif n == 2:
            e.update(DeviceName="other", DeviceId="")
    ev = [e for e in ev if rng.random() > rng.choice((0, 0, 0.02, 0.2))]
    if rng.random() < 0.3:                                               # arrival late, for all alike
        late = datetime.timedelta(minutes=rng.randrange(90))
        for e in ev:
            e["_arrived"] = e["_arrived"] + late
    if rng.random() < 0.3:                                               # the host clock moved for the sensor's own reports
        step = datetime.timedelta(hours=rng.choice((-47, -30, -2, 3, 20)))
        for e in ev:
            if e["ActionType"] in ("SensorDropped", "SensorHeartbeat") and rng.random() < 0.7:
                e["_t"] = e["_t"] + step
    for e in ev:
        if e["ActionType"] not in ("SensorDropped", "SensorHeartbeat"):
            continue
        a = q.af(e)
        if rng.random() < 0.3:                                           # members gone or of another type
            for k in rng.sample(sorted(a), min(len(a), rng.randrange(1, 6))):
                if rng.random() < 0.5:
                    a.pop(k)
                else:
                    a[k] = rng.choice(WEIRD)
            e["AdditionalFields"] = json.dumps(a)
        if rng.random() < 0.02:
            e["AdditionalFields"] = rng.choice(("", "{not json", "[1]", "null", '"x"'))
        if e["ActionType"] == "SensorDropped" and rng.random() < 0.5:    # other reasons, other processes
            e["AdditionalFields"] = json.dumps(dict(a, Reason=rng.choice(q.INTEGRITY + q.LOSS + ("rate_limit_started", "new_reason")), Count=rng.randrange(1, 500)))
            if rng.random() < 0.5:
                e.pop("InitiatingProcessId", None)
            else:
                e["InitiatingProcessId"] = rng.randrange(3)
        elif rng.random() < 0.1:                                         # the self-check failed just now, and nothing counts it yet
            e["AdditionalFields"] = json.dumps({k: v for k, v in dict(a, SelfCheck="file:FAILED").items() if k != "SelfChecksFailed"})
    for e in ev:                                                         # an event that stands for repeats: its time is the last of them, earlier than its number says
        if rng.random() < 0.01 and e["ActionType"] not in ("SensorDropped", "SensorHeartbeat"):
            e["AdditionalFields"] = json.dumps(dict(q.af(e), RepeatCount=rng.randrange(1, 9), RepeatOfReportId=e["ReportId"]))
            e["_t"] = e["_t"] - datetime.timedelta(minutes=rng.randrange(60))
    # The same row twice, the second time later. Last, so that both are the same.
    for e in rng.sample(ev, min(len(ev), rng.choice((0, 5, 40)))):
        again = copy.copy(e)
        again["_arrived"] = again["_arrived"] + datetime.timedelta(seconds=rng.randrange(7200))
        ev.append(again)
    if rng.random() < 0.5:
        rng.shuffle(ev)
    now = max((e["_t"] for e in ev), default=SYSLOG_NOW) + rng.choice((datetime.timedelta(seconds=5), 16 * q.MIN, 16 * q.MIN, q.HOUR, 20 * q.HOUR, 3 * q.DAY, 8 * q.DAY))
    return ev, now


def hash_of(text, seed):
    return hashlib.sha256(f"{seed}{text}".encode()).digest()[0]


situations = sorted(p.parent.name for p in opt.base.glob("*/events") if list(p.glob("events-*.json")))
if not situations:
    sys.exit(f"{opt.base}: no situations (directories with events/events-*.json)")
for r in range(opt.rounds):
    for name in situations:
        rng = random.Random(f"{opt.seed} {r} {name}")
        rng.seed_value, rng.split = f"{opt.seed} {r}", r % 2
        source = q.load_events(str(opt.base / name / "events" / "events-*.json"))
        if rng.random() < 0.3:                                           # two situations at once
            source += q.load_events(str(opt.base / rng.choice(situations) / "events" / "events-*.json"))
        events, now = changed(source, rng)
        where = f"random changes, seed {opt.seed}, round {r}, {name}"
        for fn in QUERY:
            if opt.only and QUERY[fn][0] != opt.only:
                continue
            if fn == "reportid_gaps_locate":
                e = rng.choice(events) if events else {"DeviceName": "x", "SensorBootId": "x"}
                stand_in.reportid_gaps_locate(events, now, e["DeviceName"], e["SensorBootId"])
            elif fn == "reportid_gaps" and rng.random() < 0.5:
                stand_in.reportid_gaps(events, now, start=rng.choice((10, 60, 3000)) * q.MIN, end=rng.choice((0, 5, 15)) * q.MIN, slack=rng.choice((0, 1, 120)) * datetime.timedelta(seconds=1),
                                       repeats=rng.choice((0, 5, 60)) * q.MIN)
            else:
                getattr(stand_in, fn)(events, now)

# ---- 3. a repeat beside the window ----------------------------------------------------------

if opt.only in (None, "", "reportid-gaps"):
    for name in situations:
        events = q.load_events(str(opt.base / name / "events" / "events-*.json"))
        inner = [e for e in events if e["ActionType"] not in ("SensorDropped", "SensorHeartbeat") and "RepeatCount" not in e.get("AdditionalFields", "")]
        if len(inner) < 3:
            continue
        now = min(e["_t"] for e in events) + q.DAY - q.MIN
        e = sorted(inner, key=lambda x: x["ReportId"])[len(inner) // 2]
        e["AdditionalFields"] = json.dumps(dict(q.af(e), RepeatCount=3, RepeatOfReportId=e["ReportId"]))
        e["_t"] = now - q.DAY - 30 * q.MIN
        where = f"a repeat beside the window, {name}"
        stand_in.reportid_gaps(events, now)

# ---- the same to the queries ---------------------------------------------------------------

jobs = []
for i, (_, fn, path, now, lets, _rows) in enumerate(calls):
    if fn == "syslog":
        jobs.append({"id": i, "text": "LinuxSensorEventsSyslog", "events": [], "tables": {"Syslog": [path]}, "now": now.isoformat()})
    else:
        jobs.append({"id": i, "query": str(QUERIES / (QUERY[fn][0] + ".kql")), "events": [path], "now": now.isoformat(), "lets": lets})
batch = work / "jobs.jsonl"
batch.write_text("".join(json.dumps(j) + "\n" for j in jobs))
run = subprocess.run(["node", "--max-old-space-size=4096", str(opt.tools / "kqlcheck" / "kqlrun.js"), "--batch", str(batch)], capture_output=True, text=True, check=False)
if run.returncode:
    sys.exit(f"kqlrun.js failed:\n{run.stderr[-3000:]}")
answers = [json.loads(line) for line in run.stdout.splitlines()]

ISO = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}Z$")
SPAN = re.compile(r"^(-?)(?:(\d+)\.)?(\d\d):(\d\d):(\d\d)(?:\.(\d{7}))?$")


# plain gives the values of both sides one form: times and durations as text to the microsecond,
# which is what Python keeps, and sets in a sorted order.
def plain(v):
    if isinstance(v, datetime.datetime):
        return v.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")
    if isinstance(v, datetime.timedelta):
        return f"{v / datetime.timedelta(microseconds=1):.0f} us"
    if isinstance(v, str) and ISO.match(v):
        return v[:-2]
    if isinstance(v, str) and (m := SPAN.match(v)):
        t = ((int(m[2] or 0) * 24 + int(m[3])) * 60 + int(m[4])) * 60 + int(m[5])
        return f"{'-' if m[1] else ''}{t * 10**6 + int(m[6] or 0) // 10} us"
    if isinstance(v, (list, set)):
        return sorted((plain(x) for x in v), key=str)
    return v


def text(row):
    return json.dumps(row, sort_keys=True, default=str)


# compare returns what differs between the rows of the model and of the query, or "".
def compare(model, query, order):
    model = [{k: plain(v) for k, v in r.items()} for r in model]
    query = [{k: plain(v) for k, v in r.items()} for r in query]
    if model and query and set(model[0]) != set(query[0]):
        return f"columns: only in the model {sorted(set(model[0]) - set(query[0]))}, only in the query {sorted(set(query[0]) - set(model[0]))}"
    m, k = collections.Counter(map(text, model)), collections.Counter(map(text, query))
    if m != k:
        a, b = [json.loads(x) for x in (m - k).elements()], [json.loads(x) for x in (k - m).elements()]
        if len(model) != len(query):
            return f"{len(model)} rows from the model, {len(query)} from the query; only model: {str(a)[:400]}; only query: {str(b)[:400]}"
        # As many rows on both sides: the row of the model beside the row of the query it is most like.
        near = min(b, key=lambda r: sum(r[c] != a[0][c] for c in r))
        return "; ".join(f"{c}: model {a[0][c]!r}, query {near[c]!r}" for c in near if a[0][c] != near[c])
    if [[r[c] for c in order] for r in model] != [[r[c] for c in order] for r in query]:
        return f"order: model {[[r[c] for c in order] for r in model][:6]}, query {[[r[c] for c in order] for r in query][:6]}"
    return ""


equal, wrong, withrows, notes = collections.Counter(), collections.defaultdict(list), collections.Counter(), collections.Counter()
for (label, fn, path, now, _lets, rows), a in zip(calls, answers, strict=True):
    file = "LinuxSensorEventsSyslog" if fn == "syslog" else QUERY[fn][0]
    if "error" in a:
        wrong[file].append((label, path, now, "kqlrun: " + a["error"]))
        continue
    got = a["rows"]
    if fn == "syslog":                                                   # the agent's columns are not the model's
        got = [{k: v for k, v in r.items() if k not in ("Computer", "FilePath", "CollectorTime")} for r in got]
    diff = compare(rows, got, [] if fn == "syslog" else QUERY[fn][2])
    for n in a["notes"]:
        notes[n] += 1
    if diff:
        wrong[file].append((label, path, now, diff))
    else:
        equal[file] += 1
        withrows[file] += bool(rows)

files = [opt.only] if opt.only else [v[0] for v in QUERY.values()] + ["LinuxSensorEventsSyslog"]
for f in files:
    n = len(wrong[f])
    status = "FAIL" if n or not equal[f] or not withrows[f] else "PASS"
    print(f"{status}  {f}: {equal[f]} comparisons equal ({withrows[f]} of them with rows), {n} different")
    for label, path, now, diff in wrong[f][:4]:
        print(f"        {label}, now {now.isoformat()}, events {path}\n          {diff[:900]}")
for reason, n in skipped.items():
    print(f"INFO  not comparable: {reason} ({n} times)")
for n, times in notes.most_common():
    print(f"INFO  {times} runs with a note: {n}")
bad = code != 0 or any(wrong.values()) or any(not withrows[f] for f in files)
if not bad:
    for p in work.iterdir():
        p.unlink()
    work.rmdir()
else:
    print(f"the events of every comparison are in {work}")
print(f"\n{sum(equal.values())} comparisons equal, {sum(len(v) for v in wrong.values())} different")
sys.exit(1 if bad else 0)
