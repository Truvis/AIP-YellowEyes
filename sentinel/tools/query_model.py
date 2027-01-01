#!/usr/bin/env python3
"""Python models of the kit's health queries and of the syslog parser function.

kqlcheck proves that every query parses and type-checks against the schema; this file states
what each one computes, step by step, so the logic can be run over real sensor output
(exec-corpus/telemetry/health.sh does that). Each step names the KQL line it mirrors.
A model is not the query: exec-corpus/telemetry/query_cross_check.py runs both over the same
events (the query through sentinel/tools/kqlcheck/kqlrun.js) and demands the same rows. Both
can still differ from Microsoft's engine in a detail, so the first run in a workspace remains
the real test.

Events are the JSON objects the sensor writes, plus "_t": TimeGenerated as a datetime.
"""
import collections
import datetime
import glob
import itertools
import json
import math
import pathlib
import re

SENTINEL = pathlib.Path(__file__).resolve().parent.parent
# Durations, so that the time arithmetic of a query reads as it does in KQL (15 * MIN for 15m).
MIN = datetime.timedelta(minutes=1)
HOUR = datetime.timedelta(hours=1)
DAY = datetime.timedelta(days=1)


# parse_time reads the sensor's time stamps (ISO 8601 with Z) as datetimes with a time zone.
def parse_time(s):
    return datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))


def prepare(e):
    """Add the two clocks to an event: "_t" is TimeGenerated, the sensor's clock. "_arrived"
    stands for ingestion_time(), the clock of the service; with no ingestion in a test, an
    event arrives when it is written. Tests move one clock without the other."""
    e["_t"] = parse_time(e["TimeGenerated"])
    e["_arrived"] = e["_t"]
    return e


def load_events(pattern):
    """Read the sensor's JSON Lines files. A line that does not parse is an error here."""
    events = []
    for path in sorted(glob.glob(pattern)):
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    events.append(prepare(json.loads(line)))
    return events


def af(e):
    """parse_json(AdditionalFields)"""
    try:
        v = json.loads(e.get("AdditionalFields") or "{}")
    except ValueError:
        return {}
    return v if isinstance(v, dict) else {}


# tolong stands for KQL's tolong() of a property of a parsed JSON object: the number, also when
# it is written as a string, otherwise None, which stands for null.
def tolong(v):
    if isinstance(v, str) and re.fullmatch(r"\s*[+-]?\d+\s*", v, re.ASCII):
        return int(v)
    return v if isinstance(v, int) and not isinstance(v, bool) else None


# tostring stands for KQL's tostring() of such a property: "" for one that is missing or null,
# the text of a string, and JSON for everything else.
def tostring(v):
    return "" if v is None else v if isinstance(v, str) else json.dumps(v, separators=(",", ":"))


# round1 is KQL's round(x, 1). Python's round() works on the exact binary value and gives 2.1 for
# 2.15, where Microsoft's page on round() has 2.2.
def round1(x):
    return math.floor(x * 10 + 0.5) / 10


# ---- queries/reportid-gaps.kql -------------------------------------------------------------

# reportid_gaps returns one row per sensor session that has holes in its ReportId sequence,
# like the query. now stands for the moment the query runs; start, end, slack and repeats are the
# query's four let values, as durations (the first two back from now).
def reportid_gaps(events, now, start=DAY, end=15 * MIN, slack=2 * MIN, repeats=HOUR):
    lo, hi = now - start, now - end
    # let sessions = ... | where TimeGenerated between (start .. end)
    #                    | where not(AdditionalFields has "RepeatCount")
    #                    | extend Started = iff(ActionType == "SensorHeartbeat", TimeGenerated - UptimeSec, null)
    #                    | summarize FirstId = min(ReportId), LastId = max(ReportId), Started = min(Started) by DeviceName, SensorBootId
    sessions, started = {}, {}
    for e in events:
        if lo <= e["_t"] <= hi and "RepeatCount" not in af(e):
            k, rid = (e["DeviceName"], e["SensorBootId"]), e["ReportId"]
            first, last = sessions.get(k, (rid, rid))
            sessions[k] = (min(first, rid), max(last, rid))
            up = tolong(af(e).get("UptimeSec")) if e["ActionType"] == "SensorHeartbeat" else None
            if up is not None:
                began = e["_t"] - datetime.timedelta(seconds=up)
                started[k] = min(started.get(k, began), began)
    # let elsewhere = ... | where TimeGenerated between ((start - 7d) .. (start - slack - repeats)) or TimeGenerated > now() + slack
    #                     | where ActionType == "SensorHeartbeat" | distinct SensorBootId
    elsewhere = {e["SensorBootId"] for e in events if e["ActionType"] == "SensorHeartbeat"
                 and (lo - 7 * DAY <= e["_t"] <= lo - slack - repeats or e["_t"] > now + slack)}
    #                    | extend FirstId = iff(Started > start + slack and SensorBootId !in (elsewhere), 1, FirstId)
    for k, began in started.items():
        if began > lo + slack and k[1] not in elsewhere:
            sessions[k] = (1, sessions[k][1])
    # | where TimeGenerated between ((start - slack - repeats) .. (end + slack))
    # | summarize Copies = count() by DeviceName, SensorBootId, ReportId
    copies = collections.Counter()
    for e in events:
        if lo - slack - repeats <= e["_t"] <= hi + slack:
            copies[(e["DeviceName"], e["SensorBootId"], e["ReportId"])] += 1
    # | lookup kind=inner sessions on DeviceName, SensorBootId | where ReportId between (FirstId .. LastId)
    # | summarize Seen = count(), DuplicateRows = sum(Copies) - count() by DeviceName, SensorBootId, FirstId, LastId
    seen, dup = collections.Counter(), collections.Counter()
    for (dev, boot, rid), n in copies.items():
        s = sessions.get((dev, boot))
        if s and s[0] <= rid <= s[1]:
            seen[(dev, boot)] += 1
            dup[(dev, boot)] += n - 1
    # | extend MissingEvents = (LastId - FirstId + 1) - Seen | where MissingEvents > 0
    rows = []
    for (dev, boot), (first, last) in sessions.items():
        missing = (last - first + 1) - seen[(dev, boot)]
        if missing > 0:
            rows.append({"DeviceName": dev, "SensorBootId": boot, "MissingEvents": missing, "FirstId": first,
                         "LastId": last, "Seen": seen[(dev, boot)], "DuplicateRows": dup[(dev, boot)]})
    return sorted(rows, key=lambda r: -r["MissingEvents"])


# ---- queries/reportid-gaps-locate.kql ------------------------------------------------------

# reportid_gaps_locate returns the runs of missing ids of one session, with the times of the
# events on either side.
def reportid_gaps_locate(events, now, device, boot, lookback=DAY):
    # let session = ... | where TimeGenerated > ago(lookback) | where DeviceName == device and SensorBootId == boot
    # let started = toscalar(session | where ActionType == "SensorHeartbeat" | summarize min(TimeGenerated - UptimeSec))
    # session | summarize SeenAt = min(TimeGenerated) by ReportId | order by ReportId asc
    seen_at, started = {}, None
    for e in events:
        if e["_t"] > now - lookback and e["DeviceName"] == device and e["SensorBootId"] == boot:
            rid = e["ReportId"]
            seen_at[rid] = min(seen_at.get(rid, e["_t"]), e["_t"])
            up = tolong(af(e).get("UptimeSec")) if e["ActionType"] == "SensorHeartbeat" else None
            if up is not None:
                began = e["_t"] - datetime.timedelta(seconds=up)
                started = min(started or began, began)
    ids = sorted(seen_at)
    # | extend PrevId = coalesce(prev(ReportId), iff(started > ago(lookback), 0, null)) ...
    if ids and started and started > now - lookback:
        ids.insert(0, 0)
    # | where isnotnull(PrevId) and ReportId - PrevId > 1
    rows = []
    for prev, cur in itertools.pairwise(ids):
        if cur - prev > 1:
            rows.append({"MissingFrom": prev + 1, "MissingTo": cur - 1, "MissingEvents": cur - prev - 1,
                         "LastEventBefore": seen_at.get(prev), "FirstEventAfter": seen_at[cur]})
    return rows


# ---- queries/sensor-silence.kql ------------------------------------------------------------

def last_heartbeats(events, now, lookback):
    """| where TimeGenerated > ago(lookback) | where ActionType == "SensorHeartbeat"
       | summarize arg_max(TimeGenerated, SensorVersion, SensorBootId, AdditionalFields) by DeviceId, DeviceName"""
    last = {}
    for e in events:
        if e["_t"] > now - lookback and e["ActionType"] == "SensorHeartbeat" and (
                host(e) not in last or e["_t"] > last[host(e)]["_t"]):
            last[host(e)] = e
    return last


# host is what tells one machine from another: two that are both called localhost are two.
def host(e):
    return (e.get("DeviceId", ""), e["DeviceName"])


def sensor_silence(events, now, lookback=7 * DAY, threshold=15 * MIN, clock="arrival"):
    """clock="sensor" is the logic the query must not have: silence decided on TimeGenerated."""
    # | extend Arrived = ingestion_time() | summarize LastArrived = max(Arrived), arg_max(TimeGenerated, ...) by DeviceId, DeviceName
    last_arrived = {}
    for e in events:
        if e["_t"] > now - lookback and e["ActionType"] == "SensorHeartbeat":
            last_arrived[host(e)] = max(last_arrived.get(host(e), e["_arrived"]), e["_arrived"])
    rows = []
    for h, e in last_heartbeats(events, now, lookback).items():
        dev, seen = h[1], last_arrived[h] if clock == "arrival" else e["_t"]
        if seen < now - threshold:                                       # | where LastArrived < ago(15m)
            rows.append({"DeviceName": dev, "LastArrived": last_arrived[h], "SilentFor": now - seen, "LastHeartbeat": e["_t"],
                         "LastReason": tostring(af(e).get("Reason")), "KernExitCode": tolong(af(e).get("KernExitCode")),
                         "KernError": tostring(af(e).get("KernError")), "SensorVersion": e.get("SensorVersion", ""),
                         "DeviceId": h[0], "SensorBootId": e["SensorBootId"]})
    return sorted(rows, key=lambda r: r["LastArrived"])


# ---- queries/sensor-health.kql -------------------------------------------------------------

# sensor_health returns one row per device from its newest heartbeat. The attention list has
# the phrases of the query in the query's order.
def sensor_health(events, now, lookback=HOUR):
    rows = []
    for (dev_id, dev), e in last_heartbeats(events, now, lookback).items():
        h = af(e)
        g = {k: tolong(h.get(k)) for k in ("KernelDropped", "RateLimited", "Unaccounted", "DecodeErrors", "OutputErrors",
                                           "RecursionMisses", "SyscallsSkipped", "ObjectMismatches", "SelfChecksFailed",
                                           "UptimeSec", "Written", "Uid", "LogBroken", "LogLinesDropped")}
        ring_bytes, high = tolong(h.get("RingBytes")), tolong(h.get("RingHighWater"))
        # iff(tolong(h.RingBytes) > 0, round(100.0 * h.RingHighWater / h.RingBytes, 1), real(null))
        used = round1(100.0 * high / ring_bytes) if ring_bytes and ring_bytes > 0 and high is not None else None
        selfcheck = tostring(h.get("SelfCheck"))
        kern = h.get("Kern") if isinstance(h.get("Kern"), dict) else {}
        missing = {k: tostring(h.get(k)) for k in ("ModulesMissing", "ProgramsMissing", "ActionsMissing", "ActionsNeedAuditing")}
        snapshot = tostring(h.get("Snapshot")) or tostring(kern.get("snapshot"))   # iff(isnotempty(h.Snapshot), h.Snapshot, h.Kern.snapshot)
        pidns, lookups = tostring(h.get("PidNamespace")), tostring(h.get("ProcLookups"))

        def gt0(k, g=g):
            return g[k] is not None and g[k] > 0
        attention = [text for cond, text in (
            (gt0("Unaccounted"), "ring buffer read by another process"),
            (missing["ProgramsMissing"] != "" and (missing["ActionsMissing"] != "" or missing["ActionsNeedAuditing"] == ""),
             "runs degraded, cannot send: " + (missing["ActionsMissing"] or "(all event types still arrive)")),
            (missing["ActionsNeedAuditing"] != "" and tolong(h.get("AuditMessages")) == 0,
             "nothing from the audit system yet; if auditing is off on the host, these cannot arrive: " + missing["ActionsNeedAuditing"]),
            (snapshot == "unavailable", "no startup snapshot: older processes are unknown"),
            (pidns == "own" and lookups == "off", "runs in a PID namespace of its own: programs of the host that were already running have no name or history"),
            (gt0("LogBroken"), "its own log is not being written: restart the service to reconnect it"),
            (gt0("SelfChecksFailed") or selfcheck == "file:FAILED", "self-check failed"),
            (gt0("KernelDropped"), "kernel dropped records"),
            (gt0("OutputErrors"), "output lost events"),
            (gt0("DecodeErrors"), "records failed to decode"),
            (gt0("RecursionMisses"), "programs skipped (recursion)"),
            (used is not None and used >= 50, "ring buffer over half full at peak")) if cond]
        rows.append(dict(g, DeviceName=dev, LastHeartbeat=e["_t"], SensorVersion=e.get("SensorVersion", ""),
                         Modules=tostring(h.get("Modules")), Attention="; ".join(attention), RingUsedPct=used,
                         SelfCheck=selfcheck, Snapshot=snapshot, PidNamespace=pidns, ProcLookups=lookups, VerifyEntry=kern.get("verify_entry"),
                         KernelRelease=tostring(kern.get("release")), DeviceId=dev_id, SensorBootId=e["SensorBootId"], **missing))
    # | order by Attention desc, DeviceName asc: an empty text is the last one in descending order
    return sorted(sorted(rows, key=lambda r: r["DeviceName"]), key=lambda r: r["Attention"], reverse=True)


# ---- queries/sensor-integrity.kql, sensor-loss.kql, sensor-rate-limited.kql -----------------

# The SensorDropped reasons each of the two queries selects. The lists do not overlap: a reason
# is about integrity or about capacity.
INTEGRITY = ("unaccounted", "selfcheck_failed", "syscall_skipped", "object_mismatch", "proc_read_blocked")
LOSS = ("ring_full", "rate_limit", "output", "decode", "recursion", "no_owner", "io_uring", "audit", "logon_table_full")


def _dropped(events, now, lookback, by_arrival=False):
    """| where TimeGenerated > ago(lookback) | where ActionType == "SensorDropped" | extend d = parse_json(AdditionalFields)
    by_arrival: | where TimeGenerated > ago(lookback + 2d) | where ActionType == ... | where ingestion_time() > ago(lookback)"""
    first = {}
    for e in events:
        if e["ActionType"] != "SensorDropped":
            continue
        inside = (e["_t"] > now - lookback - 2 * DAY and e["_arrived"] > now - lookback) if by_arrival else e["_t"] > now - lookback
        # | summarize arg_min(TimeGenerated, *) by SensorBootId, ReportId: a row that arrived twice counts once
        key = (e["SensorBootId"], e["ReportId"])
        if inside and (key not in first or e["_t"] < first[key]["_t"]):
            first[key] = e
    return [(e, af(e)) for e in first.values()]


def sensor_integrity(events, now, lookback=HOUR, clock="arrival"):
    """clock="sensor" is the logic the query must not have: the window on TimeGenerated."""
    groups = {}
    for e, d in _dropped(events, now, lookback, by_arrival=clock == "arrival"):
        reason = tostring(d.get("Reason"))
        if reason not in INTEGRITY:                                      # | where Reason in (...)
            continue
        key = (e["DeviceName"], e["SensorBootId"], reason, e.get("InitiatingProcessUniqueId", ""),
               e.get("InitiatingProcessId"), e.get("InitiatingProcessFileName", ""),
               e.get("InitiatingProcessFolderPath", ""), e.get("InitiatingProcessAccountName", ""))
        g = groups.setdefault(key, {"Reports": 0, "Total": 0, "FirstSeen": e["_t"], "LastSeen": e["_t"], "About": set(),
                                    "CommandLine": e.get("InitiatingProcessCommandLine", "")})
        g["Reports"] += 1
        g["Total"] += tolong(d.get("Count")) or 0                         # sum() skips nulls
        g["FirstSeen"], g["LastSeen"] = min(g["FirstSeen"], e["_t"]), max(g["LastSeen"], e["_t"])
        if tostring(d.get("About")):                                      # make_set_if(..., isnotempty(d.About), ...)
            g["About"].add(tostring(d["About"]))
    rows = []
    for (dev, boot, reason, uniq, pid, name, folder, account), g in groups.items():
        severity = "High" if reason in ("unaccounted", "selfcheck_failed") else "Medium" if reason in ("syscall_skipped", "proc_read_blocked") else "Low"
        rows.append(dict(g, DeviceName=dev, SensorBootId=boot, Reason=reason, Severity=severity, About=sorted(g["About"]),
                         InitiatingProcessUniqueId=uniq, InitiatingProcessId=pid, InitiatingProcessFileName=name,
                         InitiatingProcessFolderPath=folder, InitiatingProcessAccountName=account))
    return sorted(rows, key=lambda r: ({"High": 1, "Medium": 2}.get(r["Severity"], 3), -r["LastSeen"].timestamp()))


# sensor_loss: lost events per device, session and reason, the sum of the Count of every report.
def sensor_loss(events, now, lookback=DAY):
    groups = {}
    for e, d in _dropped(events, now, lookback):
        reason = tostring(d.get("Reason"))
        if reason not in LOSS:
            continue
        g = groups.setdefault((e["DeviceName"], e["SensorBootId"], reason), {"Lost": 0, "Reports": 0, "FirstSeen": e["_t"], "LastSeen": e["_t"]})
        g["Lost"] += tolong(d.get("Count")) or 0
        g["Reports"] += 1
        g["FirstSeen"], g["LastSeen"] = min(g["FirstSeen"], e["_t"]), max(g["LastSeen"], e["_t"])
    rows = [dict(g, DeviceName=k[0], SensorBootId=k[1], Reason=k[2]) for k, g in groups.items()]
    return sorted(rows, key=lambda r: -r["Lost"])


# sensor_rate_limited: the processes that ran into the file-event rate limit, how often, and
# for which event types.
def sensor_rate_limited(events, now, lookback=DAY):
    groups = {}
    for e, d in _dropped(events, now, lookback):
        if tostring(d.get("Reason")) != "rate_limit_started":
            continue
        key = (e["DeviceName"], e.get("InitiatingProcessUniqueId", ""), e.get("InitiatingProcessId"),
               e.get("InitiatingProcessFileName", ""), e.get("InitiatingProcessFolderPath", ""),
               e.get("InitiatingProcessAccountName", ""), e.get("InitiatingProcessCommandLine", ""))
        g = groups.setdefault(key, {"Times": 0, "FirstSeen": e["_t"], "LastSeen": e["_t"], "About": set()})
        g["Times"] += 1
        g["FirstSeen"], g["LastSeen"] = min(g["FirstSeen"], e["_t"]), max(g["LastSeen"], e["_t"])
        if tostring(d.get("About")):                                      # make_set_if(..., isnotempty(d.About), ...)
            g["About"].add(tostring(d["About"]))
    rows = [{"DeviceName": k[0], "InitiatingProcessUniqueId": k[1], "InitiatingProcessId": k[2], "InitiatingProcessFileName": k[3],
             "InitiatingProcessFolderPath": k[4], "InitiatingProcessAccountName": k[5], "InitiatingProcessCommandLine": k[6],
             "Times": g["Times"], "FirstSeen": g["FirstSeen"], "LastSeen": g["LastSeen"], "About": sorted(g["About"])} for k, g in groups.items()]
    return sorted(rows, key=lambda r: -r["Times"])


# ---- the syslog transport: Syslog table and functions/LinuxSensorEventsSyslog.kql ----------

# table_columns returns the (name, type) pairs of the custom table.
def table_columns():
    cols = json.loads((SENTINEL / "table.json").read_text())["properties"]["schema"]["columns"]
    return [(c["name"], c["type"]) for c in cols]


def _convert(typ, v):
    """tostring / tolong / toint / tobool / todatetime of a dynamic property (null when absent)."""
    if typ == "string":
        return tostring(v)
    if typ in ("long", "int"):
        return tolong(v)
    if typ == "boolean":
        return v if isinstance(v, bool) else None
    if typ == "dateTime":
        try:
            return parse_time(v) if isinstance(v, str) else None
        except ValueError:
            return None
    raise ValueError(typ)


def row_of(obj, columns):
    """One table row from the JSON object of an event. Computer and FilePath are set by the
    agent, not the sensor, and are left out of comparisons."""
    return {name: _convert(typ, obj.get(name)) for name, typ in columns if name not in ("Computer", "FilePath")}


# One syslog message as the sensor sends it, in either header format (output.go, header):
# RFC 5424, "<pri>1 time host tag pid - - text", or the traditional "<pri>Mmm dd hh:mm:ss
# [host] tag[pid]: text". Groups: 1 the priority; 2 and 3 tag and pid of the first form; 4 and
# 5 those of the second; 6 the text.
SYSLOG_LINE = re.compile(
    r"^<(\d+)>(?:1 \S+ \S+ ([^\s\[\]:]+) (\d+) - - |[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d (?:[A-Za-z0-9._-]+ )?([^\s\[\]:]+)(?:\[(\d+)\])?: ?)(.*)$",
    re.DOTALL)


def syslog_table(lines):
    """What reaches the Syslog table for each message the sensor sent: the tag becomes
    ProcessName, and Log Analytics removes every semicolon from the message text
    (https://learn.microsoft.com/en-us/azure/azure-monitor/vm/data-collection-syslog)."""
    rows = []
    for line in lines:
        m = SYSLOG_LINE.match(line)
        if not m:
            rows.append({"ProcessName": "", "SyslogMessage": line.replace(";", "")})
            continue
        rows.append({"ProcessName": m.group(2) or m.group(4), "ProcessID": int(m.group(3) or m.group(5) or 0),
                     "SyslogMessage": m.group(6).replace(";", "")})
    return rows


# linux_sensor_events_syslog is the model of functions/LinuxSensorEventsSyslog.kql: the rows
# of the Syslog table that carry the sensor's tag and parse as an event, converted to the
# columns and types of the table.
def linux_sensor_events_syslog(syslog_rows, columns):
    out = []
    for r in syslog_rows:
        if r["ProcessName"] != "yelloweye":                               # | where ProcessName == "yelloweye"
            continue
        try:
            j = json.loads(r["SyslogMessage"])                           # | extend j = parse_json(SyslogMessage)
        except ValueError:
            continue                                                     # not JSON: j.ActionType is null
        if not isinstance(j, dict) or not j.get("ActionType"):           # | where isnotempty(j.ActionType)
            continue
        out.append(row_of(j, columns))                                   # | project ...
    return out
