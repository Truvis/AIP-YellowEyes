#!/usr/bin/env python3
"""receivers_score.py: compare what a syslog receiver wrote with the sensor's own event file.

  receivers_score.py --name NAME --transport unixgram|udp|tcp --events DIR --parsed FILE
                     --format jsonf|tsv --forwarded FILE --pid N --burst N [--expect-cut | --expect-other]

Prints table rows "| check | PASS/FAIL/INFO | detail |" and exits 1 if a row failed.
--expect-cut is for the run that sends messages longer than the receiver takes: there the
rows say what the receiver did with them, and only a silent change of a message fails.
--expect-other is for the run that sends a header format the receiver is not set up for: the
rows only say how the receiver read it."""
import argparse
import glob
import json
import os
import re
import sys

# Everything runs from top to bottom: the arguments, the sensor's file, the receiver's file,
# the checks, the forwarded copy. The output is table rows on stdout, which receivers.sh
# appends to its report.
ap = argparse.ArgumentParser()
for a in ("name", "transport", "events", "parsed", "format", "forwarded"):
    ap.add_argument("--" + a, required=True)
ap.add_argument("--pid", type=int, required=True)
ap.add_argument("--burst", type=int, required=True)
ap.add_argument("--expect-cut", action="store_true")
ap.add_argument("--expect-other", action="store_true")
o = ap.parse_args()
udp = o.transport.startswith("udp")          # nobody is told what a UDP receiver drops

rows, failed = [], 0


# row adds one line of the table: "receiver, transport: what | verdict | detail". check is row
# with PASS or FAIL.
def row(verdict, what, detail=""):
    global failed
    failed += verdict == "FAIL"
    rows.append("| %s, %s: %s | %s | %s |" % (o.name, o.transport, what, verdict, str(detail).replace("|", "/")[:230]))


def check(ok, what, detail=""):
    row("PASS" if ok else "FAIL", what, detail)


# ---- the sensor's own record -------------------------------------------------------------
# own: the events of the sensor's file by ReportId. counted and shortened: the highest
# OutputErrors (events the sensor could not hand to syslog) and SyslogShortened (events it
# shortened to fit a message) that any heartbeat reports.
own, counted, shortened = {}, 0, 0
for path in sorted(glob.glob(os.path.join(o.events, "events-*.json"))):
    for line in open(path, encoding="utf-8", errors="surrogateescape"):
        try:
            e = json.loads(line)
        except ValueError:
            continue
        own[e.get("ReportId")] = e
        if e.get("ActionType") in ("SensorHeartbeat", "SensorStopped"):
            try:
                af = json.loads(e.get("AdditionalFields") or "{}")
            except ValueError:
                af = {}
            counted = max(counted, int(af.get("OutputErrors", 0) or 0))
            shortened = max(shortened, int(af.get("SyslogShortened", 0) or 0))


# cmd is an event's command line, or "" if it has none.
def cmd(e):
    return e.get("ProcessCommandLine") or ""


# The marked workload of recv_load.py, found again in the sensor's file by the markers in the
# command lines and paths. If the file itself does not have all of it, nothing after this
# means much, so that is the first check. wide_len is the size of the event that is too large
# for one message, as compact ASCII JSON.
steady = sum(1 for e in own.values() if e.get("ActionType") == "ProcessCreated" and " ye-recv-steady " in cmd(e))
odd = [e for e in own.values() if e.get("ActionType") == "ProcessCreated" and " ye-recv-odd " in cmd(e)]
big = [e for e in own.values() if e.get("ActionType") == "ProcessCreated" and " ye-recv-big " in cmd(e)]
wide = [e for e in own.values() if e.get("ActionType") == "ProcessCreated" and cmd(e).split(" ")[1:2] == ["ye-recv-wide"]]
burst = {r for r, e in own.items() if e.get("ActionType") == "FileCreated" and "/burst/f" in (e.get("FolderPath") or "")}
wide_len = len(json.dumps(wide[0], ensure_ascii=True, separators=(",", ":"))) if wide else 0
check(steady == 200 and len(odd) == 11 and len(big) == 1 and len(wide) == 1 and wide_len > 8000 and len(burst) == o.burst,
      "the sensor's file has the whole workload",
      "%d events in the file: %d of 200 programs, %d of 11 with awkward arguments, %d with the long argument, %d whose event is %d bytes, %d of %d new files" % (
          len(own), steady, len(odd), len(big), len(wide), wide_len, len(burst), o.burst))

# ---- what the receiver wrote --------------------------------------------------------------
# The receiver's file, one record per line: a JSON object from rsyslog's template (jsonf), or
# seven tab-separated fields from syslog-ng's (tsv). recs gets the sensor's messages. A
# message of the sensor that the receiver filed under another program name goes in with None
# and is counted as a lookalike. Lines of other programs are foreign and ignored. read_as
# notes under which program names the sensor's messages ended up, with a sample of the text.
recs, foreign, lookalike, read_as = [], 0, 0, {}
for line in open(o.parsed, encoding="utf-8", errors="replace"):
    line = line.rstrip("\n")
    if not line:
        continue
    if o.format == "jsonf":
        try:
            r = json.loads(line)
        except ValueError:
            lookalike += '"ReportId"' in line or "ReportId" in line
            continue
    else:
        f = line.split("\t", 6)
        if len(f) != 7:
            lookalike += "ReportId" in line
            continue
        r = dict(zip(("pri", "facility", "severity", "hostname", "app", "procid", "msg"), f))
    app = (r.get("app") or "").strip()
    if "ReportId" in (r.get("msg") or ""):
        read_as.setdefault(app, [0, (r.get("msg") or "").strip()[:70]])[0] += 1
    if app != "yelloweye":
        if "ReportId" in (r.get("msg") or "") or "ReportId" in (r.get("tag") or ""):
            lookalike += 1                       # the sensor's message, taken apart as something else
            recs.append((r, None))
        else:
            foreign += 1
        continue
    recs.append((r, True))

# The run with a header format the receiver is not set up for: three rows of information about
# how the messages were read, and no verdict.
if o.expect_other:
    how = "; ".join("program name %r for %d messages, whose text then starts: %s" % (a, n, t) for a, (n, t) in sorted(read_as.items(), key=lambda kv: -kv[1][0])[:2])
    row("INFO", "how the receiver read the messages", how or "no message of the sensor was written by the receiver")
    row("INFO", "what a query for the program name yelloweye would find", "%d of %d events" % (read_as.get("yelloweye", [0])[0], len(own)))
    try:
        first = next(l for l in open(o.forwarded, "rb").read().decode("utf-8", "replace").split("\n") if "ReportId" in l)[:110]
    except (OSError, StopIteration):
        first = "nothing"
    row("INFO", "what goes on to the agent's port", "a line starts: " + first)
    print("\n".join(rows))
    sys.exit(1 if failed else 0)

# Every message the receiver wrote. Is its text one JSON object with a ReportId (whole, or
# broken)? Was the header read as facility local0, severity info, program yelloweye, with the
# daemon's pid (hdr_bad if not)? Is it a duplicate? Does the object equal the file's event
# with that ReportId? A difference is accepted only where the sensor marked the event as
# shortened (cut_marked).
whole, broken, hdr_bad, got, dups, differs, cut_marked = 0, [], [], {}, 0, [], 0
for r, mine in recs:
    text = (r.get("msg") or "").strip()
    try:
        e = json.loads(text)
        if not isinstance(e, dict) or "ReportId" not in e:
            raise ValueError("no ReportId")
    except ValueError:
        broken.append(text[:60] + " ... " + text[-40:] if len(text) > 110 else text)
        continue
    whole += 1
    if mine is None or r.get("facility") != "local0" or r.get("severity") != "info" or str(r.get("procid")).strip() != str(o.pid):
        hdr_bad.append("app %r facility %r level %r pid %r" % (r.get("app"), r.get("facility"), r.get("severity"), r.get("procid")))
    rid = e["ReportId"]
    if rid in got:
        dups += 1
        continue
    got[rid] = e
    ref = own.get(rid)
    if ref is None:
        differs.append("ReportId %s is not in the file" % rid)
    elif e != ref:
        marked = any(str(v).endswith("...[truncated]") for v in e.values()) or '"Truncated":true' in str(e.get("AdditionalFields"))
        cut_marked += marked
        if not marked:
            k = next((k for k in ref if ref.get(k) != e.get(k)), "?")
            differs.append("ReportId %s differs in %s: %r, in the file %r" % (rid, k, str(e.get(k))[:50], str(ref.get(k))[:50]))

n_recv = len(recs)
if o.expect_cut:
    row("INFO", "messages longer than the receiver takes", "%d of %d messages did not arrive as one JSON object (first: %s)" % (len(broken), n_recv, broken[0] if broken else "none"))
else:
    check(not broken, "every message arrived whole, as one JSON object", "%d of %d whole%s" % (whole, n_recv, "; first broken: " + broken[0] if broken else ""))
check(not hdr_bad and not lookalike, "the receiver took every header apart as the sensor meant it: local0, info, program yelloweye, the daemon's pid",
      "%d messages, %d read differently%s; %d lines of other programs ignored" % (n_recv, len(hdr_bad) + lookalike, ": " + hdr_bad[0] if hdr_bad else "", foreign))
check(not differs, "every message is the same object as in the event file", "%d compared, %d shortened by the sensor and marked so, %d different%s" % (len(got), cut_marked, len(differs), ": " + differs[0] if differs else ""))
check(dups == 0, "nothing arrived twice", "%d duplicates" % dups)

# What did not arrive, against what the sensor counted as not handed over. Over a stream or a
# local socket nothing may be missing beyond that count. Over UDP, and in the run with messages
# longer than the receiver takes, the number is reported and not judged.
missing = set(own) - set(got)
burst_missing = len(burst - set(got))
detail = "%d of %d events arrived, %d missing (%d of them from the burst of %d); the sensor counted %d it could not hand over" % (
    len(got), len(own), len(missing), burst_missing, o.burst, counted)
if udp or o.expect_cut:
    row("INFO", "what did not arrive (nobody is told what a UDP receiver drops)" if udp else "what did not arrive", detail)
else:
    check(len(missing) <= counted, "nothing is missing that the sensor did not count", detail)

# The two events with a special shape: b, the program with the 100,000-byte argument, and w,
# the event too large for one message.
b = [got[e["ReportId"]] for e in big if e["ReportId"] in got]
w = [got[e["ReportId"]] for e in wide if e["ReportId"] in got]
if o.expect_cut:
    row("INFO", "the event that is larger than the receiver's limit", "arrived as an object: %s" % bool(w))
elif udp and not (b and w):
    # Over UDP it is chance whether these two messages are among those that arrive. Without both
    # there is nothing to check, and the run says so instead of having two rows fewer.
    row("INFO", "the two events with a special shape (the 100,000-byte argument, the event too large for one message)",
        "%d of 2 arrived this time, so their two checks are left out of this run" % (bool(b) + bool(w)))
else:
    af = json.loads(b[0].get("AdditionalFields") or "{}") if b else {}
    check(len(b) == 1 and b[0] == own[b[0]["ReportId"]] and len(cmd(b[0])) == 4095 and af.get("ArgvTruncated") is True and af.get("ArgvBytes", 0) > 100000,
          "the 100,000-byte argument arrived as the sensor records it: the first 4,095 bytes, marked as cut, with the real length",
          "arrived: %s; command line %d bytes; ArgvTruncated %s, ArgvBytes %s" % (bool(b), len(cmd(b[0])) if b else 0, af.get("ArgvTruncated"), af.get("ArgvBytes")))
    wl = len(json.dumps(w[0], ensure_ascii=True, separators=(",", ":"))) if w else 0
    check(len(w) == 1 and wl < 8000 and cmd(w[0]).endswith("...[truncated]") and (w[0].get("InitiatingProcessCommandLine") or "").endswith("...[truncated]") and shortened >= 1
          and all(w[0].get(k) == wide[0].get(k) for k in ("ReportId", "TimeGenerated", "ActionType", "ProcessId", "FileName", "AccountName")),
          "the event too large for one message was shortened by the sensor, not cut by the receiver: a valid object, long columns marked, the rest unchanged",
          "arrived: %s; %d bytes in the file, %d as received; command line ends with the mark: %s; SyslogShortened %d" % (bool(w), wide_len, wl, bool(w) and cmd(w[0]).endswith("...[truncated]"), shortened))
# The 11 awkward arguments have to arrive exactly as the file has them.
o_got = [got[e["ReportId"]] for e in odd if e["ReportId"] in got]
if not o.expect_cut and not udp:
    check(len(o_got) == 11 and all(g == own[g["ReportId"]] for g in o_got), "the 11 awkward arguments (semicolons, quotes, a line feed, control characters, UTF-8, bytes that are no text, a fake header) arrived unchanged",
          "%d of 11 arrived and equal the file's" % sum(1 for g in o_got if g == own[g["ReportId"]]))

# ---- the hop to the agent ------------------------------------------------------------------
# The copy the receiver forwarded with Azure Monitor Agent's configuration. Every line of the
# sensor's has to be priority 134 (local0, info), a header, and the same object the receiver
# wrote to its own file.
fwd_ok, fwd_bad, fwd_ids, first = 0, [], set(), ""
try:
    data = open(o.forwarded, "rb").read().decode("utf-8", "replace")
except OSError:
    data = ""
for line in data.split("\n"):
    if "yelloweye" not in line or "ReportId" not in line:
        continue
    first = first or line[:120]
    m = re.match(r"<134>(.*?) ?(\{.*\})\s*$", line, re.S)
    try:
        e = json.loads(m.group(2)) if m else None
    except ValueError:
        e = None
    if e is None or e.get("ReportId") not in got or (e != got[e["ReportId"]]):
        fwd_bad.append(line[:100])
        continue
    fwd_ok += 1
    fwd_ids.add(e["ReportId"])
if o.expect_cut:
    row("INFO", "forwarded with the agent's configuration", "%d lines carry the receiver's object unchanged, %d do not" % (fwd_ok, len(fwd_bad)))
else:
    check(not fwd_bad and len(fwd_ids) == len(got), "forwarded with the configuration Azure Monitor Agent installs: every message still the same object, one per line",
          "%d of %d forwarded unchanged, %d not%s; a line starts: %s" % (len(fwd_ids), len(got), len(fwd_bad), " (first: %s)" % fwd_bad[0] if fwd_bad else "", first[:70]))

print("\n".join(rows))
sys.exit(1 if failed else 0)
