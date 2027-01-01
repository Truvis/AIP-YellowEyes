#!/usr/bin/env python3
"""lifecycle_score.py <dir> <rounds> <seed>: score what sensor-lifecycle.sh recorded.

Part 1: every start-and-end round must leave nothing behind and only sound output.
Part 2: descriptors and memory of a sensor under load must not grow.
Part 3: with --verify-entry a stop must not make calls look faked.
Writes <dir>/lifecycle-results.md; exit 1 on any failure.
"""
import collections
import glob
import json
import pathlib
import statistics
import sys
from datetime import datetime

# The three arguments. ORDERLY: the ways of ending in which the daemon gets a signal it
# handles and has the time to write its stop heartbeat.
base, rounds, seed = pathlib.Path(sys.argv[1]), int(sys.argv[2]), sys.argv[3]
ORDERLY = ("term", "int", "hup", "pause-term", "usr-term")
rows, fails = [], 0


# check records one row; fails counts the failures.
def check(part, what, ok, detail):
    global fails
    fails += not ok
    rows.append((part, what, "PASS" if ok else "FAIL", detail))


# A line that is not JSON is tolerated in exactly one case, which the third value tells: it is
# the only bad line and it is the last one. That is what a daemon leaves that was killed in
# the middle of a write.
def read(d):
    """events, number of lines that are not JSON, whether only the last line is bad"""
    events, bad, lines = [], 0, []
    for path in sorted(glob.glob(str(d / "events" / "events-*.json"))):
        with open(path, "rb") as fh:
            lines += [x for x in fh.read().split(b"\n") if x]
    for i, line in enumerate(lines):
        try:
            events.append(json.loads(line))
        except ValueError:
            bad += 1
            last_only = i == len(lines) - 1
    return events, bad, (bad == 1 and last_only)


# ---- part 1 --------------------------------------------------------------------------------
# Part 1: one line of rounds.tsv per round, as sensor-lifecycle.sh wrote it. p collects what
# is wrong with a round; problems collects the rounds that have anything in p.
problems, by_way, started_n, early = [], collections.Counter(), 0, 0
for line in (base / "rounds.tsv").read_text().splitlines():
    i, way, ms, exited, kern, left, code, k = line.split("\t")
    ms, left, code = int(ms), int(left), int(code)
    by_way[way] += 1
    events, bad, torn_tail = read(base / f"r{i}")
    # beats: the Reason of every heartbeat of the round, in file order. A round that was ended
    # before its start heartbeat is not held to the rules about a goodbye.
    beats = [json.loads(e["AdditionalFields"]).get("Reason") for e in events if e["ActionType"] == "SensorHeartbeat"]
    started = "start" in beats
    started_n += started
    early += not started
    p = []
    # The rules. For every round: both processes gone in time, no map left, every line JSON (but
    # for the torn last line after SIGKILL), ReportId 1 to N in file order. For a round that
    # lasted a full second: the start heartbeat is there. For an orderly end: the last event is
    # the stop heartbeat and the exit code is 0. For an end through the loader: the last heartbeat
    # says stop or kern_exit.
    if exited != "yes":
        p.append("the daemon did not end within 10 s")
    if kern != "yes":
        p.append("ye-kern outlived the daemon by 5 s")
    if left:
        p.append(f"{left} ye_ maps left in the kernel")
    if bad and not (way == "kill-daemon" and torn_tail):
        p.append(f"{bad} line(s) that are not JSON")
    ids = [e["ReportId"] for e in events]
    if ids != list(range(1, len(ids) + 1)):
        p.append("ReportId is not 1..N in file order")
    if ms >= 1000 and not started:
        p.append("no start heartbeat after a full second")
    if started and way in ORDERLY and (beats[-1] != "stop" or events[-1]["ActionType"] != "SensorHeartbeat"):
        p.append(f"no goodbye heartbeat after {way} (last: {beats[-1]})")
    if started and way in ("term-kern", "hup-kern", "kill-kern") and k != "none" and beats[-1] not in ("stop", "kern_exit"):
        p.append(f"no closing heartbeat after {way} (last: {beats[-1]})")
    if started and way in ORDERLY and code != 0:
        p.append(f"exit status {code} after {way}")
    if p:
        problems.append(f"round {i} ({way} after {ms} ms): " + "; ".join(p))
check("chaos", f"{rounds} rounds: nothing left behind, output sound, goodbye written", not problems,
      f"seed {seed}; ways: {dict(sorted(by_way.items()))}; {started_n} rounds got as far as the start heartbeat, {early} were ended before it"
      + ("; " + " / ".join(problems[:4]) if problems else ""))

# ---- part 2 --------------------------------------------------------------------------------
# Part 2. A sample is: label, time, the daemon's descriptors and memory, the loader's
# descriptors and memory. The first two samples under load are the warm-up and are left out.
# third is the size of the first and of the last third of the load samples, which are compared.
samples = [line.split("\t") for line in (base / "soak" / "samples.tsv").read_text().splitlines()]
loadp = [(int(a[2]), int(a[3]), int(a[4]), int(a[5])) for a in samples if a[0] == "load"][2:]     # skip the warm-up
idle = [(int(a[2]), int(a[3]), int(a[4]), int(a[5])) for a in samples if a[0] == "idle"]
third = max(1, len(loadp) // 3)


# med: the median of one column of the samples.
def med(seq, col):
    return statistics.median(x[col] for x in seq)


# Descriptors: the daemon's count may move by at most 2 over the whole run and may end at most
# 1 above where it began. The loader's may not move at all.
dfd = [x[0] for x in loadp + idle]
kfd = [x[2] for x in loadp + idle]
check("soak", "open descriptors do not grow", max(dfd) - min(dfd) <= 2 and max(kfd) == min(kfd) and dfd[-1] <= dfd[0] + 1,
      f"yelloweyed {min(dfd)} to {max(dfd)}, ye-kern {min(kfd)} to {max(kfd)} over {len(dfd)} samples")
# Memory (VmRSS, in kB): the median of the last third of the load against the median of the
# first third. The daemon may grow by 30 % plus 4 MB, the loader by 10 % plus 1 MB.
d0, d1 = med(loadp[:third], 1), med(loadp[-third:], 1)
k0, k1 = med(loadp[:third], 3), med(loadp[-third:], 3)
check("soak", "memory does not grow under steady load", d1 <= d0 * 1.3 + 4096 and k1 <= k0 * 1.1 + 1024,
      f"yelloweyed RSS {d0 / 1024:.1f} MB early, {d1 / 1024:.1f} MB late, {idle[-1][1] / 1024:.1f} MB after the load; "
      f"ye-kern {k0 / 1024:.1f} MB early, {k1 / 1024:.1f} MB late")
# The process cache, from the CacheSize of the heartbeats: at least four heartbeats, a peak
# above the final value, and a final value within 40 entries of the first.
events, bad, _ = read(base / "soak")
beats = [json.loads(e["AdditionalFields"]) for e in events if e["ActionType"] == "SensorHeartbeat"]
sizes = [b.get("CacheSize", 0) for b in beats]
check("soak", "the process cache shrinks again when the load stops", len(sizes) >= 4 and sizes[-1] <= sizes[0] + 40 and max(sizes) > sizes[-1],
      f"CacheSize {sizes[0]} at start, {max(sizes)} at most, {sizes[-1]} at the end; evictions {beats[-1].get('CacheEvictions')}")
# The last heartbeat has to be the stop heartbeat and report nothing lost; no bad line; no
# hole in ReportId.
last = beats[-1]
ids = [e["ReportId"] for e in events]
clean = all(last.get(k) == 0 for k in ("KernelDropped", "Unaccounted", "DecodeErrors", "OutputErrors", "SelfChecksFailed"))
check("soak", "nothing lost, every self-check passed", clean and bad == 0 and ids == list(range(1, len(ids) + 1)) and last.get("Reason") == "stop",
      f"{len(events)} events; KernelDropped {last.get('KernelDropped')}, Unaccounted {last.get('Unaccounted')}, DecodeErrors {last.get('DecodeErrors')}, "
      f"OutputErrors {last.get('OutputErrors')}, self-checks passed {last.get('SelfChecksPassed')}, failed {last.get('SelfChecksFailed')}, rate limited {last.get('RateLimited')}")

# Part 3: calls that end while the sensor stops are not reported as faked. At the start one can be: it was under
# way when the programs were attached, and nobody can say how it began. So the first tenth of a second is shown
# and not judged.
when = lambda e: datetime.fromisoformat(e["TimeGenerated"].replace("Z", "+00:00"))
at_start = at_stop = seen = 0
for d in sorted(base.glob("verify/*")):
    ev = [json.loads(x) for f in sorted(glob.glob(f"{d}/events/*.json")) for x in open(f, errors="replace") if x.rstrip().endswith("}")]
    first = min((when(e) for e in ev), default=None)
    seen += sum(e["ActionType"] in ("FileCreated", "FileDeleted") for e in ev) > 100
    for e in ev:
        if e["ActionType"] == "SensorDropped" and json.loads(e["AdditionalFields"]).get("Reason") == "syscall_skipped":
            if (when(e) - first).total_seconds() > 0.1:
                at_stop += 1
            else:
                at_start += 1
check("verify-entry", "ten stops under a steady flow of calls: none is taken for faked", seen == 10 and not at_stop,
      f"{seen} of 10 rounds with events; false reports at the stop: {at_stop}; at the start, about calls already under way: {at_start}")

# The report, with the rounds that had problems listed below the table, and the same on stdout.
count = {s: sum(1 for r in rows if r[2] == s) for s in ("PASS", "FAIL")}
out = ["# Sensor lifecycle", "", f"**{len(rows)} checks: {count['PASS']} pass, {count['FAIL']} fail.**", "", "| Part | Check | Result | Detail |", "|---|---|---|---|"]
out += [f"| {a} | {b} | {c} | {d.replace('|', '/')} |" for a, b, c, d in rows]
if problems:
    out += ["", "## Rounds with problems", ""] + [f"- {p}" for p in problems]
(base / "lifecycle-results.md").write_text("\n".join(out) + "\n")
for a, b, c, d in rows:
    print(f"{c:4} {a}: {b}: {d}")
for p in problems[:12]:
    print("   ", p)
print(f"\n{len(rows)} checks: {count['PASS']} pass, {count['FAIL']} fail")
sys.exit(1 if fails else 0)
