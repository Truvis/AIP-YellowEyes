#!/usr/bin/env python3
"""stress_score.py <dir>: score the three runs of stress.sh.

For each run it reads what the load generators say they did (load.jsonl) and what the sensor
wrote, and checks the books: for every event type, written + reported lost must equal done.
"""
# (The docstring says three runs. stress.sh has a fourth, "swarm", which is scored at the end
# of main() when its directory exists.)
import collections
import os
import glob
import json
import pathlib
import sys

# The event types of the file module. They are the ones the rate limit applies to, and the
# ones that have to stay out of the ring's reserve.
FILE_KINDS = ("FileCreated", "FileModified", "FileDeleted", "FileRenamed", "FileModeChanged", "FileOwnerChanged", "FileCapabilitiesChanged", "SensitiveFileRead")


# load returns a run's events (with "_af", the decoded AdditionalFields) and what the load
# generators printed, by their "load" name: files, exec or swarm.
def load(d):
    ev = []
    for f in sorted(glob.glob(str(d / "events" / "events-*.json"))):
        with open(f, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    e = json.loads(line)
                    e["_af"] = json.loads(e["AdditionalFields"]) if e.get("AdditionalFields") else {}
                    ev.append(e)
    did = {}
    for line in (d / "load.jsonl").read_text().splitlines():
        x = json.loads(line)
        did[x["load"]] = x
    return ev, did


# lost comes from the ByKind member of the SensorDropped events: the loss per event type, for
# each reason. written counts the events of the flooding process by type. The third value says
# whether ReportId runs from 1 to N without a hole. The last is the AdditionalFields of the
# last heartbeat, which is the stop heartbeat and carries the totals.
def books(ev, did):
    """written and lost per ActionType, and the usual integrity checks"""
    lost = collections.defaultdict(collections.Counter)      # reason -> kind -> n
    for e in ev:
        if e["ActionType"] == "SensorDropped" and isinstance(e["_af"].get("ByKind"), dict):
            for k, v in e["_af"]["ByKind"].items():
                lost[e["_af"]["Reason"]][k] += v
    fpid = did["files"]["pid"]
    written = collections.Counter(e["ActionType"] for e in ev if e.get("InitiatingProcessId") == fpid)
    ids = sorted(e["ReportId"] for e in ev)
    beat = [e for e in ev if e["ActionType"] == "SensorHeartbeat"][-1]["_af"]
    return written, lost, ids == list(range(1, len(ids) + 1)), beat


def adds_up(got, done):
    """Exactly, on a quiet host. What is lost is counted for the whole host, so where others work at the same time
    (XC_BUSY_HOST=1, the runners of GitHub) it can be some more. Never less: that would be loss nobody was told of."""
    return got == done or (os.environ.get("XC_BUSY_HOST") == "1" and done < got <= done + max(20, done // 100))


def main():
    base = pathlib.Path(sys.argv[1])
    rows, fails = [], 0

    # check records one row. info=True turns a failure into INFO.
    def check(run, name, ok, detail, info=False):
        nonlocal fails
        rows.append((run, name, "PASS" if ok else ("INFO" if info else "FAIL"), detail))
        fails += (not ok and not info)

    # The first three runs share the bookkeeping: for creations and for removals, what was written
    # plus what was reported lost (to the rate limit or to a full ring) is exactly what the
    # process did. Not about right: exactly.
    for run in ("ratelimit", "stalled", "noreserve"):
        ev, did = load(base / run)
        written, lost, contiguous, beat = books(ev, did)
        f = did["files"]
        for kind, done in (("FileCreated", f["created"]), ("FileDeleted", f["deleted"])):
            rate, ring = lost["rate_limit"][kind], lost["ring_full"][kind]
            check(run, f"{kind}: written + lost = done", adds_up(written[kind] + rate + ring, done),
                  f"{written[kind]} written + {rate} rate limited + {ring} ring full = {written[kind] + rate + ring}; the process did {done}")
        check(run, "ReportId has no gap", contiguous, f"{len(ev)} events")
        check(run, "nothing unaccounted, no decode or output errors",
              beat.get("Unaccounted") == 0 and beat.get("DecodeErrors") == 0 and beat.get("OutputErrors") == 0,
              f"Unaccounted {beat.get('Unaccounted')}, DecodeErrors {beat.get('DecodeErrors')}, OutputErrors {beat.get('OutputErrors')}")
        # The rate limit. The process is named in a rate_limit_started event. The number of events
        # written lies between the burst (2000) and the burst plus 30 seconds at the rate (500 a
        # second), which shows that the limit opened and then held. And the ring never filled.
        if run == "ratelimit":
            named = [e for e in ev if e["ActionType"] == "SensorDropped" and e["_af"].get("Reason") == "rate_limit_started"
                     and e.get("InitiatingProcessId") == f["pid"]]
            check(run, "the process that hit the limit is named", len(named) >= 1,
                  f"{len(named)} rate_limit_started event(s) for pid {f['pid']} ({named[0].get('InitiatingProcessFileName') if named else 'none'})")
            through = sum(written[k] for k in FILE_KINDS)
            check(run, "the limit let the burst through and then held", lost["rate_limit"]["FileCreated"] > 0 and 2000 <= through <= 2000 + 500 * 30,
                  f"{through} file events written (burst 2000, then 500 per second; creates and deletes share one budget per process)")
            check(run, "no ring-full loss at default settings", sum(sum(c.values()) for r, c in lost.items() if r == "ring_full") == 0, "")
        else:
            # The stalled reader. x is what flood_exec printed. execs and exits count the process events
            # of the programs it ran; nonfile is ring-full loss of anything that is not a file event.
            x = did["exec"]
            execs = sum(1 for e in ev if e["ActionType"] == "ProcessCreated" and e.get("InitiatingProcessId") == x["pid"])
            exits = sum(1 for e in ev if e["ActionType"] == "ProcessExited" and e.get("InitiatingProcessId") == x["pid"])
            nonfile = {k: v for k, v in lost["ring_full"].items() if k not in FILE_KINDS}
            check(run, "file events were dropped (the ring did fill)", lost["ring_full"]["FileCreated"] > 0, f"ring high water {beat.get('RingHighWater')} of {beat.get('RingBytes')} bytes")
            # With the reserve, a ring full of file events costs no process event. Without it (the else
            # branch) process events are lost too. If a run happens to lose none, that row is INFO, not a
            # failure; what is lost has to be in the sensor's count in either case.
            if run == "stalled":
                check(run, "no process event lost while the ring was full of file events", execs == x["execs"] and exits == x["execs"] and not nonfile,
                      f"{execs} ProcessCreated and {exits} ProcessExited of {x['execs']} programs run; non-file records dropped: {nonfile or 'none'}")
            else:
                check(run, "without the reserve, process events are lost too", execs < x["execs"],
                      f"{execs} ProcessCreated of {x['execs']} programs run; dropped by kind: {dict(lost['ring_full'])}", info=execs >= x["execs"])
                # the load generator's own start falls into the same window when its event is missing too
                own = 0 if any(e["ActionType"] == "ProcessCreated" and e.get("ProcessId") == x["pid"] for e in ev) else 1
                check(run, "and that loss is counted as well", adds_up(nonfile.get("ProcessCreated", 0) + execs, x["execs"] + own),
                      f"{execs} written + {nonfile.get('ProcessCreated', 0)} counted lost = {execs + nonfile.get('ProcessCreated', 0)}; "
                      f"{x['execs']} programs run" + (" plus the load generator itself" if own else ""))
    # The fourth run. The swarm's processes are the children of the ye-acts that printed the
    # line, so their events are found by the parent's process id.
    if (base / "swarm" / "load.jsonl").exists():
        run = "swarm"
        ev, did = load(base / run)
        sw = did["swarm"]
        lost = collections.defaultdict(collections.Counter)
        for e in ev:
            if e["ActionType"] == "SensorDropped" and isinstance(e["_af"].get("ByKind"), dict):
                for k, v in e["_af"]["ByKind"].items():
                    lost[e["_af"]["Reason"]][k] += v
        mine = [e for e in ev if e.get("InitiatingProcessParentId") == sw["pid"]]
        written = collections.Counter(e["ActionType"] for e in mine)
        for kind, done in (("FileCreated", sw["created"]), ("FileDeleted", sw["deleted"])):
            rate, ring = lost["rate_limit"][kind], lost["ring_full"][kind]
            check(run, f"{kind}: written + lost = done", adds_up(written[kind] + rate + ring, done),
                  f"{written[kind]} written + {rate} rate limited + {ring} ring full = {written[kind] + rate + ring}; {sw['procs']} processes did {done}")
        ids = sorted(e["ReportId"] for e in ev)
        beat = [e for e in ev if e["ActionType"] == "SensorHeartbeat"][-1]["_af"]
        check(run, "ReportId has no gap", ids == list(range(1, len(ids) + 1)), f"{len(ev)} events")
        check(run, "nothing unaccounted, no decode or output errors",
              beat.get("Unaccounted") == 0 and beat.get("DecodeErrors") == 0 and beat.get("OutputErrors") == 0,
              f"Unaccounted {beat.get('Unaccounted')}, DecodeErrors {beat.get('DecodeErrors')}, OutputErrors {beat.get('OutputErrors')}")
        exits = sum(1 for e in ev if e["ActionType"] == "ProcessExited" and e.get("InitiatingProcessId") == sw["pid"])
        check(run, "every process of the swarm has its exit event", exits == sw["procs"], f"{exits} ProcessExited of {sw['procs']} processes")
        named = {e.get("InitiatingProcessId") for e in ev if e["ActionType"] == "SensorDropped" and e["_af"].get("Reason") == "rate_limit_started"
                 and e.get("InitiatingProcessParentId") == sw["pid"]}
        check(run, "each process that hit the limit is named", len(named) == sw["procs"], f"{len(named)} of {sw['procs']} processes named in rate_limit_started")
        # per: file events written per process. With --rate 20 --burst 100 a process gets the burst
        # and then 20 a second; the bound allows 15 seconds of that. The row states the amplification
        # as what it is: the limit bounds a process, not an account.
        through = written["FileCreated"] + written["FileDeleted"]
        per = through / max(sw["procs"], 1)
        check(run, "the limit is per process: a swarm gets one burst each", 100 <= per <= 100 + 20 * 15,
              f"{through} file events written by {sw['procs']} processes, {per:.0f} each (burst 100, then 20 per second): "
              f"{sw['procs']} times what one process gets. Known and by design; --rate and --burst bound a process, not a user")
    # The report, and the same table on stdout.
    md = ["# Loss accounting under pressure", "", "| Run | Check | Result | Detail |", "|---|---|---|---|"]
    md += [f"| {r} | {n} | {s} | {d} |" for r, n, s, d in rows]
    text = "\n".join(md) + "\n"
    (base / "stress-results.md").write_text(text)
    print(text)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
