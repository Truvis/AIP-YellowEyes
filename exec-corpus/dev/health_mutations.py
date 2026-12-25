#!/usr/bin/env python3
"""health_mutations.py <health-dir> <sentinel/tools>: does health_score.py notice a wrong query?

Plants one fault at a time in a copy of query_model.py (the Python models of the health
queries) and reruns health_score.py over the kept output of health.sh. Every fault must make
the score fail; one that survives means a query could be wrong without the test noticing.
Run health.sh first. Usage:
  python3 -I dev/health_mutations.py /var/lib/exec-corpus/health ../sentinel/tools
"""
import pathlib
import shutil
import subprocess
import sys
import tempfile

# Each entry replaces one piece of text in query_model.py, which has to occur exactly once.
# The first string says which query goes wrong and how.
HERE = pathlib.Path(__file__).resolve().parent
MUTATIONS = [  # (what goes wrong, text to find, replacement)
    ("gaps: range one short", "missing = (last - first + 1) - seen[(dev, boot)]", "missing = (last - first) - seen[(dev, boot)]"),
    ("gaps: a duplicate counts as two ids", "            seen[(dev, boot)] += 1\n", "            seen[(dev, boot)] += n\n"),
    ("gaps: sessions not kept apart", "        s = sessions.get((dev, boot))\n", "        s = next(iter(sessions.values()), None)\n"),
    ("gaps: no slack at the window edges", 'if lo - slack - repeats <= e["_t"] <= hi + slack:', 'if lo <= e["_t"] <= hi:'),
    ("gaps: newest events not left out", "    lo, hi = now - start, now - end\n    # let sessions", "    lo, hi = now - start, now\n    # let sessions"),
    ("gaps: a lost beginning is not seen", "        if began > lo + slack and k[1] not in elsewhere:\n", "        if False:\n"),
    ("gaps: the running time is believed after a suspend", "        if began > lo + slack and k[1] not in elsewhere:\n", "        if began > lo + slack:\n"),
    ("locate: a lost beginning is not named", "        ids.insert(0, 0)\n", "        pass\n"),
    ("locate: block starts one early", '"MissingFrom": prev + 1', '"MissingFrom": prev'),
    ("silence: threshold inverted", "        if seen < now - threshold:", "        if seen > now - threshold:"),
    ("silence: decided on the sensor's clock", 'h[1], last_arrived[h] if clock == "arrival" else e["_t"]', 'h[1], e["_t"]'),
    ("integrity: windowed on the sensor's clock", 'for e, d in _dropped(events, now, lookback, by_arrival=clock == "arrival"):', "for e, d in _dropped(events, now, lookback):"),
    ("integrity: scan limited to the lookback on the sensor's clock", 'inside = (e["_t"] > now - lookback - 2 * DAY and', 'inside = (e["_t"] > now - lookback and'),
    ("silence: oldest heartbeat instead of newest", 'or e["_t"] > last[host(e)]["_t"]):', 'or e["_t"] < last[host(e)]["_t"]):'),
    ("integrity: capacity loss treated as tampering", 'INTEGRITY = ("unaccounted",', 'INTEGRITY = ("rate_limit", "unaccounted",'),
    ("integrity: ring theft not reported", 'INTEGRITY = ("unaccounted", ', 'INTEGRITY = ('),
    ("integrity: failed self-check not reported", '"selfcheck_failed", "syscall_skipped", "object_mismatch", "proc_read_blocked")\nLOSS', '"syscall_skipped", "object_mismatch", "proc_read_blocked")\nLOSS'),
    ("integrity: faked syscall not reported", '"syscall_skipped", "object_mismatch", "proc_read_blocked")\nLOSS', '"object_mismatch", "proc_read_blocked")\nLOSS'),
    ("integrity: severity of ring theft is Low", 'severity = "High" if reason in', 'severity = "Low" if reason in'),
    ("integrity: process not carried", 'InitiatingProcessUniqueId=uniq, InitiatingProcessId=pid, InitiatingProcessFileName=name,', 'InitiatingProcessUniqueId=uniq, InitiatingProcessId=pid, InitiatingProcessFileName="",'),
    ("loss: counts reports, not events", 'g["Lost"] += tolong(d.get("Count")) or 0', 'g["Lost"] += 1'),
    ("loss: rate limiting left out", 'LOSS = ("ring_full", "rate_limit", ', 'LOSS = ("ring_full", '),
    ("rate-limited: wrong reason", '!= "rate_limit_started"', '!= "rate_limit"'),
    ("health: ring theft needs no attention", '            (gt0("Unaccounted"), "ring buffer read by another process"),\n', ""),
    ("health: failed self-check needs no attention", '            (gt0("SelfChecksFailed") or selfcheck == "file:FAILED", "self-check failed"),\n', ""),
    ("health: a sensor that runs degraded needs no attention", '            (missing["ProgramsMissing"] != "" and (missing["ActionsMissing"] != "" or missing["ActionsNeedAuditing"] == ""),\n             "runs degraded, cannot send: " + (missing["ActionsMissing"] or "(all event types still arrive)")),\n', ""),
    ("health: event types that need auditing are not mentioned", '            (missing["ActionsNeedAuditing"] != "" and tolong(h.get("AuditMessages")) == 0,\n             "nothing from the audit system yet; if auditing is off on the host, these cannot arrive: " + missing["ActionsNeedAuditing"]),\n', ""),
    ("health: degraded, but the event types are not named", '"runs degraded, cannot send: " + (missing["ActionsMissing"] or "(all event types still arrive)")', '"runs degraded"'),
    ("health: a sensor in a PID namespace of its own needs no attention", '            (pidns == "own" and lookups == "off", "runs in a PID namespace of its own: programs of the host that were already running have no name or history"),\n', ""),
    ("health: a PID namespace of its own is reported even when the host's /proc is given", 'pidns == "own" and lookups == "off"', 'pidns == "own"'),
    ("health: a broken log needs no attention", '            (gt0("LogBroken"), "its own log is not being written: restart the service to reconnect it"),\n', ""),
    ("health: dropped log lines are taken for a broken log", '(gt0("LogBroken"), "its own log is not being written', '(gt0("LogLinesDropped"), "its own log is not being written'),
    ("health: the snapshot mode of an older sensor is lost", 'snapshot = tostring(h.get("Snapshot")) or tostring(kern.get("snapshot"))', 'snapshot = tostring(h.get("Snapshot"))'),
    ("silence: the loader's exit code is not carried", '"KernExitCode": tolong(af(e).get("KernExitCode")),', '"KernExitCode": None,'),
    ("silence: the loader's reason is not carried", '"KernError": tostring(af(e).get("KernError")),', '"KernError": "",'),
    ("health: rate limiting raises attention", '(gt0("KernelDropped"), "kernel dropped records"),', '(gt0("KernelDropped") or gt0("RateLimited"), "kernel dropped records"),'),
    ("syslog: semicolon removal not modelled", '"SyslogMessage": m.group(6).replace(";", "")', '"SyslogMessage": m.group(6)'),
    ("syslog parser: wrong process name", 'if r["ProcessName"] != "yelloweye":', 'if r["ProcessName"] != "yelloweyed":'),
    ("syslog parser: numbers become strings", '    if typ in ("long", "int"):\n        return tolong(v)', '    if typ in ("long", "int"):\n        return str(v)'),
]


# main: health_score.py has to pass on the unchanged model first. Then, for every fault, a
# copy of the model with the fault goes into a temporary tools directory (with table.json one
# level above it, where the model looks for it) and the score is run against that copy with
# --no-report, so that the real result file is not overwritten. A fault is caught if the score
# exits with 1 and prints a FAIL line. A score that crashes has not caught anything.
def main():
    data, tools = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    score = HERE.parent / "telemetry" / "health_score.py"
    source = (tools / "query_model.py").read_text()
    ok = subprocess.run([sys.executable, "-I", str(score), str(data), str(tools), "--no-report"], capture_output=True, text=True, check=False)
    if ok.returncode != 0:
        print("health_score.py fails on the unchanged model: run health.sh first")
        return 2
    caught = 0
    with tempfile.TemporaryDirectory() as tmp:
        tmp = pathlib.Path(tmp)
        shutil.copy(tools.parent / "table.json", tmp / "table.json")
        (tmp / "tools").mkdir()
        for what, old, new in MUTATIONS:
            if source.count(old) != 1:
                print(f"INVALID  {what}: the text to change occurs {source.count(old)} times")
                continue
            (tmp / "tools" / "query_model.py").write_text(source.replace(old, new))
            r = subprocess.run([sys.executable, "-I", str(score), str(data), str(tmp / "tools"), "--no-report"],
                               capture_output=True, text=True, check=False)
            fails = [x for x in r.stdout.splitlines() if x.startswith("FAIL")]
            if r.returncode == 1 and fails:
                caught += 1
                print(f"caught   {what}: {fails[0][:110]}")
            else:
                print(f"SURVIVED {what}" + (f" (the score crashed: {r.stderr.strip().splitlines()[-1][:100]})" if r.returncode not in (0, 1) else ""))
    print(f"\n{caught} of {len(MUTATIONS)} faults caught")
    return 0 if caught == len(MUTATIONS) else 1


if __name__ == "__main__":
    sys.exit(main())
