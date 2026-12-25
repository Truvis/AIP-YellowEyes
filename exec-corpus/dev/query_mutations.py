#!/usr/bin/env python3
"""query_mutations.py [<health-dir>] [--only TEXT]: do the tests of the queries notice a wrong query?

Plants one fault at a time in a copy of the .kql files and runs what judges them:
  1. the health queries: telemetry/query_cross_check.py --only that query, over the output that
     health.sh kept in <health-dir>. Left out without that argument.
  2. the hunting queries and those with direct tests (sensor-config, smoke-test, defender-union,
     reportid-gaps-locate, the views): sentinel/tools/kqlcheck/hunting_test.js and query_test.js.
     The faults for the hunting queries are made by rule: every condition line is taken out, and
     every branch of a case() is made one that never applies.
--only plants the faults of the files whose name has TEXT in it. The whole takes seven minutes.
Every fault has to be caught. One that survives is a line of a query that no test needs.

  python3 -I dev/query_mutations.py /var/lib/exec-corpus/health

Needs node and node_modules in sentinel/tools/kqlcheck.
"""
import argparse
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

KIT = pathlib.Path(__file__).resolve().parent.parent.parent
SENTINEL = KIT / "sentinel"
CROSS = KIT / "exec-corpus" / "telemetry" / "query_cross_check.py"

# (file below sentinel, what goes wrong, text to find, replacement). The text has to be there once.
HEALTH = [
    ("queries/reportid-gaps.kql", "the newest events are not left out", "let end = ago(15m);", "let end = ago(0m);"),
    ("queries/reportid-gaps.kql", "the range is one short", "(LastId - FirstId + 1)", "(LastId - FirstId)"),
    ("queries/reportid-gaps.kql", "a duplicate counts as an id", "Seen = count(), DuplicateRows", "Seen = sum(Copies), DuplicateRows"),
    ("queries/reportid-gaps.kql", "the running time is believed after a suspend", " and SensorBootId !in (elsewhere)", ""),
    ("queries/reportid-gaps.kql", "a lost beginning is not seen", ", 1, FirstId);", ", FirstId, FirstId);"),
    ("queries/reportid-gaps.kql", "repeats decide about the range", '    | where not(AdditionalFields has "RepeatCount")\n', ""),
    ("queries/reportid-gaps.kql", "repeats beside the window are not looked for", "((start - slack - repeats) .. (end + slack))", "((start - slack) .. (end + slack))"),
    ("queries/reportid-gaps-locate.kql", "a step of two is no hole", "ReportId - PrevId > 1", "ReportId - PrevId > 2"),
    ("queries/reportid-gaps-locate.kql", "the block ends one late", "MissingTo = ReportId - 1", "MissingTo = ReportId"),
    ("queries/sensor-silence.kql", "decided on the clock of the sensor", "Arrived = ingestion_time()", "Arrived = TimeGenerated"),
    ("queries/sensor-silence.kql", "the threshold is an hour", "ago(15m)", "ago(1h)"),
    ("queries/sensor-silence.kql", "hosts without a DeviceId are one", "by DeviceId, DeviceName", "by DeviceId"),
    ("queries/sensor-health.kql", "no ring buffer is a full one", "iff(tolong(h.RingBytes) > 0, ", "iff(true, "),
    ("queries/sensor-health.kql", "the oldest heartbeat instead of the newest", "arg_max(TimeGenerated", "arg_min(TimeGenerated"),
    ("queries/sensor-health.kql", "rate limiting raises attention", "iff(KernelDropped > 0,", "iff(KernelDropped > 0 or RateLimited > 0,"),
    ("queries/sensor-health.kql", "the failed self-check of now is not seen", ' or SelfCheck == "file:FAILED"', ""),
    ("queries/sensor-integrity.kql", "decided on the clock of the sensor", "ingestion_time() > ago(lookback)", "TimeGenerated > ago(lookback)"),
    ("queries/sensor-integrity.kql", "a row that arrived twice counts twice", "| summarize arg_min(TimeGenerated, *) by SensorBootId, ReportId\n", ""),
    ("queries/sensor-integrity.kql", "blocked reads of /proc are not reported", ', "object_mismatch", "proc_read_blocked")', ', "object_mismatch")'),
    ("queries/sensor-integrity.kql", "a report without About gives an empty one", "make_set_if(tostring(d.About), isnotempty(d.About), 16)", "make_set(tostring(d.About), 16)"),
    ("queries/sensor-loss.kql", "reports are counted, not what they count", "Lost = sum(tolong(d.Count))", "Lost = count()"),
    ("queries/sensor-loss.kql", "a loss on output is not reported", '"rate_limit", "output",', '"rate_limit",'),
    ("queries/sensor-loss.kql", "a row that arrived twice counts twice", "| summarize arg_min(TimeGenerated, *) by SensorBootId, ReportId\n", ""),
    ("queries/sensor-rate-limited.kql", "another reason", '"rate_limit_started"', '"rate_limit"'),
    ("queries/sensor-rate-limited.kql", "the largest number last", "by Times desc", "by Times asc"),
]
DIRECT = [
    ("queries/sensor-missing.kql", "the names are compared as they are", "by Machine = tolower(tostring(split(DeviceName, \".\")[0]))", "by Machine = DeviceName"),
    ("queries/sensor-missing.kql", "silent sensors are not missed", " or LastSensorHeartbeat < ago(silent)", ""),
    ("queries/sensor-missing.kql", "Windows machines are missed", "    | where OSType == \"Linux\"\n", ""),
    ("queries/sensor-config.kql", "the fleet is counted by the file alone", "count() by Config, Profile, ActionsOff, Modules;", "count() by Config, Profile = \"balanced\", ActionsOff, Modules;"),
    ("queries/sensor-config.kql", "changes of the profile do not count", "                    and Profile == prev(Profile) and ", "                    and "),
    ("queries/sensor-config.kql", "hosts are mixed", "DeviceId == prev(DeviceId) and DeviceName == prev(DeviceName) and ", ""),
    ("queries/sensor-config.kql", "Since is the first time", "Since = max(FirstSeen)", "Since = min(FirstSeen)"),
    ("queries/sensor-config.kql", "the first settings are shown as the present ones", "arg_max(LastSeen", "arg_min(LastSeen"),
    ("queries/sensor-config.kql", "sensors without a configuration file are listed", "| where isnotempty(Config) ", "| where true "),
    ("queries/reportid-gaps-locate.kql", "the host is not looked at", "where DeviceName == device and ", "where "),
    ("queries/reportid-gaps-locate.kql", "the session is not looked at", " and SensorBootId == boot;", ";"),
    ("queries/reportid-gaps-locate.kql", "every session begins inside the lookback", "iff(started > ago(lookback), 0, long(null))", "0"),
    ("queries/smoke-test.kql", "the delay the wrong way round", "ingestion_time() - TimeGenerated", "TimeGenerated - ingestion_time()"),
    ("queries/smoke-test.kql", "rows are counted as hosts", "dcount(DeviceName)", "count()"),
    ("queries/smoke-test.kql", "old rows count", "| where TimeGenerated > ago(2h)\n", ""),
    ("queries/defender-union.kql", "programs that ended are listed", ' and ActionType == "ProcessCreated"', ""),
    ("queries/defender-union.kql", "one side is not cut to the day", "    (DeviceProcessEvents\n     | where Timestamp > ago(1d)\n", "    (DeviceProcessEvents\n"),
    ("functions/LinuxDeviceFileEvents.kql", "an event type is in no view", '"FileCapabilitiesChanged", "SensitiveFileRead"', '"FileCapabilitiesChanged"'),
    ("functions/LinuxDeviceEvents.kql", "an event type is in two views", '"LogonFailed", "LogonSessionEnded",', '"LogonFailed",'),
    ("functions/LinuxDeviceTimeline.kql", "another host", "| where DeviceName == device\n", ""),
]
# Lines that save the engine work and change no result, as text of the line: what they let through, a
# later line decides on again.
SAVES_WORK = [
    '| where ActionType in ("FileModified", "NamespaceChanged", "FileSystemMounted", "KernelModuleLoaded", "UnixSocketConnected", "FileOpenedByHandle", "RawDeviceOpened")',   # the case() names each type
    '| where ActionType in ("ProcessMemoryRead", "SensitiveFileRead")',
    '| where ActionType == "RawDeviceOpened"',                                                                  # no other event has open flags and a device
    '| where ActionType == "FileTimesChanged"',                                                                 # no other has a ModificationTime
    '| where ActionType in ("AuditConfigChanged", "SecurityPolicyChanged", "ProcessSignaled")',
    '| where ActionType in ("FileDeleted", "FileModified", "FileRenamed", "FileCreated")',
    '| where ActionType in ("ProcessTraced", "ProcessMemoryWritten", "FileModified")',
    '| where ActionType == "ProcessCreated"',                                                                   # an ended program has no command line
    '| where ActionType == "SensorHeartbeat"',                                                                  # any event says that the host was there
    '| where Recent',                                                                                           # what is not recent is known
]


# by_rule makes the faults of a hunting query: (what, the changed text).
def by_rule(text):
    lines = text.split("\n")
    code = [i for i, x in enumerate(lines) if x.strip() and not x.lstrip().startswith("//")]
    for i in code:
        x = lines[i].strip()
        if x in SAVES_WORK:
            continue
        if x.startswith("| where "):
            end = ";" if x.endswith(";") else ""
            yield f"line {i + 1} taken out: {x}", "\n".join([*lines[:i], lines[i][: len(lines[i]) - len(x)] + "| where true" + end if end else "", *lines[i + 1:]])
        # A branch of a case() stands on a line of its own: a condition, a comma, a value, a comma. The
        # condition goes in front of the first comma that is outside of parentheses and quotes.
        elif lines[i].startswith("    ") and x.endswith(",") and re.match(r'(FolderPath|FileName|FileMode|ActionType|InitiatingProcess\w+|IsMemfdExec|IsLoaderExec|Script|Argument|not\(|isnotempty\()', x):
            yield f"line {i + 1} never applies: {x}", "\n".join([*lines[:i], "    false and (" + condition(x) + ")" + x[len(condition(x)):], *lines[i + 1:]])


def condition(x):
    depth, quote = 0, ""
    for n, c in enumerate(x):
        if quote:
            quote = "" if c == quote else quote
        elif c in "\"'":
            quote = c
        elif c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif c == "," and depth == 0:
            return x[:n]
    return x


def run(args, tmp):
    r = subprocess.run(args, capture_output=True, text=True, check=False, env=dict(os.environ, TMPDIR=str(tmp)))
    return r.returncode, [x for x in (r.stdout + r.stderr).splitlines() if x.startswith("FAIL")], r.stderr


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    ap.add_argument("health", nargs="?")
    ap.add_argument("--only", default="", metavar="TEXT")
    opt = ap.parse_args()
    caught = total = 0

    def judge(what, args, tmp):
        nonlocal caught, total
        total += 1
        code, fails, err = run(args, tmp)
        if code == 1 and fails:
            caught += 1
            print(f"caught   {what[:150]}: {fails[0][5:120]}", flush=True)
        else:
            print(f"SURVIVED {what}" + ("" if code in (0, 1) else f" (no verdict: {err.strip()[-200:]})"), flush=True)

    with tempfile.TemporaryDirectory(prefix="query-mutations-") as t:
        tmp = pathlib.Path(t)
        # A copy of what the tests read, with the library beside it as a link.
        shutil.copytree(SENTINEL, tmp / "kit" / "sentinel", ignore=shutil.ignore_patterns("node_modules", "__pycache__"))
        for doc in ("README.md", "DEPLOY-AND-TEST.md"):
            shutil.copy(KIT / doc, tmp / "kit" / doc)
        tools = tmp / "kit" / "sentinel" / "tools"
        (tools / "kqlcheck" / "node_modules").symlink_to(SENTINEL / "tools" / "kqlcheck" / "node_modules")
        direct, hunting = ["node", str(tools / "kqlcheck" / "query_test.js")], ["node", str(tools / "kqlcheck" / "hunting_test.js")]
        for args in (direct, hunting):
            if run(args, tmp)[0]:
                sys.exit(f"{args[1]} fails on the unchanged queries")
        groups = [(HEALTH, lambda f: [sys.executable, "-I", str(CROSS), opt.health, str(tools), "--rounds", "8", "--only", pathlib.Path(f).stem])] if opt.health else []
        groups.append((DIRECT, lambda f: direct))
        for faults, args in groups:
            for f, what, old, new in [x for x in faults if opt.only in x[0]]:
                path = tmp / "kit" / "sentinel" / f
                text = path.read_text()
                if text.count(old) != 1:
                    total += 1
                    print(f"INVALID  {f}: {what}: the text to change occurs {text.count(old)} times")
                    continue
                path.write_text(text.replace(old, new))
                judge(f"{path.stem}: {what}", args(f), tmp)
                path.write_text(text)
        for path in sorted((tmp / "kit" / "sentinel" / "queries" / "hunting").glob("*.kql")):
            if opt.only not in path.name:
                continue
            text = path.read_text()
            for what, changed in by_rule(text):
                path.write_text(changed)
                judge(f"{path.stem}, {what}", [*hunting, path.stem], tmp)
            path.write_text(text)
    print(f"\n{caught} of {total} faults caught")
    return 0 if caught == total else 1


if __name__ == "__main__":
    sys.exit(main())
