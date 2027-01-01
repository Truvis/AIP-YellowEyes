#!/usr/bin/env python3
"""score_telemetry.py: compare what a sensor logged with what ye-acts actually did.

Usage: score_telemetry.py --expect expect.jsonl --events '/path/events-*.json' --out DIR
                          [--run-start ISO] [--syslog capture.log] [--validator validate_events.py]
                          [--secret TelemetrySecret123 ...] [--external]

Per expectation (see acts.c): PASS, FAIL, KNOWN GAP (a documented blind spot of the rung under
test), GAP CLOSED (a sensor on a better rung saw it), KNOWN PHANTOM (an event that should not
exist but is expected on this rung: a name or a result the process controlled), PHANTOM CLOSED,
RACE LOST (the process beat the sensor to a descriptor or a string; counted, not failed),
PRESENT or ABSENT (an event only a hardened configuration adds) or SKIPPED. Then whole-run checks:
contract validation, ReportId continuity, sensor health counters, attribution completeness,
no secret in any output byte, and, when a syslog capture is given, that every syslog message
decodes to exactly the event that was written to the file.
--external scores another sensor's files (yelloweye): checks that depend on the reference
sensor's heartbeat fields are reported as informational.
"""
import argparse
import collections
import glob
import importlib.util
import io
import json
import os
import re
import sys
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone

# PROC: the two event types in which the process the event is about is the one to match on.
# See actor() below.
PROC = ("ProcessCreated", "ProcessExited")
# SensorDropped reasons that mean events were lost, as opposed to notices about a process
LOSS = ("ring_full", "rate_limit", "recursion", "no_owner", "io_uring", "audit", "logon_table_full", "decode", "output", "unaccounted", "selfcheck_failed")
# NOTICE: SensorDropped reasons that say something about one process and are not a loss. The
# rate limit began to hold a process back (what it then held back is reported as rate_limit);
# a syscall reported a result without having run; the object at a descriptor was not the one
# the syscall had returned. RESULTS: every verdict there is, in the order of the result table.
NOTICE = ("rate_limit_started", "syscall_skipped", "object_mismatch")
RESULTS = ("PASS", "FAIL", "KNOWN GAP", "GAP CLOSED", "KNOWN PHANTOM", "PHANTOM CLOSED", "RACE LOST", "PRESENT", "ABSENT", "SKIPPED", "MODULE OFF")
# What each kernel program is needed for. When the sensor says a program is not running on this
# kernel (Kern.missing in the heartbeat), its events are not expected: they are required to be
# absent, and everything else is scored as usual. SensorDropped is in the list because the acts
# that expect it provoke the loss with files.
# This table is written from the kernel programs and kept apart from the sensor's own
# (actionNeeds in daemon/diag.go) on purpose: the heartbeat's ActionsMissing and ModulesMissing
# are compared with what follows from this one.
NEEDS = {
    "ye_sys_exit": {"FileCreated", "FileDeleted", "FileRenamed", "FileModeChanged", "MemfdCreated", "ProcessTraced", "CredentialsChanged",
                    "BpfProgramLoaded", "InboundConnectionAccepted", "SensorDropped", "FileModified", "FileOwnerChanged", "FileCapabilitiesChanged",
                    "SensitiveFileRead", "ListeningConnectionCreated.Udp", "ProcessMemoryWritten", "KernelModuleUnloaded", "KexecLoaded",
                    "FileSystemMounted", "FileSystemUnmounted", "NamespaceChanged", "RootDirectoryChanged", "RawSocketCreated", "IoUringCreated",
                    "SystemTimeChanged", "HostnameChanged", "FileAttributesChanged", "FileTimesChanged", "DirectoryCreated", "DirectoryDeleted", "FileAccessDenied", "RawDeviceOpened",
                    "UnixSocketConnected", "ProcessMemoryRead", "ProcessSignaled", "TerminalInputInjected", "FileOpenedByHandle", "SystemCall", "OperationDenied"},
    "ye_tcp_state": {"ConnectionSuccess", "ConnectionFailed", "ListeningConnectionCreated"},
    "ye_kmod": {"KernelModuleLoaded"},
    "ye_create": {"FileCreated"},
    "ye_create_n": {"FileCreated"},
    "ye_udp4": {"ConnectionSuccess.Udp", "DnsQuery"},
    "audit": {"LogonFailed", "LogonSessionEnded", "PasswordChangeAttempt", "UserAccountCreated", "UserAccountDeleted", "UserAccountModified",
              "UserAccountAddedToLocalGroup", "UserAccountRemovedFromLocalGroup", "SecurityGroupCreated", "SecurityGroupDeleted",
              "ServiceStarted", "ServiceStopped", "SecurityPolicyDenied", "SecurityPolicyChanged", "AuditConfigChanged", "FirewallRulesChanged", "PromiscuousModeChanged"},
}
# FileRead is not in these tables: no profile has it on, so it is switched off and never missing.
# MODULE_OF: the module (--modules) each event type belongs to. The process module is not in
# it: its events are never "missing", because a sensor without them does not start.
MODULE_OF = {"FileCreated": "file", "FileDeleted": "file", "FileRenamed": "file", "FileModeChanged": "file",
             "ConnectionSuccess": "network", "ConnectionFailed": "network", "ListeningConnectionCreated": "network", "InboundConnectionAccepted": "network",
             "MemfdCreated": "kernel", "ProcessTraced": "kernel", "CredentialsChanged": "kernel", "BpfProgramLoaded": "kernel", "KernelModuleLoaded": "kernel",
             "ConnectionSuccess.Udp": "network", "ListeningConnectionCreated.Udp": "network", "DnsQuery": "network", "LogonSuccess": "logon", "LoginUidSet": "logon"}
MODULE_OF.update({a: "file" for a in ("FileModified", "FileOwnerChanged", "FileCapabilitiesChanged", "SensitiveFileRead", "FileAttributesChanged", "FileTimesChanged", "DirectoryCreated", "DirectoryDeleted", "FileAccessDenied", "RawDeviceOpened")})
MODULE_OF.update({a: "kernel" for a in ("ProcessMemoryWritten", "KernelModuleUnloaded", "KexecLoaded", "FileSystemMounted", "FileSystemUnmounted",
                                        "NamespaceChanged", "RootDirectoryChanged", "RawSocketCreated", "IoUringCreated", "SystemTimeChanged", "HostnameChanged",
                                        "UnixSocketConnected", "ProcessMemoryRead", "ProcessSignaled", "TerminalInputInjected", "FileOpenedByHandle", "SystemCall", "OperationDenied")})
MODULE_OF.update({a: "logon" for a in NEEDS["audit"]})
# What the fallback without BPF programs (Kern.rung "proc") can see. Everything else is off.
PROC_RUNG = {"ProcessCreated", "ProcessExited", "CredentialsChanged", "LogonSuccess", "LoginUidSet"} | NEEDS["audit"]
# And what it cannot do, because it looks after the event and not at it. A wrong or absent event of
# these acts is a known gap there: arguments of exec that /proc does not keep, threads that end or
# exec while others go on.
PROC_GAPS = {("proc_exit", "ProcessExited"), ("proc_args", "ProcessCreated"), ("proc_thread_exec", "ProcessExited"), ("proc_thread_exec", "ProcessCreated"),
             ("proc_spoof", "ProcessCreated"), ("proc_setuid_exec", "ProcessCreated"), ("proc_pidreuse", "ProcessCreated"), ("proc_pidreuse", "ProcessExited")}


# kind_of is the event type as the tables above and the sensor's switches name it: UDP has its
# own entry where TCP and UDP come from different kernel programs.
def kind_of(action, protocol):
    return action + ".Udp" if protocol == "Udp" and action + ".Udp" in MODULE_OF else action


# names turns a comma-separated heartbeat field into a set. An empty or missing field is the
# empty set.
def names(v):
    return {x for x in str(v or "").split(",") if x}


def degraded_as_expected(last, missing_progs, skipped_progs, proc_rung=False):
    """What the heartbeat must say about missing modules and event types, worked out from the
    programs that are not running. Returns (ok, detail)."""
    # asked: the modules the sensor was started with, running or not.
    # gone: the event types whose kernel program is missing. SensorDropped is taken out: it is in
    # NEEDS for another purpose and is not an event type a module provides.
    # never: event types whose program was skipped because the host has nothing for it to attach
    # to (a kernel without loadable modules cannot load one).
    asked = names(last.get("Modules")) | names(last.get("ModulesMissing"))
    gone = set().union(*(NEEDS.get(p, set()) for p in missing_progs)) - {"SensorDropped"} if missing_progs else set()
    never = set().union(*(NEEDS.get(p, set()) for p in skipped_progs)) if skipped_progs else set()   # the host has no such thing
    # An event type has to be reported missing if its program is missing and its module was asked
    # for. A module has to be reported missing if every one of its event types is gone or can
    # never occur on this host.
    if proc_rung:
        gone |= set(MODULE_OF) - PROC_RUNG
    want_actions = {a for a in gone if MODULE_OF[a] in asked}
    want_modules = {m for m in asked - {"process"} if {a for a, mod in MODULE_OF.items() if mod == m} <= gone | never}
    said_actions, said_modules = names(last.get("ActionsMissing")), names(last.get("ModulesMissing"))
    ok = said_actions == want_actions and said_modules == want_modules
    detail = f"ActionsMissing {sorted(said_actions)}, ModulesMissing {sorted(said_modules)}"
    if not ok:
        detail += f"; from the programs not running it should be {sorted(want_actions)} and {sorted(want_modules)}"
    return ok, detail


# to_utc reads an ISO 8601 time. One without a zone is taken as UTC. None if it is no time.
def to_utc(v):
    try:
        t = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


# load_events reads every file the pattern matches, in name order (the names carry the hour).
# It returns the events, the number of lines that are not a JSON object, and the raw bytes,
# which the checks on bytes need (secrets, control characters, the validator). Each event gets
# "_af": its AdditionalFields decoded. AdditionalFields that is not JSON becomes a marker
# object, so that no expectation can match on it by accident.
def load_events(pattern):
    events, bad, raw = [], 0, b""
    for path in sorted(glob.glob(pattern)):
        with open(path, "rb") as fh:
            data = fh.read()
        raw += data
        for line in data.split(b"\n"):
            if not line.strip():
                continue
            try:
                e = json.loads(line.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                bad += 1
                continue
            if not isinstance(e, dict):
                bad += 1
                continue
            try:
                e["_af"] = json.loads(e["AdditionalFields"]) if e.get("AdditionalFields") else {}
            except ValueError:
                e["_af"] = {"_unparsed": True}
            events.append(e)
    return events, bad, raw


# actor is the process id an expectation's "by" is compared with: for process events the
# process the event is about, for every other event the process that caused it.
def actor(e):
    return e.get("ProcessId") if e.get("ActionType") in PROC else e.get("InitiatingProcessId")


# A key of "match" is a column name, or a column name, a colon and an operator: hex (the value
# is the expected bytes in hex), suffix, prefix or len.
def want(k, v):
    """(column, operator, expected value) for one match entry."""
    col, _, op = k.partition(":")
    if op == "hex":   # raw bytes: what a correct sensor writes is UTF-8 with invalid bytes shown as \xNN
        return col, "", bytes.fromhex(v).decode("utf-8", errors="backslashreplace")
    return col, op, v


# field_ok compares one column. Without an operator it is equality, which is also how "this
# column must be absent" is written: the expected value is null and a missing column reads as
# None. The operators are for strings only; len counts UTF-8 bytes.
def field_ok(got, op, v):
    if op == "":
        return got == v
    if not isinstance(got, str):
        return False
    if op == "suffix":
        return got.endswith(v)
    if op == "prefix":
        return got.startswith(v)
    if op == "len":
        return len(got.encode("utf-8", errors="surrogatepass")) == v
    return False


# matches: the event has the expectation's type and actor, every entry of "match" fits its
# column, and every entry of "af" equals that member of the decoded AdditionalFields.
def matches(e, x):
    if e.get("ActionType") != x["ActionType"] or actor(e) != x["by"]:
        return False
    for k, v in x["match"].items():
        col, op, val = want(k, v)
        if not field_ok(e.get(col), op, val):
            return False
    return all(e["_af"].get(k) == v for k, v in x["af"].items())


def near_miss(events, x):
    """Explain a failure: what did that process log under this ActionType?"""
    same = [e for e in events if e.get("ActionType") == x["ActionType"] and actor(e) == x["by"]]
    if not same:
        return f"no {x['ActionType']} at all for pid {x['by']}"
    out = []
    for k, v in list(x["match"].items()) + [("AdditionalFields." + k, v) for k, v in x["af"].items()]:
        col, op, val = want(k, v) if not k.startswith("AdditionalFields.") else (k, "", v)
        gots = {json.dumps(e["_af"].get(col.split(".", 1)[1]) if col.startswith("AdditionalFields.") else e.get(col))[:120] for e in same}
        out.append(f"{col}{':' + op if op else ''} want {json.dumps(val)[:120]} got {sorted(gots)[:3]}")
    return f"{len(same)} event(s) for that pid; " + "; ".join(out)


# score_expectations gives every expectation its verdict by counting the events that match it.
# The kinds, as acts.c writes them:
#   expect   exactly "count" events (1 unless said otherwise): PASS, anything else FAIL
#   forbid   no such event may exist: PASS or FAIL
#   gap      a documented blind spot: no event is KNOWN GAP, an event is GAP CLOSED
#   phantom  an event that should not exist but does on this rung: KNOWN PHANTOM; if the
#            sensor under test does not write it, PHANTOM CLOSED
#   race     one attempt of a process to make the sensor miss or misname an event: the event
#            is there (PASS) or it is not (RACE LOST: counted, not failed); too many is FAIL
#   bonus    an event that is welcome and not required (a hardened configuration adds it, or
#            a race decides whether there is something to report): PRESENT or ABSENT
#   skip     the act could not do this here: SKIPPED
# off is the set of event types whose kernel program the sensor reports as not running. For
# those, silence is MODULE OFF and any event is a FAIL: the sensor said it could not see them.
# The second return value, explained, holds the SensorDropped notices some expectation asked
# for, so that main() can tell them from notices nobody provoked.
def score_expectations(expect, events, off=frozenset(), proc_rung=False, no_audit=False, hooked=False):
    rows = []
    index = collections.defaultdict(list)       # (ActionType, acting pid) -> events
    for e in events:
        index[(e.get("ActionType"), actor(e))].append(e)
    explained = set()                           # id() of SensorDropped notices some expectation asked for
    for x in expect:
        hits = [e for e in index.get((x["ActionType"], x["by"]), ()) if matches(e, x)]
        n = len(hits)
        if x["ActionType"] == "SensorDropped":
            explained.update(id(e) for e in hits)
        kind, count, is_off = x["kind"], x.get("count", 1), kind_of(x["ActionType"], x["match"].get("Protocol")) in off or no_audit and x["act"] == "logon_audit" and MODULE_OF.get(x["ActionType"]) == "logon"
        if kind == "hooked":        # auditing is off on this host: expected from a sensor whose program reads the messages, and from no other
            kind, is_off = "expect", is_off or not hooked
        if kind == "skip":
            res = "SKIPPED"
        elif is_off and kind != "forbid":
            res = "MODULE OFF" if n == 0 else "FAIL"    # declared missing: then it must really be silent
        elif kind == "forbid":
            res = "PASS" if n == 0 else "FAIL"
        elif kind == "gap":
            res = "GAP CLOSED" if n >= 1 else "KNOWN GAP"
        elif kind == "phantom":
            res = "PHANTOM CLOSED" if n == 0 else "KNOWN PHANTOM"
        elif kind == "race":
            res = "PASS" if n == count else ("RACE LOST" if n < count else "FAIL")
        elif kind == "bonus":
            res = "PRESENT" if n >= 1 else "ABSENT"
        else:
            res = "PASS" if n == count else "FAIL"
        # An image that ended before /proc could be read: the event is there, marked as such.
        blind = proc_rung and x["ActionType"] == "ProcessCreated" and any(e["_af"].get("ImageUnavailable") for e in index.get(("ProcessCreated", x["by"]), ()))
        if res == "FAIL" and kind != "forbid" and proc_rung and (blind or (x["act"], x["ActionType"]) in PROC_GAPS):
            res = "KNOWN GAP"
        # A program that was replaced by another (the lab's "timeout") before /proc was read: both
        # starts show the second one. The number of events is right, the first one's name is not.
        if res == "FAIL" and kind == "expect" and proc_rung and x["ActionType"] == "ProcessCreated" and n == 2 and count == 1 \
                and hits[1]["_af"].get("PreviousProcessUniqueId") == hits[0].get("ProcessUniqueId"):
            res = "RACE LOST"
        # Two changes of ids right after each other, and /proc was read after the second: one event that
        # has both, the user's and the group's.
        if res == "FAIL" and kind == "expect" and proc_rung and x["act"] == "proc_creds" and x["ActionType"] == "CredentialsChanged" and n == count - 1 \
                and any(all((e["_af"].get("Old") or {}).get(i) != (e["_af"].get("New") or {}).get(i) for i in ("uid", "gid")) for e in hits):
            res = "RACE LOST"
        detail = ""
        if res == "FAIL" and is_off and kind != "forbid":
            detail = f"the sensor reports the program for this event as not running, yet {n} such event(s) arrived."
        elif res == "FAIL":
            detail = f"wanted {0 if kind == 'forbid' else count}, found {n}. " + (near_miss(events, x) if n == 0 else "")
        rows.append({"act": x["act"], "kind": kind, "ActionType": x["ActionType"], "result": res, "found": n,
                     "why": x.get("why", ""), "detail": detail,
                     "what": ", ".join(f"{k}={json.dumps(v)[:60]}" for k, v in list(x["match"].items())[:2])})
    return rows, explained


# check_report_ids: within one session (SensorBootId) the ReportIds have to be 1, 2, 3 and so
# on, without a hole and without a duplicate. The loss queries in Sentinel rest on exactly
# that. Returns the problems found and the number of events per session.
def check_report_ids(all_events):
    by = collections.defaultdict(list)
    for e in all_events:
        if isinstance(e.get("ReportId"), int):
            by[e.get("SensorBootId")].append(e["ReportId"])
    problems = []
    for sess, ids in by.items():
        s = sorted(ids)
        if len(set(s)) != len(s):
            problems.append(f"{sess}: duplicate ReportIds")
        missing = (s[-1] - s[0] + 1) - len(set(s))
        if missing:
            problems.append(f"{sess}: {missing} ReportId(s) missing between {s[0]} and {s[-1]}")
        if s[0] != 1:
            problems.append(f"{sess}: starts at {s[0]}, not 1")
    return problems, {k: len(v) for k, v in by.items()}


# check_syslog compares the syslog capture with the files, message by message. A message has
# to be printable ASCII; to begin with one of the two headers the sensor writes (RFC 5424, or
# the traditional one with or without a host name), followed by one JSON object; to contain no
# semicolon (Log Analytics removes semicolons from syslog text, so the sensor escapes them);
# and to be at most max_len bytes long. Its object has to equal the file's event with the same
# session and ReportId, or be a shortened form of it that the sensor marked as such. Events of
# the files that never arrived by syslog are counted as missing.
def check_syslog(path, all_events, max_len):
    by_id = {(e.get("SensorBootId"), e.get("ReportId")): e for e in all_events}
    same = shortened = bad = 0
    notes, seen = [], set()
    with open(path, "rb") as fh:
        lines = [x for x in fh.read().split(b"\n") if x]
    for line in lines:
        if any(b > 126 or (b < 32) for b in line):
            bad += 1
            notes.append("non-ASCII or control byte in a syslog message")
            continue
        text = line.decode("ascii")
        m = re.match(r"^<(\d+)>(?:1 \S+ \S+ yelloweye \d+ - - |[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d (?:[A-Za-z0-9._-]+ )?yelloweye\[\d+\]: )(\{.*\})$", text)
        if not m:
            bad += 1
            notes.append(f"unparseable syslog line: {text[:80]}")
            continue
        if ";" in m.group(2) or len(line) > max_len:
            bad += 1
            notes.append("semicolon in payload" if ";" in m.group(2) else f"message of {len(line)} bytes exceeds {max_len}")
            continue
        try:
            e = json.loads(m.group(2))
        except ValueError:
            bad += 1
            notes.append("payload is not valid JSON")
            continue
        key = (e.get("SensorBootId"), e.get("ReportId"))
        seen.add(key)
        ref = by_id.get(key)
        if ref is None:
            bad += 1
            notes.append(f"syslog event {key} is not in the files")
        elif {k: v for k, v in ref.items() if k != "_af"} == e:
            same += 1
        elif "Truncated" in str(e.get("AdditionalFields")) or any(str(v).endswith("...[truncated]") for v in e.values()):
            shortened += 1
        else:
            bad += 1
            diff = [k for k in set(ref) | set(e) if k != "_af" and ref.get(k) != e.get(k)]
            notes.append(f"syslog event {key[1]} differs from the file in {diff[:4]}")
    missing = len(set(by_id) - seen)
    if missing:
        notes.append(f"{missing} event(s) in the files never arrived by syslog")
    return {"messages": len(lines), "identical": same, "shortened": shortened, "bad": bad, "missing": missing, "notes": notes[:6]}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--expect", required=True)
    ap.add_argument("--events", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--run-start", default="")
    ap.add_argument("--syslog", default="")
    ap.add_argument("--syslog-max", type=int, default=8000)
    ap.add_argument("--validator", default="")
    ap.add_argument("--secret", action="append", default=[])
    ap.add_argument("--log", default="", help="the sensor's stderr: must not contain a secret marker either")
    ap.add_argument("--external", action="store_true")
    a = ap.parse_args()

    # all_events is everything in the files, start-up included. events is the part that falls into
    # the run, from one second before --run-start on: the expectations and the per-event checks
    # are scored on that, the whole-run checks on all of it.
    with open(a.expect, encoding="utf-8") as fh:
        expect = [json.loads(x) for x in fh if x.strip()]
    all_events, unparsed, raw = load_events(a.events)
    start = to_utc(a.run_start) if a.run_start else None
    events = [e for e in all_events if not start or (to_utc(e.get("TimeGenerated")) or start) >= start - timedelta(seconds=1)]

    # What the sensor itself says it cannot do on this kernel. The heartbeat's Kern member is the
    # loader's own report: "missing" names the programs the kernel refused, "skipped" those that
    # have nothing to attach to on this host. off is every event type that needs a missing program.
    hello = next((e["_af"].get("Kern") for e in all_events if e.get("ActionType") == "SensorHeartbeat" and isinstance(e["_af"].get("Kern"), dict)), {})
    missing_progs = sorted((hello.get("missing") or {}).keys())
    skipped_progs = sorted((hello.get("skipped") or {}).keys())
    off = frozenset().union(*(NEEDS.get(p, set()) for p in missing_progs)) if missing_progs else frozenset()
    proc_rung = hello.get("rung") == "proc"
    if proc_rung:
        off = frozenset(MODULE_OF) - PROC_RUNG | (off & NEEDS["audit"])
    no_audit = "audit" in missing_progs     # logons then come from new session numbers only, not from what PAM and the kernel say
    for x in expect:
        if no_audit and x["act"] == "logon_session" and x["ActionType"] == "LogonSuccess":
            x["ActionType"] = "LoginUidSet"     # and a number does not tell that it was root who opened the session
    if "ye_uring" in missing_progs or "ye_uring" in skipped_progs or proc_rung or not hello:
        for x in expect:        # what goes through a ring passes the hook on system calls by
            if x["act"].startswith("file_uring") and x["kind"] == "expect" and "ViaIoUring" in (x.get("af") or {}):
                x["kind"], x["why"] = "gap", "io_uring: the programs about it do not run on this kernel"
    rows, explained = score_expectations(expect, events, off, proc_rung, no_audit, hello.get("audit") == "program")
    tally = collections.Counter(r["result"] for r in rows)
    checks = []   # (name, status, detail)

    # check adds one whole-run check. info=True turns a failure into INFO: something that cannot be
    # judged on this output (another sensor's files, a field an older version does not have).
    def check(name, ok, detail="", info=False):
        checks.append((name, "PASS" if ok else ("INFO" if info else "FAIL"), detail))

    check("every line is one JSON object", unparsed == 0, f"{unparsed} unparseable line(s)" if unparsed else f"{len(all_events)} events")
    # The contract: validate_events.py is loaded from the kit by its path and run over the raw
    # bytes of the files. What it prints is captured; its first ERROR line goes into the detail.
    if a.validator and os.path.exists(a.validator):
        spec = importlib.util.spec_from_file_location("validate_events", a.validator)
        ve = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ve)
        out = io.StringIO()
        with redirect_stdout(out):
            n, errs, warns = ve.check_stream("events", raw, datetime.now(timezone.utc))
        first = next((x for x in out.getvalue().splitlines() if "ERROR" in x), "")
        check("event contract (validate_events.py)", errs == 0, f"{n} records, {errs} errors, {warns} warnings {first[:160]}")
    else:
        check("event contract (validate_events.py)", False, "validator not found", info=True)

    problems, sessions = check_report_ids(all_events)
    check("ReportId is 1..N with no gap or duplicate", not problems, "; ".join(problems) or f"{sessions}")

    # The reference sensor's account of itself, from its last heartbeat (the stop heartbeat, when
    # run.sh stopped the sensor). KernelDropped is a field only the reference sensor has: that is
    # how its output is told from another sensor's, for which this block is one INFO row.
    beats = [e for e in all_events if e.get("ActionType") == "SensorHeartbeat"]
    drops = [e for e in all_events if e.get("ActionType") == "SensorDropped"]
    if beats and "KernelDropped" in beats[-1]["_af"]:
        last = beats[-1]["_af"]
        check("startup and shutdown heartbeats", {"start", "stop"} <= {b["_af"].get("Reason") for b in beats}, f"{len(beats)} heartbeat(s)")
        # The self-check works with a file event. Where the file events cannot be seen there is
        # nothing to check.
        if "FileCreated" in off:
            check("startup self-check came back through the kernel", True, "not run: the file module is not running on this kernel", info=True)
        else:
            check("startup self-check came back through the kernel", any(b["_af"].get("SelfCheck") == "file:ok" for b in beats),
                  str(sorted({b['_af'].get('SelfCheck') for b in beats})))
        # These fields exist from ref-0.4.0 on; for an older sensor the checks of this block are left
        # out.
        # With a program missing, the sensor has to name it and none of its event types may show up
        # in the run. With nothing missing, the fields have to be there and be empty.
        if "ModulesMissing" in last:
            said = sorted(p for p in str(last.get("ProgramsMissing", "")).split(",") if p)
            stray = [e for e in events if kind_of(e.get("ActionType"), e.get("Protocol")) in off - {"SensorDropped"}]
            if missing_progs:
                check("the sensor says what is not running, and none of it shows up", said == missing_progs and bool(last.get("Modules")) and not stray,
                      f"ModulesMissing {last.get('ModulesMissing')!r}, ProgramsMissing {last.get('ProgramsMissing')!r}, running {last.get('Modules')!r}; "
                      f"{len(stray)} event(s) from what is reported missing")
            else:
                check("every module asked for is running", last.get("ModulesMissing") == "" and not said,
                      f"Modules {last.get('Modules')!r}, ModulesMissing {last.get('ModulesMissing')!r}")
            if "ActionsMissing" in last:
                ok, detail = degraded_as_expected(last, missing_progs, skipped_progs, proc_rung)
                check("missing modules and event types are exactly what the missing programs imply", ok, detail)
        check("the self-check never failed", last.get("SelfChecksFailed", 0) == 0,
              f"passed {last.get('SelfChecksPassed')}, failed {last.get('SelfChecksFailed')}", info="SelfChecksFailed" not in last)
        # The counters that have to be 0 after a run without pressure. A counter this version of the
        # sensor does not have is not looked at.
        zero = {k: last.get(k) for k in ("KernelDropped", "RateLimited", "RecursionMisses", "Unaccounted", "DecodeErrors", "OutputErrors",
                                         "UnknownActors", "CacheEvictions") if k in last}
        if zero.get("RecursionMisses") == -1:       # the kernel would not say (before 5.19, without capabilities)
            zero.pop("RecursionMisses")
        at_most = last.get("RecursionMissesAtMost")  # Linux 7.0 on: an upper bound, not a loss. Shown, not judged
        # Every SensorDropped event that is not one of the three notices counts as loss, a reason this
        # scorer does not know included.
        loss = [e for e in drops if e["_af"].get("Reason") in LOSS or e["_af"].get("Reason") not in NOTICE]
        # Who they were: an event of theirs has a number for the process and no name.
        who = [f"{e['ActionType']} by {e.get('InitiatingProcessId') or e.get('ProcessId')} at {e['TimeGenerated'][11:23]} {json.dumps(e.get('AdditionalFields', ''))[:160]}"
               for e in all_events if e["ActionType"] not in ("SensorHeartbeat", "SensorDropped") and not e.get("FileName" if e["ActionType"] == "ProcessExited" else "InitiatingProcessFileName")]
        # A process that was there before the sensor and ended while it started is one nobody could have known: it
        # was gone before the startup snapshot came to it. So they count from the first heartbeat on, which is
        # written when the snapshot is complete. The record of such an end can be waiting right behind it.
        first = next((e for e in all_events if e["ActionType"] == "SensorHeartbeat" and e["_af"].get("Reason") == "start"), None)
        if zero.get("UnknownActors") and first:
            began = to_utc(first["TimeGenerated"])
            late = sum(1 for e in all_events[all_events.index(first) + 1:] if e["ActionType"] == "ProcessExited" and not e.get("FileName") and to_utc(e["TimeGenerated"]) <= began)
            zero["UnknownActors"] -= min(zero["UnknownActors"], first["_af"].get("UnknownActors", 0) + late)
        if zero.get("UnknownActors"):
            zero["who"] = f"{len(who)} events, started {all_events[0]['TimeGenerated'][11:23]}: " + "; ".join(who[:4])
        check("no loss anywhere (kernel, decode, output)", all(v == 0 for k, v in zero.items() if k != "who") and not loss,
              f"{zero}" + (f", RecursionMissesAtMost {at_most}" if at_most is not None else "") + (f", IoUringMissesAtMost {last['IoUringMissesAtMost']}" if last.get("IoUringMissesAtMost") else "") + f"; SensorDropped loss events: {len(loss)}; kernel submitted {last.get('KernelSubmitted')}, written {last.get('Written')}")
        # Notices are expected in this run, but only the ones an act provoked on purpose. Any other
        # would mean the sensor accused a process of faking a syscall or swapping an object that did
        # no such thing.
        notices = [e for e in drops if e["_af"].get("Reason") in NOTICE]
        stray = [e for e in notices if id(e) not in explained]
        check("every notice about a process was provoked by an act", not stray,
              f"{len(notices)} notice(s): " + ", ".join(f"{k} x{v}" for k, v in sorted(collections.Counter(e['_af'].get('Reason') for e in notices).items()))
              + (f"; unexplained: {stray[0]['_af']} pid {actor(stray[0])}" if stray else ""))
    else:
        check("sensor health counters", False, "no reference-sensor heartbeat fields in this output", info=True)

    # Attribution. Every event has to name the program that caused it. The sensor's own two event
    # types have no such program. ProcessExited is left out as well: it is about the process
    # itself, and an exit of a process the sensor never saw start is written with ids only.
    acting = [e for e in events if e.get("ActionType") not in ("SensorHeartbeat", "SensorDropped", "ProcessExited")]
    # The fallback for kernels without BPF looks a process up in /proc after it was told of it. One that was gone by
    # then has no program and no parent, and its event says so.
    late = [e for e in acting if not e.get("InitiatingProcessFileName") and e["_af"].get("Source") == "procfs" and e["_af"].get("ImageUnavailable")]
    no_actor = [e for e in acting if not e.get("InitiatingProcessFileName") and e not in late]
    check("every event names the acting process", not no_actor,
          f"{len(acting) - len(no_actor) - len(late)} of {len(acting)} carry InitiatingProcessFileName"
          + (f"; {len(late)} of the fallback say that the process was gone before it could be looked up" if late else "")
          + (f"; first without: {no_actor[0].get('ActionType')} pid {actor(no_actor[0])}" if no_actor else ""))
    # A path has to be absolute, unless the sensor says itself that it could not complete it: it begins
    # with "..." (longer than a record holds, so the beginning is missing), or PathUnresolved (a
    # relative path and nothing to start it from).
    rel = [e for e in events if any(isinstance(e.get(k), str) and e[k] not in ("", "unknown") and not e[k].startswith(("/", ".../")) for k in ("FolderPath", "InitiatingProcessFolderPath"))
           and not e["_af"].get("PathUnresolved")]
    check("FolderPath is always absolute", not rel, f"{len(rel)} relative" + (f", e.g. {rel[0].get('FolderPath')!r}" if rel else ""))
    # The secrets: not in the files, not in the sensor's own log (at any level), not in syslog.
    for sec in a.secret:
        check(f"secret marker {sec[:9]}... absent from every output byte", sec.encode() not in raw)
    if a.log and os.path.exists(a.log):
        with open(a.log, "rb") as fh:
            raw_log = fh.read()
        hits = [sec for sec in a.secret if sec.encode() in raw_log]
        check("no secret marker in the sensor's own log", not hits,
              f"{raw_log.count(10)} line(s), {raw_log.count(b'debug:')} at debug level" + (f"; found {hits}" if hits else ""))
    # A line feed ends an event. Any other byte below 32 in the files would be a value written
    # without escaping.
    ctl = sum(1 for b in raw if b < 32 and b != 10)
    check("no raw control bytes in the files", ctl == 0, f"{ctl} found" if ctl else "")
    syslog = None
    if a.syslog:
        if os.path.exists(a.syslog) and os.path.getsize(a.syslog):
            with open(a.syslog, "rb") as fh:
                raw_sys = fh.read()
            syslog = check_syslog(a.syslog, all_events, a.syslog_max)
            check("syslog carries the same events as the files", syslog["bad"] == 0 and syslog["missing"] == 0,
                  f"{syslog['messages']} messages: {syslog['identical']} identical, {syslog['shortened']} shortened to fit, "
                  f"{syslog['bad']} bad, {syslog['missing']} missing. " + "; ".join(syslog["notes"]))
            for sec in a.secret:
                check(f"secret marker {sec[:9]}... absent from syslog", sec.encode() not in raw_sys)
        else:
            check("syslog carries the same events as the files", False, "no syslog capture")

    # The report: the tally, a row per act, the races, the hardened-configuration events, the
    # whole-run checks, the events by type, and then the expectations behind every verdict that
    # needs explaining. Identical lines are folded into one with a count.
    by_type = collections.Counter(e.get("ActionType") for e in events)
    lines = ["# Telemetry acceptance results", "",
             f"{len(expect)} expectations from {len({x['act'] for x in expect})} acts; {len(events)} events in the run window.", "",
             "| Result | Count |", "|---|---|"]
    for k in RESULTS:
        if tally.get(k, 0) or k in ("PASS", "FAIL"):
            lines.append(f"| {k} | {tally.get(k, 0)} |")
    lines += ["", "## By act", "", "| Act | Pass | Fail | Known gap | Known phantom | Race lost | Skipped | Module off |", "|---|---|---|---|---|---|---|---|"]
    acts = collections.OrderedDict()
    for r in rows:
        acts.setdefault(r["act"], collections.Counter())[r["result"]] += 1
    for act, c in acts.items():
        lines.append(f"| {act} | {c['PASS'] + c['GAP CLOSED'] + c['PHANTOM CLOSED']} | {c['FAIL']} | {c['KNOWN GAP']} | {c['KNOWN PHANTOM']} | "
                     f"{c['RACE LOST']} | {c['SKIPPED']} | {c['MODULE OFF']} |")
    races = collections.OrderedDict()
    for r in rows:
        if r["kind"] == "race":
            races.setdefault((r["act"], r["ActionType"], r["why"]), collections.Counter())[r["result"]] += 1
    if races:
        lines += ["", "## Races (a process trying to make the sensor miss or misname an event)", "",
                  "| Act | Event | Attempts | Sensor right | Sensor beaten | What the process did |", "|---|---|---|---|---|---|"]
        for (act, action, why), c in races.items():
            total = sum(c.values())
            lines.append(f"| {act} | {action} | {total} | {c['PASS']} | {c['RACE LOST']} ({100 * c['RACE LOST'] / max(1, total):.1f}%) | {why} |")
    hard = [r for r in rows if r["kind"] == "bonus"]
    if hard:
        lines += ["", "## Hardened-configuration events", ""]
        for r in hard:
            lines.append(f"- {r['act']}: {r['ActionType']} ({r['what'] or r['why']}): {r['result']}. {r['why']}")
    lines += ["", "## Whole-run checks", "", "| Check | Result | Detail |", "|---|---|---|"]
    for name, status, detail in checks:
        lines.append(f"| {name} | {status} | {detail.replace('|', '/')} |")
    lines += ["", "## Events by ActionType", "", "| ActionType | Events |", "|---|---|"]
    for k, v in sorted(by_type.items()):
        lines.append(f"| {k} | {v} |")
    for title, res in (("Failures", "FAIL"), ("Known gaps on this rung", "KNOWN GAP"),
                       ("Known phantoms on this rung (events that should not exist)", "KNOWN PHANTOM"),
                       ("Phantoms this configuration closed", "PHANTOM CLOSED"), ("Skipped", "SKIPPED"),
                       ("Not expected: the sensor reports the program as not running on this kernel", "MODULE OFF")):
        sel = [r for r in rows if r["result"] == res]
        if sel:
            lines += ["", f"## {title}", ""]
            seen = collections.Counter()
            for r in sel:
                text = f"- {r['act']}: {r['ActionType']} ({r['what']}) {r['why']} {r['detail']}".rstrip()
                if res != "FAIL":
                    text = f"- {r['act']}: {r['ActionType']}: {r['why']}"
                seen[text] += 1
            for text, n in seen.items():
                lines.append(text + (f" (x{n})" if n > 1 else ""))
    text = "\n".join(lines) + "\n"
    # telemetry-results.md is for people. telemetry-results.json is the same result for programs
    # (dev/telemetry_mutations.py reads it).
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "telemetry-results.md"), "w", encoding="utf-8", errors="backslashreplace") as fh:
        fh.write(text)
    with open(os.path.join(a.out, "telemetry-results.json"), "w", encoding="utf-8") as fh:
        json.dump({"tally": tally, "rows": rows, "checks": checks, "events_by_type": by_type, "syslog": syslog}, fh, indent=1)
    sys.stdout.reconfigure(errors="backslashreplace")
    print(text)
    # Only FAIL fails the run: of an expectation or of a whole-run check. Known gaps, known
    # phantoms, lost races, skipped acts and INFO rows are reported and do not change the exit code.
    failed = tally.get("FAIL", 0) + sum(1 for c in checks if c[1] == "FAIL")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
