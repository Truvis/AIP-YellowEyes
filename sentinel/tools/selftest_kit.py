#!/usr/bin/env python3
"""selftest_kit.py: run every offline check on the Sentinel kit, plus negative controls
that prove each checker actually catches the mistakes it claims to catch.

  1. render the REST bodies (deploy.py, dry run, placeholder IDs)
  2. check_bodies.py: Microsoft REST API specs + cross-checks           (must pass)
  3. ... then 7 deliberately broken bodies                               (each must fail)
  4. gen_events.py -> validate_events.py                                 (must pass)
  5. ... then 9 deliberately broken event lines                          (each must fail)
  6. kqlcheck.js (if node is installed)                                  (must pass)
  7. kqlrun_test.js, query_test.js, hunting_test.js: the queries run     (must pass)
     over events and return the rows they should (needs node, too)

Works on Linux, macOS and Windows: python3 sentinel/tools/selftest_kit.py
Needs: pip install jsonschema; optional: node + npm install in tools/kqlcheck
"""
import copy
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

TOOLS = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))
import check_bodies
import redaction
import validate_events

# One True or False per check, in order. record() prints the line and keeps the result.
results = []


def record(ok, label):
    results.append(ok)
    print(("PASS  " if ok else "FAIL  ") + label)


# run_checks loads the rendered bodies and the merged specification. body_errors, after it, is
# the work of check_bodies in one call, so that a deliberately broken copy can be put through
# the same checks.
def run_checks(build):
    defs = check_bodies.merged_definitions()
    table = json.loads((build / "table.body.json").read_text())
    dcr = json.loads((build / "dcr.body.json").read_text())
    saved = [(f.name, json.loads(f.read_text())) for f in sorted(build.glob("function-*.body.json"))]
    return defs, table, dcr, saved


def body_errors(defs, table, dcr, saved):
    errs = check_bodies.validate(defs, "tables__Table", table, "table")
    errs += check_bodies.validate(defs, "dcr__DataCollectionRuleResource", dcr, "dcr")
    for label, body in saved:
        errs += check_bodies.validate(defs, "saved__SavedSearch", body, label)
    return errs + check_bodies.cross_checks(table, dcr, saved)


# Functions Azure Monitor transformations accept (subset of the documented list that a sensor
# stream is likely to need). Anything else in transformKql fails the check.
# https://learn.microsoft.com/azure/azure-monitor/data-collection/data-collection-transformations-kql
DCR_FUNCS = {"replace", "iff", "iif", "case", "extract", "parse_json", "tostring", "toint", "tolong", "tobool",
             "todatetime", "strcat", "strcat_delim", "split", "strlen", "substring", "tolower", "toupper", "trim",
             "hash_sha256", "isempty", "isnotempty", "isnull", "isnotnull", "now", "ago", "pack", "pack_array",
             "bag_remove_keys", "coalesce", "ipv4_is_private", "ipv4_is_match", "base64_decode_tostring"}


# dcr_unsupported returns the functions a transform calls that are not on the list above.
# String literals are emptied first, so that a word in front of a parenthesis inside a regular
# expression is not taken for a call.
def dcr_unsupported(kql):
    called = set(re.findall(r"\b([a-z_][a-z0-9_]*)\s*\(", re.sub(r"@'(?:[^']|'')*'", "''", kql)))
    return sorted(called - DCR_FUNCS)


# main runs the checks in the order of the docstring. Every checker is followed by its
# negative controls: inputs with one deliberate mistake, which the checker has to report. A
# control that is not caught fails the self-test like any real failure.
def main():
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="kit-selftest-"))
    build = tmp / "build"
    r = subprocess.run([sys.executable, str(TOOLS / "deploy.py"), "--subscription", "00000000-0000-0000-0000-000000000000",
                        "--resource-group", "rg-lab", "--workspace", "law-lab", "--location", "eastus", "--out", str(build)],
                       capture_output=True, text=True, check=False)
    record(r.returncode == 0, "deploy.py renders the bodies (dry run)")

    defs, table, dcr, saved = run_checks(build)
    errs = body_errors(defs, table, dcr, saved)
    record(not errs, f"rendered bodies pass the REST specs and cross-checks ({len(errs)} problems)")
    for e in errs:
        print("      " + e)

    # mutated makes a deep copy of the three bodies, lets fn damage it, and passes when the checks
    # find something.
    def mutated(label, fn):
        t, d, s = copy.deepcopy(table), copy.deepcopy(dcr), copy.deepcopy(saved)
        fn(t, d, s)
        found = body_errors(defs, t, d, s)
        record(bool(found), f"negative control caught: {label}" + (f"  [{found[0]}]" if found else ""))

    mutated("misspelled DCR property (filePattern)",
            lambda t, d, s: d["properties"]["dataSources"]["logFiles"][0].update(filePattern=d["properties"]["dataSources"]["logFiles"][0].pop("filePatterns")))
    mutated("DCR stream column typed dateTime (Tables casing)",
            lambda t, d, s: d["properties"]["streamDeclarations"]["Custom-Json-LinuxSensorEvents"]["columns"][0].update(type="dateTime"))
    mutated("table column typed datetime (DCR casing)",
            lambda t, d, s: t["properties"]["schema"]["columns"][0].update(type="datetime"))
    mutated("outputStream not matching the table",
            lambda t, d, s: d["properties"]["dataFlows"][0].update(outputStream="Custom-Wrong_CL"))
    mutated("saved search missing required category",
            lambda t, d, s: s[0][1]["properties"].pop("category"))
    mutated("wildcard deeper than the parent folder",
            lambda t, d, s: d["properties"]["dataSources"]["logFiles"][0].update(filePatterns=["/var/*/yelloweye/x/events-*.json"]))
    mutated("stream column missing from the table",
            lambda t, d, s: d["properties"]["streamDeclarations"]["Custom-Json-LinuxSensorEvents"]["columns"].append({"name": "Bogus", "type": "string"}))

    # events
    gen = subprocess.run([sys.executable, str(TOOLS / "gen_events.py"), "--stdout", "--hosts", "3", "--rounds", "2", "--seed", "7", "--gap"],
                         capture_output=True, check=False)
    lines = gen.stdout.splitlines()
    record(gen.returncode == 0 and len(lines) > 50, f"gen_events.py produced {len(lines)} synthetic events")
    now = validate_events.datetime.now(validate_events.timezone.utc)
    n, e, w = validate_events.check_stream("generated", gen.stdout, now)
    record(e == 0, f"generated events pass validate_events.py ({n} records, {e} errors, {w} warnings)")

    good = json.loads(lines[1])

    # bad_line passes when the validator reports at least one error for the bytes given. variant,
    # after it, returns the known-good event with some columns changed (None removes a column).
    def bad_line(label, raw):
        _, errs, _ = validate_events.check_stream(label, raw, now)
        record(errs > 0, f"negative control caught: {label}")

    def variant(**changes):
        rec = dict(good)
        for k, v in changes.items():
            if v is None:
                rec.pop(k, None)
            else:
                rec[k] = v
        return (json.dumps(rec) + "\n").encode()

    bad_line("nested JSON value", variant(AdditionalFields={"a": 1}))
    bad_line("column not in the table", variant(ParentProcessName="bash"))
    bad_line("dateTime without a time zone", variant(TimeGenerated="2026-11-22T18:00:00"))
    bad_line("required field missing (ReportId)", variant(ReportId=None))
    bad_line("long given as a string", variant(ReportId="42"))
    bad_line("unknown ActionType", variant(ActionType="ProcessStarted"))
    bad_line("invalid IP address", variant(ActionType="ConnectionRequest", RemoteIP="203.0.113.999", RemotePort=443,
                                           LocalIP="198.51.100.20", LocalPort=40000, Protocol="Tcp", InitiatingProcessId=4100))
    bad_line("pretty-printed (multi-line) JSON", json.dumps(good, indent=2).encode() + b"\n")
    bad_line("UTF-8 BOM at file start", b"\xef\xbb\xbf" + variant())

    # the health queries, as their Python models, over the synthetic events
    import query_model
    synth = [query_model.prepare(json.loads(raw)) for raw in lines]
    last = max(ev["_t"] for ev in synth)
    gaps = query_model.reportid_gaps(synth, last + 16 * query_model.MIN)
    record(len(gaps) == 3 and all(g["MissingEvents"] == 6 for g in gaps),
           f"reportid-gaps model finds the planted holes: {[g['MissingEvents'] for g in gaps]} (3 hosts, 3 per round, 2 rounds)")
    plain = subprocess.run([sys.executable, str(TOOLS / "gen_events.py"), "--stdout", "--hosts", "3", "--rounds", "2", "--seed", "7"],
                           capture_output=True, check=False)
    whole = [query_model.prepare(json.loads(raw)) for raw in plain.stdout.splitlines()]
    record(query_model.reportid_gaps(whole, max(ev["_t"] for ev in whole) + 16 * query_model.MIN) == [],
           "reportid-gaps model reports nothing for the same events without holes")
    quiet = query_model.sensor_silence(synth, last + 16 * query_model.MIN)
    record(len(quiet) == 3 and all(r["LastReason"] == "interval" for r in quiet) and query_model.sensor_silence(synth, last + query_model.MIN) == [],
           f"sensor-silence model: {len(quiet)} hosts silent 16 minutes after their last heartbeat, none after 1 minute")
    health = query_model.sensor_health(synth, last + query_model.MIN)
    record(len(health) == 3 and all(r["Attention"] == "" and r["SelfCheck"] == "file:ok" for r in health),
           "sensor-health model reads the heartbeat fields of the synthetic events")
    rc = subprocess.run([sys.executable, "-I", str(TOOLS / "gen_syslog_parser.py"), "--check"], capture_output=True, text=True, check=False)
    record(rc.returncode == 0, "LinuxSensorEventsSyslog.kql matches table.json (gen_syslog_parser.py --check)")

    # KQL
    node = shutil.which("node")
    kq = TOOLS / "kqlcheck"
    if node and (kq / "node_modules").exists():
        r = subprocess.run([node, "kqlcheck.js"], cwd=kq, capture_output=True, text=True, check=False)
        record(r.returncode == 0, "kqlcheck.js: all KQL parses and type-checks (with its own negative controls)")
        if r.returncode:
            print(r.stdout)
        # The queries themselves, run by kqlrun.js. First the runner: it has to be right about the
        # language before it can be right about a query.
        for script, what in (("kqlrun_test.js", "the runner follows the documentation of KQL"),
                             ("query_test.js", "the queries, the functions and every query in the documents return the rows they should"),
                             ("hunting_test.js", "the hunting queries find the behaviour, its variants, and not the everyday thing next to it")):
            r = subprocess.run([node, script], cwd=kq, capture_output=True, text=True, check=False)
            record(r.returncode == 0, f"{script}: {what} ({(r.stdout.strip().splitlines() or ['no output'])[-1]})")
            if r.returncode:
                print("\n".join(x for x in r.stdout.splitlines() if not x.startswith("ok ")) + r.stderr)
    else:
        print("SKIP  kqlcheck.js and the tests that run the queries (needs node and `npm install` in tools/kqlcheck)")

    # DCR transform: generated from redaction.py, only DCR-supported functions, rules hold
    dcr = json.loads((TOOLS.parent / "dcr.template.json").read_text(encoding="utf-8"))
    flows = dcr["properties"]["dataFlows"]
    record(all(f["transformKql"] == redaction.transform_kql() for f in flows),
           "dcr.template.json transformKql matches redaction.py (run redaction.py --write-template after edits)")
    for f in flows:
        bad = dcr_unsupported(f["transformKql"])
        record(not bad, "transformKql uses only functions Azure Monitor transformations support" + (f" (not: {bad})" if bad else ""))
    neg = dcr_unsupported("source | extend X = replace_regex(ProcessCommandLine, @'a', @'b') | extend Y = todynamic(X)")
    record(sorted(neg) == ["replace_regex", "todynamic"], f"negative control caught: replace_regex/todynamic in a transform ({neg})")
    rc = subprocess.run([sys.executable, "-I", str(TOOLS / "redaction.py"), "--test"], capture_output=True, text=True, check=False)
    record(rc.returncode == 0, "redaction.py: positive and negative command-line corpus (" + rc.stdout.strip().splitlines()[-1] + ")")

    shutil.rmtree(tmp, ignore_errors=True)
    passed = sum(results)
    print(f"\n{passed} passed, {len(results) - passed} failed")
    return 0 if passed == len(results) else 1


if __name__ == "__main__":
    sys.exit(main())
