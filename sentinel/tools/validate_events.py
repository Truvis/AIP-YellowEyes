#!/usr/bin/env python3
"""validate_events.py: check Defender-profile JSON Lines before AMA ships them.

Every line must be what AMA's Custom JSON Logs collector and the table expect:
  - one flat JSON object per line, UTF-8, no BOM, LF line endings (AMA: JSON Lines,
    nesting not supported, ASCII or UTF-8 only)
  - only columns that exist in table.json, each value of the column's type
  - TimeGenerated and other dateTime values as ISO 8601 with a time zone
  - the fields contract.json requires for the event's ActionType
  - sane values: IPs parse, ports 0-65535, SHA256 is 64 hex chars
  - JSON that parsers disagree on is rejected (RFC 8259 calls the behaviour unpredictable):
    duplicate keys, lone UTF-16 surrogate escapes, and the non-standard NaN/Infinity literals

Usage: validate_events.py <file-or-dir> [...]    (a directory means its events-*.json files)
       sensor-output | validate_events.py -
Exit status 1 if any line fails. Use it in the sensor's CI and on canary hosts.
"""
import ipaddress
import json
import pathlib
import re
import sys
from datetime import datetime, timedelta, timezone

# The two files this validator enforces: the table (which columns exist, and their types) and
# the contract (which fields an event type needs). LIMITS are the ranges of the table's two
# integer types. HEX64 is the shape of a SHA-256.
SENTINEL = pathlib.Path(__file__).resolve().parent.parent
TABLE = json.loads((SENTINEL / "table.json").read_text(encoding="utf-8"))
CONTRACT = json.loads((SENTINEL / "contract.json").read_text(encoding="utf-8"))
COLS = {c["name"]: c["type"] for c in TABLE["properties"]["schema"]["columns"]}
LIMITS = {"int": (-2**31, 2**31 - 1), "long": (-2**63, 2**63 - 1)}
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")


# json.loads calls this for NaN, Infinity and -Infinity, which Python accepts and JSON does
# not have.
def _no_constants(name):
    raise ValueError(f"{name} is not valid JSON")


# json.loads hands every object to this as a list of pairs. A key that comes twice is refused:
# one parser would take the first value and another the last.
def _no_duplicates(pairs):
    seen = set()
    for k, _ in pairs:
        if k in seen:
            raise ValueError(f"duplicate key {k!r} (parsers disagree on which value wins)")
        seen.add(k)
    return dict(pairs)


# has_lone_surrogate looks for half of a UTF-16 pair anywhere in a decoded value. Python
# accepts the escape. UTF-8 cannot represent it, and what a receiver makes of it is not defined.
def has_lone_surrogate(v):
    if isinstance(v, str):
        return any(0xD800 <= ord(c) <= 0xDFFF for c in v)
    if isinstance(v, dict):
        return any(has_lone_surrogate(k) or has_lone_surrogate(x) for k, x in v.items())
    if isinstance(v, list):
        return any(has_lone_surrogate(x) for x in v)
    return False


# loads_strict is json.loads with the two refusals above.
def loads_strict(text):
    return json.loads(text, parse_constant=_no_constants, object_pairs_hook=_no_duplicates)


# parse_dt accepts ISO 8601 with a time zone (Z or an offset) and returns a datetime, else
# None. The pattern is tested first because fromisoformat alone also takes forms without a zone.
def parse_dt(v):
    if not isinstance(v, str) or not re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$", v):
        return None
    try:
        return datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        return None


# type_ok says whether a JSON value fits a column type. None always fits: an absent value is a
# null column. A boolean is not a number here, although Python says it is one.
def type_ok(ctype, v):
    if v is None:
        return True
    if ctype in ("int", "long"):
        lo, hi = LIMITS[ctype]
        return isinstance(v, int) and not isinstance(v, bool) and lo <= v <= hi
    if ctype == "real":
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    if ctype == "boolean":
        return isinstance(v, bool)
    if ctype == "dateTime":
        return parse_dt(v) is not None
    if ctype == "guid":
        return isinstance(v, str) and re.match(r"^[0-9a-fA-F-]{36}$", v) is not None
    if ctype == "dynamic":
        return True
    return isinstance(v, str)


# check_record returns (errors, warnings) for one event. An error is something that would lose
# or damage data on the way into the table. A warning is something that works and should not
# be so.
def check_record(rec, now):
    errs, warns = [], []
    if not isinstance(rec, dict):
        return ["line is not a JSON object"], warns
    for k, v in rec.items():
        if k not in COLS:
            errs.append(f"unknown column {k!r} (AMA would drop it; add it to table.json or remove it)")
            continue
        if isinstance(v, (dict, list)):
            errs.append(f"{k} is nested JSON; AMA JSON collection does not support nesting (serialize it into AdditionalFields)")
        elif not type_ok(COLS[k], v):
            errs.append(f"{k}={v!r} is not a valid {COLS[k]}")
    action = rec.get("ActionType")
    if not isinstance(action, str) or action not in CONTRACT["required_by_action"]:
        errs.append(f"unknown ActionType {action!r}")
        need = CONTRACT["required_always"]
    else:
        need = CONTRACT["required_always"] + CONTRACT["required_by_action"][action]
    for k in need:
        if rec.get(k) in (None, ""):
            errs.append(f"{action!r}: required field {k} missing or empty")
    for k in CONTRACT.get("populated_by_agent", []):
        if k in rec:
            warns.append(f"{k} is filled in by AMA; the sensor should not write it")
    for k in ("RemoteIP", "LocalIP"):
        if rec.get(k):
            try:
                ipaddress.ip_address(rec[k])
            except ValueError:
                errs.append(f"{k}={rec[k]!r} is not an IP address")
    for k in ("RemotePort", "LocalPort"):
        if isinstance(rec.get(k), int) and not 0 <= rec[k] <= 65535:
            errs.append(f"{k}={rec[k]} out of range")
    if rec.get("SHA256") and not HEX64.match(str(rec["SHA256"])):
        errs.append("SHA256 is not 64 hex characters")
    if isinstance(rec.get("AdditionalFields"), str) and rec["AdditionalFields"]:
        try:
            json.loads(rec["AdditionalFields"])
        except ValueError:
            errs.append("AdditionalFields is not valid JSON text")
    # ExecPath is the string the caller passed to exec ("./tool", "/dev/fd/3"): relative is legitimate there.
    # The resolved columns are the ones a detection joins on, so those must be absolute.
    for k in ("FolderPath", "InitiatingProcessFolderPath", "PreviousFolderPath"):
        v = rec.get(k)
        if isinstance(v, str) and v not in ("", "unknown") and not v.startswith("/"):    # "unknown": gone before the sensor could look
            warns.append(f"{k}={v!r} is not absolute: resolve it from the kernel file object, not the exec argument")
    t = parse_dt(rec.get("TimeGenerated"))
    if t and t > now + timedelta(minutes=5):
        warns.append("TimeGenerated is more than 5 minutes in the future (clock skew?)")
    return errs, warns


# check_stream checks a file or a stream line by line and prints what it finds. It returns
# (records, errors, warnings).
def check_stream(name, raw, now):
    errs = warns = n = 0
    if raw.startswith(b"\xef\xbb\xbf"):
        print(f"{name}: ERROR file starts with a UTF-8 BOM")
        errs += 1
    for i, line in enumerate(raw.split(b"\n"), 1):
        if not line.strip():
            continue
        n += 1
        problems, cautions = [], []
        if line.endswith(b"\r"):
            cautions.append("CRLF line ending")
            line = line[:-1]
        try:
            rec = loads_strict(line.decode("utf-8"))
        except UnicodeDecodeError:
            problems.append("not valid UTF-8")
        except RecursionError:
            problems.append("JSON nested too deeply to parse")
        except ValueError as e:
            problems.append(f"not a single-line JSON object ({getattr(e, 'msg', e)})")
        else:
            if has_lone_surrogate(rec):
                problems.append("contains a lone UTF-16 surrogate escape (not representable in UTF-8)")
            p, c = check_record(rec, now)
            problems += p
            cautions += c
        for p in problems:
            print(f"{name}:{i}: ERROR {p}")
        for c in cautions:
            print(f"{name}:{i}: warn  {c}")
        errs += len(problems)
        warns += len(cautions)
    return n, errs, warns


def main(argv):
    sys.stdout.reconfigure(errors="backslashreplace")   # file names and values are untrusted text
    if not argv:
        print(__doc__)
        return 2
    now = datetime.now(timezone.utc)
    total = bad = cautions = 0
    for arg in argv:
        if arg == "-":
            sources = [("<stdin>", sys.stdin.buffer.read())]
        else:
            p = pathlib.Path(arg)
            files = sorted(p.glob("events-*.json")) if p.is_dir() else [p]
            sources = [(str(f), f.read_bytes()) for f in files]
        for name, raw in sources:
            n, e, w = check_stream(name, raw, now)
            total, bad, cautions = total + n, bad + e, cautions + w
    print(f"{total} record(s), {bad} error(s), {cautions} warning(s)")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
