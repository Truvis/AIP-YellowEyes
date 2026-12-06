#!/usr/bin/env python3
"""fuzz_validate_events.py: property-based fuzzing of validate_events.py.

The validator is the gate in front of AMA, so it reads whatever a buggy or compromised sensor
writes. Properties checked:
  1. check_record and check_stream never raise, whatever the input
  2. every synthetic event from gen_events.py passes (no false positives)
  3. breaking any one typed column of a valid event is caught (no false negatives)
  4. JSON that other parsers read differently than Python's is rejected: NaN/Infinity,
     duplicate keys, lone surrogates
Run: python3 -I sentinel/tools/fuzz_validate_events.py     (needs: pip install hypothesis)
"""
import contextlib
import io
import json
import os
import pathlib
import subprocess
import sys
from datetime import datetime, timezone

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

TOOLS = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(TOOLS))
import validate_events as ve

# A fixed "now", so that a failing example is the same on every run. SETTINGS: the number of
# examples per property (FUZZ_EXAMPLES, 600 by default) and no time limit. JSONV is any JSON
# value up to a small size. REC is an object whose keys are a mix of real column names and
# arbitrary text.
NOW = datetime(2026, 11, 22, tzinfo=timezone.utc)
SETTINGS = settings(max_examples=int(os.environ.get("FUZZ_EXAMPLES", "600")), deadline=None,
                    suppress_health_check=[HealthCheck.too_slow, HealthCheck.filter_too_much])
JSONV = st.recursive(st.none() | st.booleans() | st.integers() | st.floats() | st.text(max_size=30),
                     lambda c: st.lists(c, max_size=3) | st.dictionaries(st.text(max_size=10), c, max_size=3),
                     max_leaves=10)
COLS = sorted(ve.COLS)
REC = st.dictionaries(st.sampled_from(COLS) | st.text(max_size=12), JSONV, max_size=12)


def quiet(fn, *a):
    """Run fn with stdout captured as strict UTF-8, like a real pipe would be."""
    buf = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", errors="strict")
    with contextlib.redirect_stdout(buf):
        r = fn(*a)
        buf.flush()
    return r


# Property 1 for a single record: no exception, whatever the value.
@SETTINGS
@given(REC | JSONV)
def test_record_never_raises(rec):
    ve.check_record(rec, NOW)


# Property 1 for a stream: arbitrary bytes and encoded objects, joined by newlines.
@SETTINGS
@given(st.lists(st.one_of(st.binary(max_size=80), REC.map(lambda r: json.dumps(r).encode())), max_size=8))
def test_stream_never_raises(lines):
    quiet(ve.check_stream, "fuzz", b"\n".join(lines), NOW)


# Valid events to start from: the generator's output with a fixed seed. WRONG has, for every
# column type, a value that is not of that type.
SYNTH = [json.loads(x) for x in subprocess.run(
    [sys.executable, "-I", str(TOOLS / "gen_events.py"), "--stdout", "--hosts", "2", "--rounds", "2", "--seed", "7"],
    capture_output=True, text=True, check=True).stdout.splitlines() if x.strip()]
WRONG = {"int": "not-a-number", "long": "1.5", "boolean": "yes", "dateTime": "22/11/2026 10:00", "real": "x",
         "string": 12345, "guid": "nope"}


# Properties 2 and 3: a synthetic event passes, and the same event with one typed column
# replaced by a wrong value does not.
@SETTINGS
@given(st.sampled_from(SYNTH), st.data())
def test_breaking_a_typed_column_is_caught(ev, data):
    assert ve.check_record(ev, NOW)[0] == [], ev
    typed = [k for k in ev if ve.COLS.get(k) in WRONG and ev[k] is not None]
    k = data.draw(st.sampled_from(typed))
    bad = dict(ev, **{k: WRONG[ve.COLS[k]]})
    assert ve.check_record(bad, NOW)[0], f"{k} -> {bad[k]!r} not caught"


# stream_errors runs check_stream and returns its error count and what it printed.
def stream_errors(raw):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        _, errs, _ = ve.check_stream("x", raw, NOW)
    return errs, out.getvalue()


def regressions():
    """Inputs found by fuzzing or review; each crashed or slipped past kit v2's validator."""
    good = json.dumps(SYNTH[0])
    results = {}
    cases = {
        "unhashable ActionType": b'{"ActionType": ["ProcessCreated"]}',
        "100k-deep nesting": b"[" * 100000 + b"]" * 100000,
        "NaN literal": good[:-1].encode() + b', "FileSize": NaN}',
        "valid synthetic event (control)": good.encode(),
        "Infinity literal": good[:-1].encode() + b', "FileSize": Infinity}',
        "duplicate key, otherwise valid": good[:-1].encode() + b', "DeviceName": "somebody-else"}',
        "lone surrogate in a key": good[:-1].encode() + b', "\\ud800": 1}',
        "lone surrogate in a value": good[:-1].encode() + b', "FileName": "a\\udc00b"}',
    }
    for label, raw in cases.items():
        try:
            buf = io.TextIOWrapper(io.BytesIO(), encoding="utf-8", errors="strict")
            with contextlib.redirect_stdout(buf):
                _, errs, _ = ve.check_stream("x", raw, NOW)
                buf.flush()
            results[label] = "rejected" if errs else "ACCEPTED"
        except BaseException as e:  # noqa: BLE001  record crashes, including RecursionError
            results[label] = f"CRASH {type(e).__name__}"
    return results


# Run as a script: the fixed regression inputs first, then the three properties. The exit code
# is 1 if anything failed.
if __name__ == "__main__":
    failed = 0
    reg = regressions()
    for k, v in reg.items():
        print(f"regression {k}: {v}")
    failed += sum(v != ("ACCEPTED" if "control" in k else "rejected") for k, v in reg.items())
    for t in (test_record_never_raises, test_stream_never_raises, test_breaking_a_typed_column_is_caught):
        try:
            t()
            print(f"{t.__name__}: ok")
        except Exception as e:  # noqa: BLE001
            failed += 1
            print(f"{t.__name__}: FAIL {type(e).__name__}: {str(e)[:300]}")
    sys.exit(1 if failed else 0)
