#!/usr/bin/env python3
"""dev/fuzz_score.py: property-based fuzzing of score.py's log parsers.

The parsers read logs that other processes on the host influence (any user's argv lands in
the eBPF, audit and snoopy logs; the sensor's JSONL is the thing under test), so a hostile or
merely odd line must never crash scoring or flip a result. Properties checked:
  1. no parser raises on arbitrary input
  2. well-formed corpus lines are still recognised when buried in arbitrary noise
Run: python3 -I dev/fuzz_score.py      (needs: pip install hypothesis)
"""
import json
import os
import pathlib
import sys
import tempfile

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

# score.py is one directory up. It is imported as a module, so that the parsers can be called
# directly.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import score

# The number of examples per property (FUZZ_EXAMPLES, 600 by default), without a time limit
# for a single example.
SETTINGS = settings(max_examples=int(os.environ.get("FUZZ_EXAMPLES", "600")), deadline=None,
                    suppress_health_check=[HealthCheck.too_slow])

# lines built from fragments real logs contain, so the fuzzer reaches the deep branches
FRAG = st.sampled_from([
    'execve("', 'execveat(', '", ["', '"], ', ') = 0', ') = -1 ENOENT', '0x7ffd1234', 'AT_FDCWD, ',
    '"', '\\"', '[', ']', ' ', '/var/lib/exec-corpus/bin/mark-T01', 'mark-T01', 'MARK-T01',
    'type=SYSCALL msg=audit(11/22/26 10:00:00.000:1) : ', 'syscall=execve ', 'success=yes ', 'success=no ',
    'exe=', ' subj=', ' key=', 'type=EXECVE msg=audit(x) : argc=2 ', 'a0=', 'a1=', '----', '\n',
    'ENTER execve pid=1 comm=x ', 'file=', ' argv=', 'EXEC pid=1 old_pid=1 comm=x file=',
    '[uid:0 sid:1 tty:(none) cwd:/]: ', '   ', '\t', '\x00', '�', '{', '}',
])
# NOISE: any text, or a string put together from the fragments. LOG: up to 30 such lines.
NOISE = st.one_of(st.text(max_size=200), st.lists(FRAG, max_size=25).map("".join))
LOG = st.lists(NOISE, max_size=30).map("\n".join)

# One well-formed line per observer, all for test T01: what each parser has to find again
# inside the noise.
GOOD_STRACE = 'execve("/var/lib/exec-corpus/bin/mark-T01", ["mark-T01", "MARK-T01"], 0x7ffc /* 9 vars */) = 0'
GOOD_SNOOPY = "[login:root ssh:(undefined) sid:1 tty:(none) uid:0 cwd:/]: mark-T01 MARK-T01"
GOOD_BPF = ["ENTER execve pid=7 comm=launcher file=/var/lib/exec-corpus/bin/mark-T01 argv=mark-T01 MARK-T01",
            "EXEC pid=7 old_pid=7 comm=mark-T01 file=/var/lib/exec-corpus/bin/mark-T01"]
GOOD_SENSOR = json.dumps({"TimeGenerated": "2030-01-01T00:00:00.000Z", "ActionType": "ProcessCreated",
                          "ExecPath": "/var/lib/exec-corpus/bin/mark-T01", "ProcessCommandLine": "mark-T01 MARK-T01"})


# write: a log file in the temporary directory. surrogatepass lets a lone surrogate from the
# fuzzer through to the file as bytes, which is what a log with broken text looks like.
def write(d, name, text):
    with open(os.path.join(d, name), "w", encoding="utf-8", errors="surrogatepass") as fh:
        fh.write(text)


# seen: one of the records is the exec of test 1, by the matching rule score.py uses for the
# ordinary tests.
def seen(recs):
    return any(score.target(1)(r) for r in recs)


# Property 2 for strace, snoopy and bpftrace: the good line between two blocks of noise is
# still found. For audit, further down, only property 1 is tested: no exception.
@SETTINGS
@given(LOG, LOG)
def test_strace(before, after):
    with tempfile.TemporaryDirectory() as d:
        write(d, "strace.1", f"{before}\n{GOOD_STRACE}\n{after}")
        assert seen(score.parse_strace(d))


@SETTINGS
@given(LOG, LOG)
def test_snoopy(before, after):
    with tempfile.TemporaryDirectory() as d:
        write(d, "snoopy.log", f"{before}\n{GOOD_SNOOPY}\n{after}")
        assert seen(score.parse_snoopy(d))


@SETTINGS
@given(LOG)
def test_audit(noise):
    with tempfile.TemporaryDirectory() as d:
        write(d, "audit.log", noise)
        score.parse_audit(d)


@SETTINGS
@given(LOG, LOG)
def test_bpftrace(before, after):
    with tempfile.TemporaryDirectory() as d:
        write(d, "bpftrace.log", f"{before}\n" + "\n".join(GOOD_BPF) + f"\n{after}")
        done, _ = score.parse_bpftrace(d)
        assert seen(done)


# For the sensor's JSON lines: any JSON value, and objects whose keys are the columns the
# parser reads, with values of any type, time stamps in several spellings among them.
JSONV = st.recursive(st.none() | st.booleans() | st.integers() | st.floats() | st.text(max_size=40),
                     lambda c: st.lists(c, max_size=4) | st.dictionaries(st.text(max_size=12), c, max_size=4),
                     max_leaves=12)
SENSOR_KEYS = st.sampled_from(["TimeGenerated", "ActionType", "ExecPath", "FolderPath", "ProcessCommandLine"])
SENSOR_REC = st.dictionaries(SENSOR_KEYS, JSONV | st.sampled_from(
    ["ProcessCreated", "2026-11-22T10:00:00", "2026-11-22T10:00:00Z", "2026-11-22T10:00:00+05:30", "garbage"]))


@SETTINGS
@given(st.lists(SENSOR_REC | JSONV, max_size=12), st.lists(st.text(max_size=60), max_size=5))
def test_sensor(records, raw_lines):
    with tempfile.TemporaryDirectory() as d:
        lines = [json.dumps(r) for r in records] + raw_lines + [GOOD_SENSOR]
        write(d, "events-1.json", "\n".join(lines))
        recs = score.parse_sensor(d, os.path.join(d, "events-*.json"), "2026-11-22T00:00:00Z")
        assert seen(recs)


def regressions():
    """Inputs found by fuzzing or review; each crashed kit v2's score.py."""
    with tempfile.TemporaryDirectory() as d:
        write(d, "strace.1", 'execve(0x55d0c0de, ["x"], 0x7ffc /* 1 var */) = -1 EFAULT (Bad address)\n'
                             'execveat(3</x>, ...) = 0\n' + GOOD_STRACE)
        assert seen(score.parse_strace(d)), "strace: pointer path / unparsed execveat"
        write(d, "snoopy.log", "[uid:0]:    \n" + GOOD_SNOOPY)
        assert seen(score.parse_snoopy(d)), "snoopy: whitespace-only command"
        naive = json.dumps({"TimeGenerated": "2030-01-01T00:00:00", "ActionType": "ProcessCreated",
                            "ProcessCommandLine": "x"})
        deep = "[" * 100000 + "]" * 100000
        write(d, "events-1.json", f"{naive}\n{deep}\n{GOOD_SENSOR}")
        assert seen(score.parse_sensor(d, os.path.join(d, "events-*.json"), "2026-11-22T00:00:00Z")), \
            "sensor: naive timestamp / deeply nested JSON"
    with tempfile.TemporaryDirectory() as d:   # whole pipeline: lone surrogate in a matching record
        evil = json.dumps({"TimeGenerated": "2030-01-01T00:00:00Z", "ActionType": "ProcessCreated",
                           "ExecPath": "\ud800/mark-T01", "ProcessCommandLine": "mark-T01 MARK-T01"})
        write(d, "events-1.json", evil)
        write(d, "strace.1", GOOD_STRACE)   # a second observer with a different image -> path is printed
        write(d, "observers.json", json.dumps({"strace": 1, "auditd": 0, "ebpf": 0, "snoopy": 0, "sensor": 1,
                                               "sensor_glob": os.path.join(d, "events-*.json"),
                                               "run_start": "2026-11-22T00:00:00Z"}))
        import contextlib
        import io
        with contextlib.redirect_stdout(io.TextIOWrapper(io.BytesIO(), encoding="utf-8")):
            score.main(d)
        with open(os.path.join(d, "results.md"), encoding="utf-8") as fh:
            assert "\\ud800" in fh.read(), "results.md: lone surrogate"
    print("regressions: ok")


# Run as a script: the regressions first, then the five properties. A failure is printed and
# the others still run, so that one run shows everything.
if __name__ == "__main__":
    failed = 0
    regressions_ok = True
    try:
        regressions()
    except Exception as e:  # noqa: BLE001  report and keep fuzzing, so one run shows everything
        regressions_ok = False
        print(f"regressions: FAIL {type(e).__name__}: {e}")
    for t in (test_strace, test_snoopy, test_audit, test_bpftrace, test_sensor):
        try:
            t()
            print(f"{t.__name__}: ok")
        except Exception as e:  # noqa: BLE001
            failed += 1
            print(f"{t.__name__}: FAIL {type(e).__name__}: {str(e)[:400]}")
    sys.exit(1 if failed or not regressions_ok else 0)
