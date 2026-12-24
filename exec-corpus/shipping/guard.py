#!/usr/bin/env python3
"""guard.py: shipping/run.sh against a Vector that says and does what this test tells it to.

  python3 -I guard.py            no root, no network, about half a minute
  python3 -I guard.py --shell "/opt/bash-4.2/bin/bash"      run.sh by another bash (CentOS 7 has 4.2)
  python3 -I guard.py --faults   plants one mistake after another into run.sh: each has to be noticed

lab.py shows that run.sh and the real Vector lose nothing. This shows what run.sh does with what
Vector can say, one case at a time, also what a real one does once in a thousand runs: a position
left half written, a line of 60 KB before the one that matters, a disk that is full. The messages
are Vector 0.60's own, from requests that a server answered with the status in question."""
import concurrent.futures as cf, json, os, shutil, signal, subprocess, sys, tempfile, time

RUN = None
KIT = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
FAKE = r'''#!/usr/bin/python3 -I
import json, os, signal, sys, time
if "validate" in sys.argv: sys.exit(0)
d = os.path.dirname(os.path.abspath(sys.argv[0])); n = len(os.listdir(d + "/runs")); open(f"{d}/runs/{n}", "w").write(" ".join(sys.argv[1:]))
st = d + "/state/yelloweye/"; os.makedirs(st, exist_ok=True)
signal.signal(signal.SIGTERM, lambda *a: sys.exit(0))
at = [f for f in ("checkpoints.new.json", "checkpoints.json") if os.path.exists(st + f)]      # the first is what Vector prefers
open(f"{d}/began", "a").write((str(json.load(open(st + at[0]))["position"]) if at else "0") + "\n")
script = json.load(open(d + "/script.json"))
for what, x in script[min(n, len(script) - 1)]:
    if what == "say": sys.stdout.write(x + "\n"); sys.stdout.flush()
    elif what == "part": sys.stdout.write(x); sys.stdout.flush()
    elif what == "at":
        open(st + "checkpoints.new.json", "w").write(json.dumps({"position": x})); os.rename(st + "checkpoints.new.json", st + "checkpoints.json")
    elif what == "half": open(st + "checkpoints.new.json", "w").write(json.dumps({"position": x}))
    elif what == "sleep": time.sleep(x)
    elif what == "wait":
        while not os.path.exists(f"{d}/{x}"): time.sleep(0.01)
    elif what == "end": sys.exit(0)
time.sleep(60)
'''
LINE = '2026-12-24T12:57:06.631846Z ERROR sink{component_kind="sink" component_id=x component_type=y}: '


def refusal(reason, n=1, count=20, error="None"):
    """The three lines Vector writes about one request it gives up."""
    return [("say", LINE + f'vector::sinks::util::retries: Not retriable; dropping the request. reason="{reason}"')] * (reason is not None) + [
            ("say", LINE + f'vector_common::internal_event::service: Service call failed. No retries or retries exhausted. error={error} request_id={n} error_type="request_failed" stage="sending"'),
            ("say", LINE + f'vector_common::internal_event::component_events_dropped: Events dropped intentional=false count={count} reason="Service call failed. No retries or retries exhausted."')]


BAD, NO = "Default retry strategy: Bad Request", "Default retry strategy: Forbidden"


class Guard:
    def __init__(self, script, **env):
        self.d = tempfile.mkdtemp(prefix="yeguard.")
        os.makedirs(self.d + "/runs"); os.makedirs(self.d + "/state/yelloweye"); os.makedirs(self.d + "/bin")
        open(self.d + "/vector", "w").write(FAKE); os.chmod(self.d + "/vector", 0o755)
        json.dump(script, open(self.d + "/script.json", "w"))
        open(self.d + "/c.yaml", "w").write("sources:\n  yelloweye:\n    include: [/x]\nsinks:\n  x:\n    batch: {timeout_secs: 5}\n    acknowledgements: {enabled: true}\n")
        self.env = {**os.environ, "PATH": self.d + "/bin:" + os.environ["PATH"], "YELLOWEYE_VECTOR": self.d + "/vector", "YELLOWEYE_SHIP_CONF": self.d + "/c.yaml", "YELLOWEYE_SHIP_STATE": self.d + "/state",
                    "YELLOWEYE_SHIP_PAUSE": "1", **{f"YELLOWEYE_SHIP_{k}": str(v) for k, v in env.items()}}
        self.text = ""

    def run(self, seconds, kill=False):
        """run.sh once: its exit status (None: it was still running), and how long it took. kill: with SIGKILL."""
        t = time.time()
        p = subprocess.Popen([RUN or f"{KIT}/shipping/run.sh", "x"], env=self.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
        try:
            out, _ = p.communicate(timeout=seconds); rc = p.returncode
        except subprocess.TimeoutExpired:
            os.killpg(p.pid, signal.SIGKILL) if kill else p.terminate()
            out, _ = p.communicate(timeout=20); rc = None
        self.text += out
        return rc, time.time() - t

    def copy(self):
        try:
            return json.load(open(self.d + "/state/confirmed.json"))["position"]
        except FileNotFoundError:
            return 0

    def began(self):
        return [int(x) for x in open(self.d + "/began")]

    def refused(self):
        try:
            return open(self.d + "/state/refused").read().split()
        except FileNotFoundError:
            return None

    def held(self, times):
        """As if the destination had refused what comes after 100 for so many times the patience (of 100 s)."""
        open(self.d + "/state/confirmed.json", "w").write(json.dumps({"position": 100}))
        where = subprocess.run(["cksum"], stdin=open(self.d + "/state/confirmed.json"), capture_output=True, text=True).stdout.strip().replace(" ", "-")
        open(self.d + "/state/refused", "w").write(f"{where} 30 {int(time.time()) - times * 100}\n")

    def close(self):
        shutil.rmtree(self.d, ignore_errors=True)


def case(f):
    CASES.append(f)
    return f


CASES = []


@case
def leftover():
    """a position that a kill left half finished is not taken for the confirmed one"""
    g = Guard([[("at", 100), ("sleep", 3), ("half", 200), *refusal(NO), ("sleep", 30)], [("sleep", 30)]])
    g.run(15); g.run(2)
    return g, g.began() == [0, 100] and g.copy() == 100, g.began()


@case
def long_line():
    """a drop behind a line of 60 KB is seen before the position behind it is taken"""
    g = Guard([[("at", 100), ("sleep", 2.5), ("say", LINE + "Response contained errors. " + "x" * 60000), *refusal(NO), ("at", 200), ("sleep", 30)]])
    rc, _ = g.run(20)
    return g, rc == 1 and g.copy() == 100, f"exit {rc}, copy at {g.copy()}"


@case
def in_two_parts():
    """a line that comes in two parts, with a pause between them, is one line"""
    a, b = refusal(None)[-1][1].split("intentional=")
    g = Guard([[("at", 100), ("sleep", 2.5), ("part", a + "intentio"), ("sleep", 2.2), ("say", "nal=" + b), ("at", 200), ("sleep", 30)]])
    rc, _ = g.run(20)
    return g, rc == 1 and g.copy() == 100, f"exit {rc}, copy at {g.copy()}"


@case
def babble():
    """a log that never pauses does not keep the position from being taken"""
    g = Guard([[("at", 100)] + [x for i in range(1200) for x in (("say", "INFO something"), ("sleep", 0.01))]])
    g.run(9, kill=True)
    return g, g.copy() == 100, f"copy at {g.copy()}"


@case
def reasons():
    """what is about the events starts the clock, what is about the destination does not"""
    contents = [BAD, "Custom retry strategy: Unprocessable Entity", "error type: document_parsing_exception, reason: failed to parse field [x]. Preview of field's value: 'Unauthorized'", "error type: strict_dynamic_mapping_exception, reason: mapping set to strict",
                "error type: illegal_argument_exception, reason: Limit of total fields [1000] has been exceeded", "Default retry strategy: Payload Too Large", "Client request was not valid for unknown reasons.", "Client sent a payload that is too large."]
    state = [NO, "Default retry strategy: Unauthorized", "Default retry strategy: Not Found", "Default retry strategy: Service Unavailable", "error type: security_exception, reason: missing authentication credentials", "ExpiredToken: The provided token has expired",
             "error type: cluster_block_exception, reason: index read-only"]
    wrong = []
    for r, clock in [(r, True) for r in contents] + [(r, False) for r in state]:
        g = Guard([[*refusal(r), ("sleep", 30)]]); rc, _ = g.run(10)
        if rc != 1 or not g.refused() or (g.refused()[2] != "0") != clock:
            wrong.append(f"{r}: exit {rc}, {g.refused()}")
        g.close()
    g = Guard([[*refusal(None, error='Some(reqwest::Error { kind: Request, source: ConnectError("tcp connect error") })'), ("sleep", 30)]]); g.run(10)
    if not g.refused() or g.refused()[2] != "0":
        wrong.append(f"connect: {g.refused()}")
    return g, not wrong, "; ".join(wrong) or f"{len(contents)} and {len(state) + 1} messages"


@case
def far_apart():
    """twelve refusals in one burst with deliveries between them are single events: all are passed over"""
    burst = [x for i in range(12) for x in refusal(BAD, 7 + 12 * i)]
    g = Guard([[("at", 100), ("sleep", 3), *refusal(BAD), ("sleep", 30)], [*burst, ("at", 3000), ("sleep", 30)]], PATIENCE=0)
    g.run(10); rc, _ = g.run(6)
    return g, g.copy() == 3000 and "passed over 240 events" in g.text and g.refused() is None, f"copy at {g.copy()}, exit {rc}"


@case
def in_a_row():
    """six refusals one after another, reported out of order, are a setting: nothing is passed over"""
    burst = [x for i in (3, 1, 2, 6, 5, 4) for x in refusal(BAD, i)]
    g = Guard([[("at", 100), ("sleep", 3), *refusal(BAD), ("sleep", 30)], [*burst, ("at", 3000), ("sleep", 30)]], PATIENCE=0)
    g.run(10); rc, _ = g.run(8)
    return g, rc == 1 and g.copy() == 100 and "nothing is passed over" in g.text, f"copy at {g.copy()}, exit {rc}"


@case
def in_a_row_for_hours():
    """the same after ten times the patience, and with something delivered behind them: a program made many such events"""
    burst = [x for i in range(1, 31) for x in refusal(BAD, i)]
    run = [*burst, ("at", 3000), ("sleep", 30)]
    out = []
    for times, end in ((5, 100), (10, 3000)):
        g = Guard([run], PATIENCE=100); g.held(times)
        g.run(6); out.append((g.copy(), end))
    return g, all(a == b for a, b in out), "after 5 and 10 times the patience the copy is at " + " and ".join(str(a) for a, _ in out)


@case
def mixed():
    """a refused credential is not passed over with the event that is refused beside it"""
    g = Guard([[("at", 100), ("sleep", 3), *refusal(BAD), ("sleep", 30)], [*refusal(BAD, 1), *refusal(NO, 3), ("at", 3000), ("sleep", 30)]], PATIENCE=0)
    g.run(10); rc, _ = g.run(8)
    return g, rc == 1 and g.copy() == 100 and g.refused()[2] != "0", f"copy at {g.copy()}, exit {rc}, {g.refused()}"


@case
def small():
    """from the first refusal on requests are small, and have their usual size again when it is over"""
    g = Guard([[*refusal(BAD), ("sleep", 30)], [("at", 100), ("sleep", 30)], [("sleep", 30)]], CALM=3)
    g.run(10); rc, _ = g.run(15); g.run(2)
    runs = [open(f"{g.d}/runs/{i}").read() for i in range(3)]
    size = open(g.d + "/state/small.yaml").read().count("batch: {max_events: 20, timeout_secs: 1}")
    return g, rc == 1 and ["small.yaml" in r for r in runs] == [False, True, False] and size == 1 and "usual size" in g.text, runs


@case
def pauses():
    """the pause before the next try grows, a stop ends it at once, and a delivery ends the counting"""
    g = Guard([[*refusal(NO), ("sleep", 30)]] * 5 + [[("at", 100), ("sleep", 3), *refusal(NO), ("sleep", 30)]])
    took = [g.run(20)[1] for _ in range(4)]
    open(g.d + "/state/refused", "w").write("start 8 0\n"); rc, stop = g.run(4)
    g.run(20)
    return g, took[0] < 1.5 and 1 <= took[1] < 2.5 and 2 <= took[2] < 3.5 and 4 <= took[3] < 5.5 and rc is None and stop < 6 and g.refused()[1] == "1", f"{', '.join(f'{x:.1f}' for x in took)} s; stopped after {stop:.1f} s; then {g.refused()}"


@case
def meanwhile():
    """a drop, and a position behind it, at the moment the copy is made: the copy does not count"""
    g = Guard([[("at", 100), ("wait", "go"), *refusal(NO), ("at", 200), ("sleep", 30)]])
    dd = g.d + "/bin/dd"
    open(dd, "w").write(f'#!/bin/sh\ntouch {g.d}/go; sleep 0.5; exec /bin/dd "$@"\n'); os.chmod(dd, 0o755)
    rc, _ = g.run(10)
    return g, rc == 1 and g.copy() == 0, f"exit {rc}, copy at {g.copy()}"


@case
def full_disk():
    """a copy that cannot be written does not replace the good one"""
    g = Guard([[("at", 100), ("sleep", 3), ("at", 200), ("sleep", 30)]])
    dd = g.d + "/bin/dd"
    open(dd, "w").write('#!/bin/sh\nfor a in "$@"; do case $a in of=*) o=${a#of=} ;; if=*) i=${a#if=} ;; esac; done\nif grep -q 200 "$i"; then : > "$o"; exit 1; fi\nexec /bin/dd "$@"\n'); os.chmod(dd, 0o755)
    g.run(9)
    return g, g.copy() == 100 and "cannot write" in g.text, f"copy at {g.copy()}"


@case
def nameless():
    """refusals without a number (Kafka) count as well"""
    drop = [("say", LINE + 'vector_common::internal_event::component_events_dropped: Events dropped intentional=false count=1 reason="Message too large"')]
    g = Guard([[*drop * 2, ("at", 200), ("sleep", 4), *drop * 6, ("at", 300), ("sleep", 30)]], PATIENCE=100); g.held(1)
    rc, _ = g.run(12)
    return g, rc == 1 and g.copy() == 200, f"copy at {g.copy()}, exit {rc}"


FAULTS = [  # (what goes wrong, text of run.sh, what to put in its place)
    ("a position that was left half written stays there", 'rm -f "${POSITION%.json}.new.json"\n', ""),
    ("the copy is taken before what Vector says has been read", "  listen now 5; rc=$?\n", "  rc=0\n"),
    ("the end of a line is not waited for", 'IFS= read -r -u "$out" line; rc=$?;', 'IFS= read -r -t 1 -u "$out" line; rc=0;'),
    ("a log that never pauses keeps the position from being looked at", "    (( SECONDS < end )) || return 2\n", ""),
    ("the words of Elasticsearch about a field are read as the state of the destination", "        *parsing*|*mapp*|*template*", "        *template*"),
    ("a refused credential starts the clock for the contents", '  [[ $1 != contents ]] || (( since ))', '  (( since ))'),
    ("a refused credential is passed over with an event", '    if [[ -n $state ]]; then refused state', '    if [[ -n $state && -z $passing ]]; then refused state'),
    ("all refusals count as one after another", "(( n <= row )) || row=$n", "row=${#ids[@]}"),
    ("request after request may be refused, all are passed over", "elif (( row > ROW )); then", "elif (( row > 1000 )); then"),
    ("many bad events in a row stop the shipper for ever", "ROW=$((ROW * (PATIENCE ? held / PATIENCE : 1)))", ":"),
    ("refusals without a number are not counted", "{ nameless=$((${nameless:-0} + 1)); row=$nameless; }", ":"),
    ("requests keep their size after a refusal", "    small=1; held=", "    held="),
    ("requests stay small for ever", '      kill -TERM "$vector" 2>/dev/null; while listen silence 60; do :; done; break\n', "      :\n"),
    ("there is no pause before the next try", '  rest "$((n < PAUSE * 30 ? n : PAUSE * 30))"\n', ""),
    ("a stop waits until the pause is over", "{ sleep \"$1\" & wait $!; kill $! 2>/dev/null; }", 'sleep "$1"'),
    ("the pauses go on growing after a delivery", "since=0; tries=0\n    (( ! over ))", "since=0\n    (( ! over ))"),
    ("a copy that could not be written replaces the good one", 'conv=fsync 2>/dev/null || { note "cannot write to $DIR"; return 0; }', 'conv=fsync 2>/dev/null'),
]


def faults():
    global RUN
    text, missed = open(f"{KIT}/shipping/run.sh").read(), 0
    d = tempfile.mkdtemp(prefix="yeguard.")
    for what, old, new in FAULTS:
        if text.count(old) != 1:
            print(f"FAIL {what}: its text is there {text.count(old)} times"); missed += 1; continue
        RUN = d + "/run.sh"
        open(RUN, "w").write(text.replace(old, new)); os.chmod(RUN, 0o755)
        by = [f.__doc__ for f, ok, _, g in judge(CASES) if not ok]
        missed += not by
        print(f"{'ok  ' if by else 'FAIL'} {what}: {'noticed by: ' + by[0] if by else 'NOT NOTICED'}", flush=True)
    shutil.rmtree(d)
    print(f"{len(FAULTS)} planted mistakes, {missed} not noticed")
    return bool(missed)


def judge(cases):

    def one(f):
        g = None
        try:
            g, ok, detail = f()
        except Exception as x:  # noqa: BLE001
            ok, detail = False, f"{type(x).__name__}: {x}"
        if g:
            g.close()
        return f, ok, detail, g
    with cf.ThreadPoolExecutor(4) as ex:
        yield from ex.map(one, cases)


def main():
    global RUN
    args, bad, n = sys.argv[1:], 0, 0
    if "--faults" in args:
        return faults()
    if "--shell" in args:
        i = args.index("--shell"); shell = args[i + 1]; del args[i:i + 2]
        RUN = tempfile.mkdtemp(prefix="yeguard.") + "/run"
        open(RUN, "w").write(f'#!/bin/sh\nexec {shell} {KIT}/shipping/run.sh "$@"\n'); os.chmod(RUN, 0o755)
    for f, ok, detail, g in judge([c for c in CASES if not args or c.__name__ in args]):
        n += 1
        bad += not ok
        print(f"{'ok  ' if ok else 'FAIL'} {f.__doc__}: {detail}", flush=True)
        if g and not ok:
            print("     " + "\n     ".join(l[:200] for l in g.text.splitlines()[-8:]))
    if RUN:
        shutil.rmtree(os.path.dirname(RUN))
    print(f"{n} cases, {bad} wrong")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
