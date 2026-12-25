#!/usr/bin/env python3
"""guard.py: shipping/run.sh against a Vector that says and does what this test tells it to.

  python3 -I guard.py            no root, no network, about a minute
  python3 -I guard.py --shell "/opt/bash-4.2/bin/bash"      run.sh by another bash (CentOS 7 has 4.2)
  python3 -I guard.py --faults   plants one mistake after another into run.sh: each has to be noticed

lab.py shows that run.sh and the real Vector lose nothing. This shows what run.sh does with what
Vector can say, one case at a time, also what a real one does once in a thousand runs: a position
left half written, a line of 60 KB before the one that matters, a disk that is full. The messages
are Vector 0.60's own, from requests that a server answered with the status in question."""
import concurrent.futures as cf, json, os, shutil, signal, subprocess, sys, tempfile, threading, time

RUN = None
KIT = os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../.."))
FAKE = r'''#!/usr/bin/python3 -I
import json, os, signal, sys, time
d = os.path.dirname(os.path.abspath(sys.argv[0]))
if "validate" in sys.argv:      # as Vector with a destination that looks into its secrets
    sys.exit(0 if "--resolve-secrets" in sys.argv and not os.path.exists(d + "/objects") else 78)
n = len(os.listdir(d + "/runs")); open(f"{d}/runs/{n}", "w").write(" ".join(sys.argv[1:]))
st = d + "/state/yelloweye/"; os.makedirs(st, exist_ok=True)
signal.signal(signal.SIGTERM, lambda *a: (open(d + "/finished", "w"), sys.exit(0)))
json.dump(dict(os.environ), open(f"{d}/environment", "w")); opened = {}
at = [f for f in ("checkpoints.new.json", "checkpoints.json") if os.path.exists(st + f)]      # the first is what Vector prefers
open(f"{d}/began", "a").write((str(json.load(open(st + at[0]))["position"]) if at else "0") + "\n")
script = json.load(open(d + "/script.json"))
for what, x in script[min(n, len(script) - 1)]:
    if what == "say": sys.stdout.write(x + "\n"); sys.stdout.flush()
    elif what == "part": sys.stdout.write(x); sys.stdout.flush()
    elif what == "at":
        open(st + "checkpoints.new.json", "w").write(json.dumps({"position": x})); os.rename(st + "checkpoints.new.json", st + "checkpoints.json")
    elif what == "half": open(st + "checkpoints.new.json", "w").write(json.dumps({"position": x}))
    elif what == "read":      # have a file open and be at some place in it, as Vector is with the event files
        opened.setdefault(x[0], open(f"{d}/{x[0]}", "rb")).seek(x[1])
    elif what == "grow": open(f"{d}/{x[0]}", "ab").write(b"x" * x[1])
    elif what == "sleep": time.sleep(x)
    elif what == "wait":
        while not os.path.exists(f"{d}/{x}"): time.sleep(0.01)
    elif what == "touch": open(f"{d}/{x}", "w")
    elif what == "end": sys.exit(0)
time.sleep(60)
'''
LINE = '2026-12-24T12:57:06.631846Z ERROR sink{component_kind="sink" component_id=x component_type=y}: '


def refusal(reason, n=1, count=20, error="None"):
    """The three lines Vector writes about one request it gives up."""
    return [("say", LINE + f'vector::sinks::util::retries: Not retriable; dropping the request. reason="{reason}"')] * (reason is not None) + [
            ("say", LINE + f'vector_common::internal_event::service: Service call failed. No retries or retries exhausted. error={error} request_id={n} error_type="request_failed" stage="sending"'),
            ("say", LINE + f'vector_common::internal_event::component_events_dropped: Events dropped intentional=false count={count} reason="Service call failed. No retries or retries exhausted."')]


FILES = "sources:\n  yelloweye:\n    include: [/x]\nsinks:\n  x:\n    batch: {timeout_secs: 5}\n    acknowledgements: {enabled: true}\n"
SYSLOG = FILES.replace("    include: [/x]\n", "    mode: tcp\n")
BAD, NO = "Default retry strategy: Bad Request", "Default retry strategy: Forbidden"


class Guard:
    def __init__(self, script, conf=FILES, **env):
        self.d = tempfile.mkdtemp(prefix="yeguard.")
        os.makedirs(self.d + "/runs"); os.makedirs(self.d + "/state/yelloweye"); os.makedirs(self.d + "/bin")
        open(self.d + "/vector", "w").write(FAKE); os.chmod(self.d + "/vector", 0o755)
        json.dump(script, open(self.d + "/script.json", "w"))
        open(self.d + "/c.yaml", "w").write(conf.replace("HERE", self.d))
        self.env = {**os.environ, "PATH": self.d + "/bin:" + os.environ["PATH"], "YELLOWEYE_VECTOR": self.d + "/vector", "YELLOWEYE_SHIP_CONF": self.d + "/c.yaml", "YELLOWEYE_SHIP_STATE": self.d + "/state",
                    "YELLOWEYE_SHIP_PAUSE": "1", **{f"YELLOWEYE_SHIP_{k}": str(v) for k, v in env.items()}}
        self.text = ""

    def run(self, seconds, kill=False, beside=None):
        """run.sh once: its exit status (None: it was still running), and how long it took. kill: with SIGKILL.
        beside: a function that gets the process and runs at the same time."""
        t = time.time()
        p = subprocess.Popen([RUN or f"{KIT}/shipping/run.sh", "x"], env=self.env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
        if beside:
            threading.Thread(target=beside, args=(p,), daemon=True).start()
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

    def runs(self):
        """The configuration each start of Vector was given."""
        return [open(f"{self.d}/runs/{i}").read().rsplit("/", 1)[1] for i in range(len(os.listdir(self.d + "/runs")))]

    def program(self, name, text):
        """A program of that name that run.sh finds before the real one."""
        open(f"{self.d}/bin/{name}", "w").write("#!/bin/sh\n" + text); os.chmod(f"{self.d}/bin/{name}", 0o755)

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
def not_taken():
    """a changed configuration that Vector objects to is not used, and the journal says so"""
    g = Guard([[*refusal(BAD), ("sleep", 30)], [("at", 100), ("sleep", 30)]])
    open(g.d + "/objects", "w"); g.run(10); rc, _ = g.run(3)
    runs = [open(f"{g.d}/runs/{i}").read() for i in range(2)]
    return g, rc is None and not any("small.yaml" in r for r in runs) and "going on with those of the usual size" in g.text, runs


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
    """a drop, and a position behind it, between the last look at the log and the look at the position: it does not count"""
    # run.sh is held where it waits for the log, until its time is up and both have happened.
    def hold(p):
        while g.copy() != 100:
            time.sleep(0.05)
        os.kill(p.pid, signal.SIGSTOP); open(g.d + "/go", "w")
        while not os.path.exists(g.d + "/done"):
            time.sleep(0.05)
        time.sleep(1.5); os.kill(p.pid, signal.SIGCONT)
    g = Guard([[("at", 100), ("wait", "go"), *refusal(NO), ("at", 200), ("touch", "done"), ("sleep", 30)]])
    rc, _ = g.run(12, beside=hold)
    return g, rc == 1 and g.copy() == 100, f"exit {rc}, copy at {g.copy()}"


@case
def full_disk():
    """a copy that cannot be written does not replace the good one"""
    g = Guard([[("at", 100), ("sleep", 3), ("at", 200), ("sleep", 30)]], SAVE=0)
    g.program("dd", 'for a in "$@"; do case $a in of=*) o=${a#of=} ;; esac; done\nif grep -q 200 "$o"; then : > "$o"; exit 1; fi\nexec /bin/dd "$@"\n')
    g.run(9)
    return g, g.copy() == 100 and "cannot write" in g.text, f"copy at {g.copy()}"


@case
def nameless():
    """refusals without a number (Kafka) count as well"""
    drop = [("say", LINE + 'vector_common::internal_event::component_events_dropped: Events dropped intentional=false count=1 reason="Message too large"')]
    g = Guard([[*drop * 2, ("at", 200), ("sleep", 4), *drop * 6, ("at", 300), ("sleep", 30)]], PATIENCE=100); g.held(1)
    rc, _ = g.run(12)
    return g, rc == 1 and g.copy() == 200, f"copy at {g.copy()}, exit {rc}"


@case
def programs():
    """while Vector runs, no program is started but the two that write a copy, and that not for every new position"""
    # Every program run.sh can find is one that writes its name down first. (The sensor sees them all.)
    g = Guard([[("at", 1), ("sleep", 4), *[x for i in range(2, 50) for x in (("at", i), ("sleep", 0.3))], ("touch", "quiet"), ("sleep", 30)]], SAVE=2)
    for name in {f for p in ("/usr/bin", "/bin") for f in os.listdir(p)} - {"sh", "python3"}:
        if name.isalpha() and len(name) < 9:
            real = next(p + name for p in ("/usr/bin/", "/bin/") if os.path.exists(p + name))
            g.program(name, f'[ ! -e {g.d}/began ] || echo {name} >> {g.d}/started\nexec {real} "$@"\n')
    seen = []

    def look(p):
        while not os.path.exists(g.d + "/quiet"):
            time.sleep(0.05)
        time.sleep(2.5); n = len(open(g.d + "/started").readlines())
        time.sleep(5); seen.extend((n, open(g.d + "/started").read().split()))
    g.run(30, beside=look)
    n, all_ = seen
    return g, len(all_) == n and n in (4, 6) and set(all_) == {"dd", "mv"} and g.copy() == 49, f"{n} for 49 positions within 19 seconds, {len(all_) - n} in the 5 seconds after them: {' '.join(sorted(set(all_)))}"


@case
def since_the_copy():
    """what was confirmed after the last copy was written is not sent again after a refusal, nor after a stop"""
    g = Guard([[("at", 100), ("sleep", 3), ("at", 200), ("sleep", 3), *refusal(NO), ("sleep", 30)], [("sleep", 2), ("at", 300), ("sleep", 3), ("at", 400), ("sleep", 30)], [("sleep", 30)]])
    g.run(15); g.run(9); g.run(2)
    return g, g.began() == [0, 200, 400], g.began()


BUCKET = FILES.replace("[/x]", '["HERE/events-*.json"]').replace("{timeout_secs: 5}", "{timeout_secs: 300, max_bytes: 10000000}")


@case
def backlog():
    """many event files for a bucket: small objects until Vector has read them, and then those of the usual size"""
    g = Guard([[("read", ("events-1.json", 3000)), ("read", ("events-2.json", 0)), ("sleep", 5), ("read", ("events-2.json", 4000)), ("sleep", 30)], [("sleep", 30)]], conf=BUCKET, BACKLOG=3500, LOOK=2)
    for i, n in ((1, 3000), (2, 4000)):
        open(f"{g.d}/events-{i}.json", "w").write("x" * n)
    rc, took = g.run(20); g.run(3)
    size = open(g.d + "/state/behind.yaml").read().count("    batch: {max_events: 1000, timeout_secs: 1}\n")
    # After a restart that was not its own it does not know again how far the files are read.
    g.run(3)
    return g, rc == 1 and 5 < took < 12 and size == 1 and g.runs() == ["behind.yaml", "c.yaml", "behind.yaml"] and os.path.exists(g.d + "/finished"), f"{g.runs()}, the first for {took:.0f} s"


@case
def no_backlog():
    """few event files, or a destination that is no bucket: nothing of that"""
    out = []
    for conf, n in ((BUCKET, 100), (FILES.replace("[/x]", '["HERE/events-*.json"]'), 9000)):
        g = Guard([[("read", ("events-1.json", 0)), ("sleep", 30)]], conf=conf, BACKLOG=5000, LOOK=1, LATE=1)
        open(g.d + "/events-1.json", "w").write("x" * n); rc, _ = g.run(6); out.append((rc, *g.runs()))
        if len(out) < 2:
            g.close()
    return g, out == [(None, "c.yaml")] * 2, out


@case
def backlog_meanwhile():
    """the bucket cannot be reached for a while, and the files get many: small objects from then on"""
    g = Guard([[("read", ("events-1.json", 0)), ("sleep", 3), ("grow", ("events-1.json", 9000)), ("sleep", 30)], [("sleep", 30)]], conf=BUCKET, BACKLOG=5000, LOOK=1, LATE=2)
    open(g.d + "/events-1.json", "w").write("x" * 100)
    rc, _ = g.run(15); g.run(2)
    return g, rc == 1 and g.runs() == ["c.yaml", "behind.yaml"], g.runs()


@case
def relay():
    """syslog comes in and the destination refuses: the port is closed, for longer each time, and what is there is still tried"""
    g = Guard([[*refusal(NO), ("sleep", 30)]] * 3 + [[("sleep", 4), *refusal(NO), ("sleep", 30)]], conf=SYSLOG, CALM=2)
    took = [g.run(20)[1] for _ in range(3)]; finished = os.path.exists(g.d + "/finished"); last = g.run(20)
    return g, finished and took[0] < 2 and 1 <= took[1] < 3 and 2 <= took[2] < 4 and last[0] == 1 and last[1] < 7 and g.refused()[1] == "1", f"{', '.join(f'{x:.1f}' for x in took)} s; after a while without a refusal {last[1]:.1f} s, {g.refused()}"


@case
def relay_contents():
    """syslog comes in and the destination objects to one event: the others go on"""
    g = Guard([[*refusal(BAD), ("sleep", 30)]], conf=SYSLOG)
    rc, _ = g.run(5)
    return g, rc is None and g.refused() is None, f"exit {rc}, {g.refused()}"


@case
def environment():
    """Vector gets the proxy of the configuration in its environment too, and this script does not depend on the language"""
    proxy = 'http://u:a"b\\\\c@proxy:3128'
    quoted = proxy.replace("\\", "\\\\").replace('"', '\\"')
    g = Guard([[("sleep", 30)]], conf=f'proxy: {{http: "{quoted}", https: "{quoted}", no_proxy: ["x"]}}\n' + FILES)
    g.env["LC_ALL"] = "tr_TR.UTF-8"; g.program("nproc", "echo 1\n"); g.run(2)
    e = json.load(open(g.d + "/environment"))
    return g, e.get("HTTPS_PROXY") == proxy and "169.254.169.254" in e.get("NO_PROXY", "") and e["LC_ALL"] == "C" and e.get("VECTOR_THREADS") == "2", {k: e.get(k) for k in ("HTTPS_PROXY", "LC_ALL", "VECTOR_THREADS")}


@case
def share():
    """a share that is not mounted: nothing is started, and nothing is written into the directory below it"""
    out = []
    for place in ("HERE/bin", "HERE/nowhere", "/proc"):
        g = Guard([[("sleep", 30)]]); g.env["YELLOWEYE_SHIP_MOUNT"] = place.replace("HERE", g.d)
        rc, _ = g.run(2); out.append((rc, len(g.runs()), "nothing is mounted" in g.text))
        if len(out) < 3:
            g.close()
    return g, out == [(1, 0, True), (1, 0, True), (None, 1, False)], out


FAULTS = [  # (what goes wrong, text of run.sh, what to put in its place)
    ("a position that was left half written stays there", 'rm -f "${POSITION%.json}.new.json"\n', ""),
    ("the copy is taken before what Vector says has been read", "  listen now 5; rc=$?\n", "  rc=0\n"),
    ("the end of a line is not waited for", 'IFS= read -r -u "$out" line; rc=$?;', 'IFS= read -r -t 1 -u "$out" line; rc=0;'),
    ("a log that never pauses keeps the position from being looked at", "    (( SECONDS < end )) || return 2\n", ""),
    ("the words of Elasticsearch about a field are read as the state of the destination", "        *parsing*|*mapp*|*template*", "        *template*"),
    ("a refused credential starts the clock for the contents", '  [[ $1 != contents ]] || (( since ))', '  (( since ))'),
    ("a refused credential is passed over with an event", '    elif [[ -n $state ]]; then refused state', '    elif [[ -n $state && -z $passing ]]; then refused state'),
    ("all refusals count as one after another", "(( n <= row )) || row=$n", "row=${#ids[@]}"),
    ("request after request may be refused, all are passed over", "elif (( row > ROW )); then", "elif (( row > 1000 )); then"),
    ("many bad events in a row stop the shipper for ever", "ROW=$((ROW * (PATIENCE ? held / PATIENCE : 1)))", ":"),
    ("refusals without a number are not counted", "{ nameless=$((${nameless:-0} + 1)); row=$nameless; }", ":"),
    ("requests keep their size after a refusal", "    small=1; held=", "    held="),
    ("the secrets are not read when a changed configuration is looked at", "--no-environment --resolve-secrets", "--no-environment"),
    ("nothing is said about a changed configuration that is not taken", "going on with those of the usual size", ""),
    ("requests stay small for ever", 'back to requests of the usual size"\n      finish; break\n', '"\n'),
    ("there is no pause before the next try", '  rest "$((n < PAUSE * 30 ? n : PAUSE * 30))"\n', ""),
    ("a stop waits until the pause is over", "{ sleep \"$1\" & wait $!; kill $! 2>/dev/null; }", 'sleep "$1"'),
    ("the pauses go on growing after a delivery", "since=0; tries=0\n      [[ ! -e", "since=0\n      [[ ! -e"),
    ("a copy that could not be written replaces the good one", "conv=notrunc,fsync 2>/dev/null &&", "conv=notrunc,fsync 2>/dev/null;"),
    ("a copy is written for every new position", "  (( now - saved < SAVE * (moves < 10 ? 10 : 1) )) || save\n", "  save\n"),
    ("the time is asked of a program", "clock() { printf -v now '%(%s)T' -1; }", "clock() { now=$(date +%s); }"),
    ("what was confirmed since the last copy is forgotten at a refusal", "  save; clock\n", "  clock\n"),
    ("what was confirmed since the last copy is forgotten at a stop", "clock; take; save\n", "clock; take\n"),
    ("a bucket gets objects of the usual size whatever is waiting", "if (( n > BACKLOG )); then behind=1;", "if (( n < 0 )); then behind=1;"),
    ("objects stay small for ever", "if [[ -n $behind ]] && (( n <= BACKLOG )); then", "if false; then"),
    ("the run after a backlog begins with small objects again", '      : > "$DIR/caught-up"; finish', "      finish"),
    ("event files that get many meanwhile are not noticed", "elif [[ -z $behind ]] && (( n > BACKLOG )); then", "elif false; then"),
    ("the place Vector is at in a file does not count", "sum=$((sum - value))", ":"),
    ("a relay goes on listening while the destination refuses", "      if [[ -n $state ]]; then refused state", "      if false; then refused state"),
    ("a relay throws away what it still has", "else finish; fi\n  save", 'else kill -KILL "$vector"; fi\n  save'),
    ("a relay counts refusals for ever", "tries=0; rm -f \"$REFUSED\"; fi\n", ":; fi\n"),
    ("an event that is refused closes the relay", "|| -z $files$state ]] ||", "|| -z $files ]] || state=1; [[ -n $passing || -z $files ]] ||"),
    ("the language of the host decides what is a small letter", "export LC_ALL=C\n", ""),
    ("the environment does not have the proxy", "  export HTTPS_PROXY=$line NO_PROXY=", "  export NO_PROXY="),
    ("Vector has one thread on a host with one CPU", "then export VECTOR_THREADS=2; fi", "then :; fi"),
    ("a share that is not mounted is written to", '&& ! mounted "$YELLOWEYE_SHIP_MOUNT"; then', "&& false; then"),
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
