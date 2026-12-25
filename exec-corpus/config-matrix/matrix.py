#!/usr/bin/env python3
"""matrix.py: does every combination of settings do what the documentation says?

  python3 -I matrix.py --check                every combination of the settings that decide what
                                              is logged, through "yelloweyed --check-config",
                                              compared with the event table of README.md
  python3 -I matrix.py --mistakes             a mistake in every entry and option: refused with 64
  sudo python3 -I matrix.py --live            sensors that run: every pair of settings in at least
                                              one of them
     --kit DIR     another build than the kit's (a directory with yelloweyed and ye-kern)
     --shard I/N   only every N-th run, from I on       --only 3,7   these runs, and show their files
     --jobs N      so many sensors at a time            --out FILE   a table of the runs

The live runs start the sensor with a
configuration of their own, do one harmless thing of every kind, and then ask of every output: is each
event there that these settings let through, is no other type of event there, and does it look the way
the settings say. What the kernel cannot do is asked of "ye-kern --check --json" first.

Everything is written below a new directory in /var/tmp and one in the home directory, both removed at
the end. --mark is for the child that does the acts.
"""
import argparse, collections, concurrent.futures as cf, ctypes, functools, glob, itertools, json, mmap, os, pwd, random, re, shutil, signal, socket, struct, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
MODULES = ["process", "file", "network", "kernel", "logon"]
SECRET = "Matrix5ecret99"
ALWAYS = {"SensorHeartbeat", "SensorDropped"}


# --- what the documentation says ------------------------------------------------------------------

def event_table(readme):
    """README.md, "Event types": the profile from which on each type is on, and its module."""
    table, module = {}, None
    text = open(readme, encoding="utf-8").read().split("### Event types", 1)[1].split("\n### ", 1)[0]
    for line in text.splitlines():
        m = re.match(r"\| \*\*(\w+)\*\* \|", line)
        if m:
            module = m.group(1)
            continue
        m = re.match(r"\| (`[A-Za-z`, ]+`) \| ([^|]+) \|", line)
        if not m or module in (None, "health"):
            continue
        for name in re.findall(r"`(\w+)`", m.group(1)):
            table[name] = (module, m.group(2)[0])
            udp = re.search(r"UDP: (\w)", m.group(2))
            if udp:
                table[name + ".Udp"] = (module, udp.group(1))
    return table


LEVEL = {"minimal": 1, "balanced": 2, "verbose": 3}


def enabled(table, conf):
    """The event types a configuration lets through, by the documentation."""
    level = LEVEL[conf.get("profile", "verbose")]
    on = {n for n, (_, p) in table.items() if {"m": 1, "b": 2, "v": 3, "n": 4}[p] <= level}      # none: only by name
    for n, v in conf.get("events", {}).items():
        (on.add if v else on.discard)(n)
    return {n for n in on if table[n][0] in modules_of(conf)}


def modules_of(conf):
    """process is always loaded: the others take from it who did what."""
    return set(conf.get("modules", MODULES)) | {"process"}


# --- every combination, on paper ------------------------------------------------------------------

def run_check(o, conf):
    with tempfile.NamedTemporaryFile("w", suffix=".json", dir=o.dir, delete=False) as f:
        f.write(conf if isinstance(conf, str) else json.dumps(conf))
    os.chmod(f.name, 0o644)
    r = subprocess.run([f"{o.kit}/yelloweyed", "--config", f.name, "--check-config"], capture_output=True, text=True, timeout=30)
    os.unlink(f.name)
    return r


def check_one(o, table, conf):
    r = run_check(o, conf)
    if r.returncode:
        return f"exit {r.returncode}: {r.stderr.strip()[:200]}"
    said = {}
    for line in r.stdout.splitlines():
        m = re.match(r"  (process|file|network|kernel|logon) +(.*)", line)
        if m:
            said[m.group(1)] = m.group(2)
    mods = modules_of(conf)
    for m in MODULES:
        if (said.get(m) == "off") != (m not in mods):
            return f"module {m}: said {said.get(m)!r}"
    got = {n for m, l in said.items() if l != "off" for n in l.split(", ") if n}
    want = enabled(table, conf)
    if got != want:
        return f"too much: {sorted(got - want)}, missing: {sorted(want - got)}"
    profile = conf.get("profile", "verbose")
    said = re.match(r"settings \w+, profile (\w+), detail (\w+)\n", r.stdout)
    if not said or said.groups() != (profile, conf.get("detail", "full" if profile == "verbose" else "basic")):
        return f"first line: {r.stdout.splitlines()[0]}"
    calls = re.search(r"^  system calls written as they are: (.*)$", r.stdout, re.M)
    names = set(calls[1].split(", ")) if calls else set()
    want = "SystemCall" in want and conf.get("syscalls", ["default"]) or []
    if bool(names) != bool(want) or "mlock2" in want and "mlock2" not in names or "!syslog" in want and "syslog" in names or "default" in want and "acct" not in names:
        return f"system calls: {sorted(names)}"
    w = re.search(r"^  watched files: (\d+) patterns for reading, (\d+) for writing, (\d+) for sockets", r.stdout, re.M)
    if not w or any(bool(int(n)) != bool(conf.get("watch", {}).get(k, ["default"])) for n, k in zip(w.groups(), ("read", "write", "sockets"))):
        return f"watched files: {w and w[0]}"
    # One rule goes with every profile (the shipper's own records), the others with the two smaller ones.
    f = len(re.findall(r"^  filter \d+: \w+: profile: ", r.stdout, re.M))
    if (f > 1, f > 0) != (conf.get("profile_filters", True) and profile != "verbose", conf.get("profile_filters", True)):
        return f"{f} filters of the profile"
    reps = "repeats counted" in r.stdout
    c = conf.get("repeats")
    if reps != (any(v != "off" for v in c.values()) if c is not None else profile != "verbose"):
        return f"repeats counted: {reps}"
    return ""


def check_all(o):
    table = event_table(o.readme)
    if len(table) < 60:
        sys.exit(f"only {len(table)} event types found in {o.readme}")
    subsets = [None] + [list(c) for n in range(1, 6) for c in itertools.combinations(MODULES, n)]
    single = [{n: v} for n in table for v in (True, False)]
    groups = [None, {n: True for n in table}, {n: False for n in table}, {"DnsQuery": False, "FileOwnerChanged": True, "ConnectionSuccess.Udp": False}]
    repeats = [None, {"DnsQuery": "off", "SensitiveFileRead": "off"}, {"ProcessCreated": "30s"}]
    outputs = [None, {"all": {"format": "ecs"}}, {"files": {"additional_fields": "object"}, "syslog": {"format": "ecs", "events": ["ProcessCreated"]}}]

    def make(profile, modules, events, pf, rep, output):
        return {k: v for k, v in (("profile", profile), ("modules", modules), ("events", events), ("profile_filters", pf), ("repeats", rep), ("output", output)) if v is not None}
    todo = [make(*c) for c in itertools.product([None, *LEVEL], subsets, groups, [None, False], repeats, outputs)]
    todo += [make(p, None, e, None, None, None) for p in LEVEL for e in single]
    lists = [{}, *({"syscalls": x} for x in ([], ["default", "!syslog"], ["mlock2"], ["default", "mlock2"])), *({"watch": {k: v}} for k in ("read", "write", "sockets") for v in ([], ["default", "/srv/x"], ["/srv/x"]))]
    todo += [{**make(p, m, e, None, None, None), **d, **x} for p in [None, *LEVEL] for m in (None, ["process"], ["file"], ["kernel"]) for e in (None, {"SystemCall": False}, {"SystemCall": True})
             for d in ({}, {"detail": "full"}, {"detail": "basic"}) for x in lists]
    bad = 0
    with cf.ThreadPoolExecutor(o.jobs * 2) as ex:
        for conf, said in zip(todo, ex.map(lambda c: check_one(o, table, c), todo)):
            if said:
                bad += 1
                if bad <= 10:
                    print("FAIL", json.dumps(conf), said)
    print(f"check: {len(todo)} configurations, {len(table)} event types from the documentation, {bad} wrong")
    return bad


# --- mistakes -------------------------------------------------------------------------------------

def mistakes(o):
    """(what, configuration): each has to be refused with exit code 64 and a line that says where."""
    S = lambda k, v: {"options": {k: v}}
    F = lambda **k: {"filters": [{"name": "x", "action": "drop", "events": "FileCreated", "when": {"FileName": "a"}, **k}]}
    bad = [
        ("profile", {"profile": "loud"}), ("profile", {"profile": 1}), ("no such entry", {"profil": "minimal"}),
        ("modules", {"modules": ["proc"]}), ("modules", {"modules": "process"}),
        ("events", {"events": {"NoSuchEvent": True}}), ("events", {"events": {"DnsQuery": "off"}}), ("events", {"events": ["DnsQuery"]}),
        ("events", {"events": {"SensorHeartbeat": False}}), ("events", {"events": {"DnsQuery.Udp": True}}),
        ("filters", F(action="ignore")), ("filters", F(events="NoSuchEvent")), ("filters", F(when={"NoColumn": "a"})), ("filters", F(events="SensorDropped")),
        ("filters", F(when={"RemoteIP": "10.0.0.0/99"})), ("filters", {"filters": F()["filters"] * 2}), ("filters", F(wenn={"FileName": "a"})), ("filters", F(name="profile: x")),
        ("profile_filters", {"profile_filters": "no"}),
        ("detail", {"detail": "some"}), ("detail", {"detail": True}),
        ("syscalls", {"syscalls": ["nosuchcall"]}), ("syscalls", {"syscalls": "mlock2"}), ("syscalls", {"syscalls": [2]}),
        ("filters", F(action="tag", tag="a,b")), ("filters", F(tag="x")), ("filters", F(action="tag", when={"LoginUid": ">x"})), ("filters", F(when={"LocalPort": ">="})), ("filters", F(action="tag", tag="a" * 200)),
        ("watch", {"watch": {"sockets": ["a/b"]}}), ("watch", {"watch": {"sockets": "/run/x.sock"}}),
        ("options", S("max-mb", -1)), ("options", S("max-mb", 1)), ("options", S("max-mb", "4GB")), ("options", S("min-free-mb", -1)), ("options", S("from-audit", True)),
        ("repeats", {"repeats": {"DnsQuery": "10"}}), ("repeats", {"repeats": {"DnsQuery": "25h"}}), ("repeats", {"repeats": {"DnsQuery": "-1m"}}), ("repeats", {"repeats": {"X": "1m"}}), ("repeats", {"repeats": {"DnsQuery": 10}}),
        ("watch", {"watch": {"read": ["relative/path"]}}), ("watch", {"watch": {"read": "/etc/shadow"}}), ("watch", {"watch": {"exec": []}}), ("watch", {"watch": {"read": ["/srv/*/*"]}}), ("watch", {"watch": {"write": ["/proc/sys/*"]}}),
        ("output", {"output": {"file": {}}}), ("output", {"output": {"files": {"format": "cef"}}}), ("output", {"output": {"files": {"events": ["X"]}}}), ("output", {"output": {"files": {"columns": ["X"]}}}),
        ("output", {"output": {"files": {"drop": ["ReportId"]}}}), ("output", {"output": {"files": {"rename": {"FileName": "a b"}}}}), ("output", {"output": {"files": {"rename": {"FileName": "FolderPath"}}}}),
        ("output", {"output": {"files": {"drop": ["FileName"], "rename": {"FileName": "f"}}}}), ("output", {"output": {"files": {"add": {"FileName": "x"}}}}), ("output", {"output": {"files": {"add": {"x": 1.5}}}}), ("output", {"output": {"files": {"add": {"x": [1]}}}}),
        ("output", {"output": {"files": {"format": "ecs", "columns": ["FileName"]}}}), ("output", {"output": {"files": {"format": "ecs", "add": {"process.x": "1"}}}}), ("output", {"output": {"files": {"additional_fields": "text"}}}),
        ("options", S("no-such-option", 1)), ("options", S("config", "/x")), ("options", S("modules", "process")), ("options", S("kern", "/bin/true")), ("options", S("stdout", "perhaps")), ("options", S("rate", [1])),
        ("options", S("ring-mb", 3)), ("options", S("ring-mb", 0)), ("options", S("ring-mb", 2048)), ("options", S("ring-mb", "8MB")), ("options", S("wake-bytes", -1)), ("options", S("rate", -1)), ("options", S("rate", 1.5)), ("options", S("burst", -5)),
        ("options", S("seen", 90000)), ("options", S("reserve-pct", 91)), ("options", S("log-level", "loud")), ("options", S("heartbeat", "often")), ("options", S("heartbeat", 60)), ("options", S("keep-hours", "3d")), ("options", S("keep-hours", -1)), ("options", S("heartbeat", "0s")),
        ("options", S("cache-max", -1)), ("options", S("syslog", "/dev/log")), ("options", S("syslog", "http:host:80")), ("options", S("syslog", "udp:host")), ("options", S("syslog", "tcp:host:")), ("options", S("syslog", "tcp:host:99999")), ("options", S("syslog", "udp:host:syslgo")), ("options", S("syslog", "udp:host:0")), ("options", S("syslog", "unixgram:log")), ("options", S("syslog", "udp:::1:514")), ("options", S("heartbeat", "25h")), ("options", S("cache-max", 1 << 40)), ("options", {"options": {"syslog": "unixgram:/dev/log", "syslog-format": "rfc5424"}}),
        ("options", {"options": {"syslog": "udp:127.0.0.1:514", "syslog-format": "cef"}}), ("options", {"options": {"syslog": "udp:127.0.0.1:514", "syslog-max": 10}}), ("options", {"options": {"syslog": "udp:127.0.0.1:514", "syslog-queue": 1}}),
        ("options", S("out-dir", "")), ("options", S("group", "no-such-group-here")),
        ("text", "{"), ("text", "[]"), ("text", '{"profile": "minimal", "profile": "verbose"}'), ("text", '{"profile": "minimal"} {}'), ("text", '{"profile": "minimal" "events": {}}'), ("text", "/* never closed"),
        ("text", "profile = minimal"), ("text", '{"PROFILE": "minimal", "profile": "verbose"}'),
    ]
    n = 0
    for what, conf in bad:
        r = run_check(o, conf)
        ok = r.returncode == 64 and "configuration" in r.stderr and "panic" not in r.stderr
        if not ok:
            n += 1
            print("FAIL", what, conf if isinstance(conf, str) else json.dumps(conf), "-> exit", r.returncode, (r.stderr or r.stdout).strip()[:160])
    # and one of each that has to pass: comments, trailing commas, both ends of every range
    good = ["{}", "", '{"PROFILE": "minimal"}', {"watch": {"read": ["/etc/*a", "*/key", "!/x/*"]}}, {"filters": [{"name": "all of them", "action": "drop", "events": "FileCreated"}]}, "// nothing\n{\n /* here */ }", '{"events": {"DnsQuery": false,},}', {"options": {"ring-mb": 1, "reserve-pct": 0, "seen": 0, "rate": 0, "burst": 0, "wake-bytes": 0, "cache-max": 0, "keep-hours": 0}},
            {"options": {"ring-mb": 1024, "reserve-pct": 90, "seen": 86400}}, {"options": {"ring-mb": "64", "stdout": "true"}}, {"options": {"out-dir": "", "stdout": True}}, {"options": {"syslog": "tcp:[::1]:514", "syslog-format": "rfc5424"}},
            {"detail": "basic", "syscalls": ["default", "!syslog", "mlock2", "openat"], "watch": {"write": [], "sockets": ["*/x.sock"]}}, {"options": {"max-mb": 0, "min-free-mb": 0}}, {"options": {"max-mb": 16}},
            {"filters": [{"name": "people", "action": "tag", "when": {"LoginUid": ">=1000", "AdditionalFields.ActorUid": ["0", "<100"]}}, {"name": "b", "action": "tag", "tag": "x.y-z@1", "events": ["FileCreated"], "when": {"FileName": "a"}}]},
            {"filters": [{"name": "x", "action": "keep", "events": ["FileCreated"], "when": {"RemoteIP": ["10.0.0.0/8", "::1"], "LocalPort": 80, "AdditionalFields.Truncated": True}}]}]
    for conf in good:
        r = run_check(o, conf)
        if r.returncode:
            n += 1
            print("FAIL refused:", conf, r.stderr.strip()[:200])
    print(f"mistakes: {len(bad)} refused and {len(good)} accepted as they have to be, {n} wrong")
    return n


# --- every pair, running --------------------------------------------------------------------------

FACTORS = collections.OrderedDict(
    profile=["verbose", "balanced", "minimal"],
    detail=["", "full", "basic"],
    modules=["all", "process", "file", "network", "kernel", "logon", "process,file", "network,logon"],
    events=["", "on", "off"],                                   # nothing, all on, some off
    sinks=["files", "stdout", "unixgram", "udp", "tcp", "files,unixgram", "files,stdout,tcp"],
    shape=["", "object", "columns", "rename", "ecs", "ecs+", "split"],
    syslog_format=["bsd", "rfc5424"],
    filters=["", "drop", "keep", "tag"],
    syscalls=["", "none", "more"],                              # the default list, no call, one more
    profile_filters=[True, False],
    repeats=["", "off"],
    redact=[True, False],
    hash=[True, False],
    snapshot=[True, False],
    verify_entry=[False, True],
    strict=[False, True],
    fallback=[False, True],
    rate=[500, 0],
    seen=[60, 0],
    ring_mb=[8, 1, 64],
    wake=[65536, 0],
    reserve=[25, 0],
    cache_max=[131072, 0, 500],
    keep_hours=[0, 72],
    max_mb=[4096, 0, 16],
    min_free=[256, 0],
    log_level=["info", "debug", "error"],
    account=["root", "service"],
    given=["file", "command line"],                             # where the options stand
)


def pairwise(factors, seed=5):
    """Rows such that every value of every factor meets every value of every other one."""
    rnd = random.Random(seed)
    names = list(factors)
    left = {((a, x), (b, y)) for a, b in itertools.combinations(names, 2) for x in range(len(factors[a])) for y in range(len(factors[b]))}
    rows = []
    while left:
        best = None
        for _ in range(12):
            (a, x), (b, y) = rnd.choice(sorted(left)) if len(left) > 1 else next(iter(left))
            row = {a: x, b: y}
            rest = [n for n in names if n not in row]
            rnd.shuffle(rest)
            for n in rest:
                def gain(v):
                    return sum(1 for m, w in row.items() if (((m, w), (n, v)) if names.index(m) < names.index(n) else ((n, v), (m, w))) in left)
                row[n] = max(range(len(factors[n])), key=lambda v: (gain(v), rnd.random()))
            got = {((p, row[p]), (q, row[q])) for p, q in itertools.combinations(names, 2)} & left
            if best is None or len(got) > len(best[1]):
                best = row, got
        rows.append({n: factors[n][best[0][n]] for n in names})
        left -= best[1]
    return rows


SOME_OFF = {"FileCreated": False, "DnsQuery": False, "ProcessCreated": False, "ConnectionSuccess": False, "FileModeChanged": False, "LogonFailed": False, "RawSocketCreated": False,
            "DirectoryCreated": False, "FileAccessDenied": False, "SystemCall": False, "ProcessSignaled": False}
SPLIT_EVENTS = ["ProcessCreated", "FileCreated", "ConnectionSuccess", "MemfdCreated", "LogonFailed"]
COLUMNS = ["FileName", "ProcessCommandLine", "FolderPath", "InitiatingProcessCommandLine", "Protocol", "RemoteIP", "RemotePort", "RemoteUrl", "LocalPort", "AccountName", "AdditionalFields", "SHA256"]       # what the acts are known by


def shapes(kind, sinks):
    """The "output" entry and, for each sink, what an event has to look like there."""
    plain = {"": (None, {}), "object": ({"additional_fields": "object"}, {"object": 1}),
             "columns": ({"columns": COLUMNS}, {"columns": 1}),
             "rename": ({"drop": ["ProcessTty", "ProcessComm"], "rename": {"DeviceName": "host", "ActionType": "event_type"}, "add": {"environment": "matrix", "number": 7}}, {"rename": 1}),
             "ecs": ({"format": "ecs"}, {"ecs": 1}), "ecs+": ({"format": "ecs", "add": {"labels.env": "matrix"}}, {"ecs": 1, "label": 1})}
    if kind != "split":
        c, look = plain[kind]
        return ({} if c is None else {"all": c}), {s: look for s in sinks}
    # one shape per output: the files as they are, syslog in ECS and only some types, stdout with objects
    out = {"syslog": {"format": "ecs", "events": SPLIT_EVENTS}, "stdout": {"additional_fields": "object", "events": SPLIT_EVENTS}}
    look = {"files": {}, "stdout": {"object": 1, "only": 1}}
    return out, {s: look.get(s, {"ecs": 1, "only": 1}) for s in sinks}


class Receiver:
    """What the syslog messages are sent to."""
    def __init__(self, kind, d):
        self.kind, self.data, self.stop = kind, bytearray(), False
        if kind == "unixgram":
            self.s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM); self.s.bind(f"{d}/log.sock"); os.chmod(f"{d}/log.sock", 0o666); self.target = f"unixgram:{d}/log.sock"
        elif kind == "udp":
            self.s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); self.s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20); self.s.bind(("127.0.0.1", 0)); self.target = f"udp:127.0.0.1:{self.s.getsockname()[1]}"
        else:
            self.s = socket.create_server(("127.0.0.1", 0)); self.target = f"tcp:127.0.0.1:{self.s.getsockname()[1]}"
        self.s.settimeout(0.3)
        self.t = threading.Thread(target=self.run, daemon=True); self.t.start()

    def run(self):
        conn = None
        while not self.stop:
            try:
                if self.kind != "tcp":
                    self.data += self.s.recv(65535) + b"\n"
                elif conn is None:
                    conn, _ = self.s.accept(); conn.settimeout(0.3)
                else:
                    b = conn.recv(1 << 16)
                    if not b:
                        conn = None
                    self.data += b
            except (socket.timeout, TimeoutError):
                pass

    def messages(self, rfc5424):
        """(event, problem) for each message."""
        time.sleep(0.4); self.stop = True; self.t.join(2)
        head = re.compile(r"<\d+>1 \S+ \S+ yelloweye \S+ \S+ \S+ (?:\ufeff)?(\{.*)" if rfc5424 and self.kind != "unixgram" else r"<\d+>[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d (?:\S+ )?yelloweye(?:\[\d+\])?: (\{.*)")
        for line in bytes(self.data).decode("utf-8", "replace").split("\n"):
            if line:
                m = head.fullmatch(line)
                yield (m.group(1), "") if m else (None, f"not the {'rfc5424' if rfc5424 else 'bsd'} form: {line[:120]!r}")


ACTS = collections.OrderedDict(
    # act: (event type, texts the event has to have beside the mark, how often)
    exec=("ProcessCreated", ["-exec"]), new=("FileCreated", ["-new"]), modify=("FileModified", ["-old"]), quiet=("FileModified", ["-quiet"]), rename=("FileRenamed", ["-renamed"]),
    chmod=("FileModeChanged", ["-renamed"]), chown=("FileOwnerChanged", ["-renamed"]), delete=("FileDeleted", ["-renamed"]), secret=("SensitiveFileRead", ["matrix.key"]),
    listen=("ListeningConnectionCreated", []), connect=("ConnectionSuccess", []), accept=("InboundConnectionAccepted", []), refused=("ConnectionFailed", []),
    dns=("DnsQuery", ["-dns.example"]), udp=("ConnectionSuccess.Udp", []), memfd=("MemfdCreated", ["-memfd"]), trace=("ProcessTraced", []), creds=("CredentialsChanged", []),
    raw=("RawSocketCreated", []), chroot=("RootDirectoryChanged", []), ns=("NamespaceChanged", []), mount=("FileSystemMounted", ["-mnt"]), umount=("FileSystemUnmounted", ["-mnt"]),
    mkdir=("DirectoryCreated", ["-dir"]), rmdir=("DirectoryDeleted", ["-dir"]), times=("FileTimesChanged", ["-old"]), attr=("FileAttributesChanged", ["-old"]), cut=("FileModified", ["-old", "Truncated"]),
    read=("FileRead", ["-old"]), denied=("FileAccessDenied", ["-secret"]), refusal=("OperationDenied", ["sethostname"]), signal=("ProcessSignaled", ["SIGCONT"]), vmread=("ProcessMemoryRead", []), vmwrite=("ProcessMemoryWritten", []),
    sock=("UnixSocketConnected", ["matrix.sock"]), call=("SystemCall", ["personality"]), more=("SystemCall", ["mlock2"]), host=("HostnameChanged", ["yemx-name"]), handle=("FileOpenedByHandle", ["-old"]), badlogon=("LogonFailed", ["203.0.113.9"]))
PROGRAM = {"ConnectionSuccess": "ye_tcp_state", "ConnectionFailed": "ye_tcp_state", "ListeningConnectionCreated": "ye_tcp_state", "ConnectionSuccess.Udp": "ye_udp4", "DnsQuery": "ye_udp4", "LogonFailed": "ye_audit"}


def do_acts(mark, d):
    """The child: one harmless thing of every kind. Every event of it has the mark in the command line."""
    libc = ctypes.CDLL(None, use_errno=True)

    def child(f):
        pid = os.fork()
        if not pid:
            try:
                f()
            finally:
                os._exit(0)
        os.waitpid(pid, 0)
    run = lambda *a: subprocess.run(a, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    run("/bin/true", f"{mark}-exec", f"--password={SECRET}"); run("/bin/true", f"{mark}-dropped")
    p = f"{d}/{mark}"
    open(f"{p}-new", "x").close()
    for n in (f"{p}-old", f"/var/tmp/{mark}-quiet"):
        with open(n, "a") as f:
            f.write("x")
    os.rename(f"{p}-new", f"{p}-renamed"); os.chmod(f"{p}-renamed", 0o4755); os.chown(f"{p}-renamed", 65534, 65534); os.unlink(f"{p}-renamed")
    for _ in range(3):
        run("/bin/cat", f"{p}/matrix.key")
    s = socket.create_server(("127.0.0.1", 0)); port = s.getsockname()[1]
    c = socket.create_connection(("127.0.0.1", port)); a, _ = s.accept(); a.close(); c.close(); s.close()
    try:
        socket.create_connection(("127.0.0.1", port), timeout=2)
    except OSError:
        pass
    u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    u.sendto(struct.pack(">6H", 7, 256, 1, 0, 0, 0) + b"".join(bytes([len(l)]) + l.encode() for l in f"{mark}-dns.example".split(".")) + b"\0\0\1\0\1", ("127.0.0.1", 53))
    u.close(); u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.sendto(b"x", ("127.0.0.2", 9999)); u.close()
    os.close(os.memfd_create(f"{mark}-memfd"))
    child(lambda: libc.ptrace(0, 0, 0, 0))
    child(lambda: (os.setgid(65534), os.setuid(65534)))
    child(lambda: socket.socket(socket.AF_INET, socket.SOCK_RAW, 1).close())
    child(lambda: os.chroot("/"))
    os.mkdir(f"{p}-mnt")

    def mounts():
        libc.unshare(0x20000)                                                       # CLONE_NEWNS
        libc.mount(b"none", b"/", None, 0x44000, None)                              # MS_REC | MS_PRIVATE
        libc.mount(b"matrix", f"{p}-mnt".encode(), b"tmpfs", 0, None); libc.umount2(f"{p}-mnt".encode(), 0)
    child(mounts)
    os.mkdir(f"{p}-dir"); os.rmdir(f"{p}-dir"); os.utime(f"{p}-old", (1e9, 1e9))
    try:
        os.setxattr(f"{p}-old", "user.matrix", b"1")
    except OSError:                                                                 # a file system without them
        print("skip attr")
    os.truncate(f"{p}-old", 0); os.close(os.open(f"{p}-old", os.O_RDONLY))
    os.close(os.open(f"{p}-secret", os.O_CREAT | os.O_WRONLY, 0o600)); os.chmod(d, 0o711)

    def refused():
        os.setgroups([]); os.setgid(65534); os.setuid(65534)
        try:
            os.open(f"{p}-secret", os.O_RDONLY)
        except OSError:
            pass
        libc.sethostname(b"nobody", 6)
    child(refused)
    sleeper = subprocess.Popen(["/bin/sleep", "30"])
    os.kill(sleeper.pid, signal.SIGCONT); sleeper.kill(); sleeper.wait()
    b = ctypes.create_string_buffer(b"x", 8)                                        # from the parent and back: what is there is written again
    class Vec(ctypes.Structure):
        _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]
    v = Vec(ctypes.addressof(b), 1)

    def memory():
        me = ctypes.create_string_buffer(8); w = Vec(ctypes.addressof(me), 1)
        libc.process_vm_readv(os.getppid(), ctypes.byref(w), 1, ctypes.byref(v), 1, 0); libc.process_vm_writev(os.getppid(), ctypes.byref(w), 1, ctypes.byref(v), 1, 0)
    child(memory)
    s = socket.socket(socket.AF_UNIX); s.bind(f"{p}/matrix.sock"); s.listen(); c = socket.socket(socket.AF_UNIX); c.connect(f"{p}/matrix.sock"); c.close(); s.close()
    libc.personality(0xffffffff)                                                    # asks and changes nothing
    m = mmap.mmap(-1, 4096); libc.syscall(284 if os.uname().machine == "aarch64" else 325, ctypes.c_void_p(ctypes.addressof(ctypes.c_char.from_buffer(m))), ctypes.c_size_t(4096), 0)
    child(lambda: (libc.unshare(0x4000000), libc.sethostname(b"yemx-name", 9)))      # CLONE_NEWUTS
    fh = ctypes.create_string_buffer(struct.pack("Ii", 128, 0), 136); at = os.open(d, os.O_RDONLY); mid = ctypes.c_int()
    if libc.name_to_handle_at(at, f"{mark}-old".encode(), fh, ctypes.byref(mid), 0) or libc.open_by_handle_at(at, fh, os.O_RDONLY) < 0:
        print("skip handle")
    try:                                                                            # what sshd says about a wrong password
        n = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 9)
        t = b'op=PAM:authentication grantors=? acct="' + mark.encode() + b'" exe="/usr/sbin/sshd" hostname=203.0.113.9 addr=203.0.113.9 terminal=ssh res=failed\0'
        n.sendto(struct.pack("=IHHII", 16 + len(t), 1100, 1, 1, 0) + t, (0, 0))
    except OSError:
        pass


def flat(e, look):
    """Name and type of an event, whatever it looks like."""
    if look.get("ecs"):
        y = e.get("yelloweye", {})
        return y.get("ActionType") or e["event"]["action"], (e.get("network") or {}).get("transport") == "udp", y.get("AdditionalFields")
    return e.get("event_type" if look.get("rename") else "ActionType"), e.get("Protocol") == "Udp", e.get("AdditionalFields")


def live_one(o, table, facts, n, row):
    d = f"{o.dir}/{n:03}"; os.mkdir(d); os.chmod(d, 0o711)
    mark = f"yemx{n:03}{os.getpid():x}"
    uid = 0
    if row["account"] == "service":
        uid = pwd.getpwnam(o.account).pw_uid
    os.mkdir(f"{d}/out", 0o750); os.chown(f"{d}/out", uid, 0)
    w = f"{o.work}/{n:03}"          # where the acts happen: not a place the profiles' filters leave out
    os.makedirs(f"{w}/{mark}")
    for f in (f"{w}/{mark}-old", f"{w}/{mark}/matrix.key", f"/var/tmp/{mark}-quiet"):
        open(f, "w").close()
    old = f"{d}/out/events-2020010100.json"; open(old, "w").write("{}\n"); os.chown(old, uid, 0); os.utime(old, (1577836800, 1577836800))
    sinks = row["sinks"].split(",")
    out, looks = shapes(row["shape"], sinks)
    conf = {"profile": row["profile"], "profile_filters": row["profile_filters"], "output": out, "watch": {"read": ["default", "*/matrix.key"], "sockets": ["default", "*/matrix.sock"]}}
    if row["detail"]:
        conf["detail"] = row["detail"]
    if row["syscalls"]:
        conf["syscalls"] = [] if row["syscalls"] == "none" else ["default", "mlock2"]
    if row["modules"] != "all":
        conf["modules"] = row["modules"].split(",")
    if row["events"]:
        conf["events"] = {k: True for k in table} if row["events"] == "on" else dict(SOME_OFF)
    if row["repeats"]:
        conf["repeats"] = {"SensitiveFileRead": "off", "DnsQuery": "off"}
    if row["filters"] == "tag":
        conf["filters"] = [{"name": n, "action": "tag", "tag": t, "when": {"InitiatingProcessCommandLine": f"*{mark}*"}} for n, t in (("one", "matrix.1"), ("two", "matrix-2"))]
    elif row["filters"]:
        conf["filters"] = [{"name": "matrix", "action": "drop", "events": "ProcessCreated", "when": {"ProcessCommandLine": f"*{mark}-dropped*"}}]
        if row["filters"] == "keep":
            conf["filters"].insert(0, {"name": "but", "action": "keep", "events": ["ProcessCreated", "FileModified"], "when": {"InitiatingProcessCommandLine": f"*{mark}*"}})
    rec = next((Receiver(s, d) for s in sinks if s in ("unixgram", "udp", "tcp")), None)
    opt = {"out-dir": f"{d}/out" if "files" in sinks else "", "stdout": "stdout" in sinks, "heartbeat": "5s", "redact": row["redact"], "hash": row["hash"], "no-snapshot": not row["snapshot"], "verify-entry": row["verify_entry"],
           "strict": row["strict"], "fallback": row["fallback"], "rate": row["rate"], "seen": row["seen"], "ring-mb": row["ring_mb"], "wake-bytes": row["wake"], "reserve-pct": row["reserve"], "cache-max": row["cache_max"],
           "keep-hours": row["keep_hours"], "max-mb": row["max_mb"], "min-free-mb": row["min_free"], "log-level": row["log_level"]}
    if rec:
        opt["syslog"] = rec.target
        if rec.kind != "unixgram":
            opt["syslog-format"] = row["syslog_format"]
    argv = [f"{o.pub}/yelloweyed", "--config", f"{d}/c.json"]
    if row["given"] == "file":
        conf["options"] = opt
    else:
        argv += [f"--{k}={str(v).lower() if isinstance(v, bool) else v}" for k, v in opt.items()]
    json.dump(conf, open(f"{d}/c.json", "w"), indent=1); os.chmod(f"{d}/c.json", 0o644)
    if uid:
        caps = "+bpf,+perfmon,+audit_read"
        argv = ["setpriv", f"--reuid={uid}", f"--regid={pwd.getpwuid(uid).pw_gid}", "--clear-groups", f"--inh-caps={caps}", f"--ambient-caps={caps}", f"--bounding-set=-all,{caps}", "--no-new-privs", *argv]
    wrong = []
    bad = lambda *a: wrong.append(" ".join(map(str, a))[:400])
    on = enabled(table, conf)
    needed = {PROGRAM[t] for t in on if t in PROGRAM and t != "LogonFailed"} | ({"ye_audit"} if "logon" in modules_of(conf) else set())
    r = subprocess.run([f"{o.pub}/yelloweyed", "--config", f"{d}/c.json", "--check-config"], capture_output=True, text=True)
    if r.returncode:
        bad("--check-config:", r.stderr.strip())
    p = subprocess.Popen(argv, stdout=open(f"{d}/stdout", "wb"), stderr=open(f"{d}/stderr", "wb"), cwd="/")
    said = lambda: open(f"{d}/stderr", errors="replace").read()

    def raw(s):
        if s == "files":
            return b"".join(open(f, "rb").read() for f in sorted(glob.glob(f"{d}/out/events-*.json")) if f != old)
        return open(f"{d}/stdout", "rb").read() if s == "stdout" else bytes(rec.data)
    try:
        end = time.time() + o.start
        while time.time() < end and p.poll() is None and not all(re.search(rb'Reason\\*":\\*"start', raw(s)) for s in sinks):
            time.sleep(0.1)
        lacking = {q for q in needed if not facts["programs"].get(q, {}).get("ok")}
        if row["strict"] and (lacking or p.poll() is not None):
            # A program this kernel cannot run is asked for, and "strict" says not to start then.
            try:
                p.wait(o.start)
            except subprocess.TimeoutExpired:
                pass
            if p.poll() != 12 or not lacking:
                bad(f"strict: exit {p.poll()}, lacking {lacking}: {said()[-300:]}")
            return n, row, wrong, "strict: refused to start"
        if p.poll() is not None or time.time() >= end:
            bad(f"did not start (exit {p.poll()}): {said()[-400:]}")
            return n, row, wrong, ""
        did = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "--mark", mark, "--dir", w], timeout=120, stdout=subprocess.PIPE, text=True)
        skipped = set(re.findall(r"^skip (\w+)$", did.stdout, re.M))
        if did.returncode:
            bad("the acts failed: exit", did.returncode)
        time.sleep(o.settle)
        p.send_signal(signal.SIGTERM)
        if p.wait(30) != 0:
            bad(f"exit {p.returncode} at the end: {said()[-300:]}")
    finally:
        if p.poll() is None:
            p.kill(); p.wait()
    total = 0
    for s in sinks:
        look = looks[s]
        if s in ("files", "stdout"):
            lines = [(l, "") for l in raw(s).decode("utf-8", "replace").split("\n") if l]
        else:
            lines = list(rec.messages(row["syslog_format"] == "rfc5424"))
        seen, beats, mine = collections.Counter(), [], []
        for text, problem in lines:
            if problem:
                bad(s, problem); break
            try:
                e = json.loads(text)
                name, udp, more = flat(e, look)
            except (ValueError, KeyError, AttributeError) as x:
                bad(s, "not an event:", x, text[:200]); break
            kind = name + ".Udp" if udp and name + ".Udp" in table else name
            seen[kind] += 1; total += 1
            if (isinstance(more, str) if look.get("object") or look.get("ecs") else isinstance(more, dict)):
                bad(s, "AdditionalFields as", type(more).__name__); break
            if look.get("columns") and set(e) - set(COLUMNS) - {"TimeGenerated", "ActionType", "DeviceName", "SensorBootId", "ReportId"}:
                bad(s, "columns:", sorted(e)); break
            if look.get("rename") and (e.get("environment") != "matrix" or e.get("number") != 7 or not e.get("host") or "DeviceName" in e or "ProcessComm" in e or "ProcessTty" in e):
                bad(s, "rename, add, drop:", sorted(e)); break
            if look.get("label") and e.get("labels", {}).get("env") != "matrix":
                bad(s, "labels.env is missing"); break
            if name in ALWAYS:
                beats.append((name, json.loads(more) if isinstance(more, str) else more or {}))
            elif mark in text:
                mine.append((kind, text, e))
        only = set(SPLIT_EVENTS) | {"ConnectionSuccess.Udp"} if look.get("only") else set(table)
        extra = {k for k in seen if k not in ALWAYS and (k not in on or k not in only)}
        if extra:
            bad(s, "types that are switched off:", sorted(extra))
        for act, (kind, need) in ACTS.items():
            got = [e for k, t, e in mine if k == kind and all(x in t for x in need)]
            want = kind in on and kind in only
            if act in ("exec", "secret") or (kind in PROGRAM):
                q = PROGRAM.get(kind)
                if q and not facts["programs"].get(q, {}).get("ok"):
                    want = want and kind == "LogonFailed" and facts["auditing"]
            if act in skipped or (kind == "SystemCall" and act not in {"": ("call",), "none": (), "more": ("call", "more")}[row["syscalls"]]):
                want = False
            if act == "quiet" and row["profile"] != "verbose" and row["profile_filters"] and row["filters"] != "keep":
                want = False                # the profile's own filter: temporary directories
            if bool(got) != want:
                bad(s, f"{act}: {kind} {'is missing' if want else 'should not be there'}")
            elif want and act == "exec":
                t = json.dumps(got)
                if (SECRET in t) == row["redact"]:
                    bad(s, "the password is", "there" if row["redact"] else "not there")
                if bool(re.search(r'"(SHA256|sha256)": "[0-9a-f]{64}"', t)) != row["hash"]:
                    bad(s, "hash:", row["hash"], t[:300])
                if bool(re.search(r'"Capabilities\\*":', t)) != ((row["detail"] or ("full" if row["profile"] == "verbose" else "basic")) == "full"):
                    bad(s, "detail:", row["detail"], row["profile"], t[:300])
                if any(len(re.findall("matrix.1,matrix-2", x)) != (row["filters"] == "tag") for x in map(json.dumps, got)):
                    bad(s, "tags:", row["filters"], t[:300])
            elif want and act == "secret":
                once = row["profile"] != "verbose" and not row["repeats"]
                # three reads: each written, or the first and then one event for the other two
                again = [m.group(1) for e in got for m in [re.search(r'RepeatCount\\*": ?(\d+)', json.dumps(e))] if m]
                if (len(got), again) != ((2, ["2"]) if once else (3, [])):
                    bad(s, f"secret: {len(got)} events, repeats {'counted' if once else 'off'}, RepeatCount {again}")
        # the filter
        got = any(k == "ProcessCreated" and f"{mark}-dropped" in t for k, t, _ in mine)
        if "ProcessCreated" in on and "ProcessCreated" in only and got != (row["filters"] != "drop"):
            bad(s, "filter", row["filters"] or "none", ": the event is", "there" if got else "not there")
        # what the sensor says about itself
        last = beats[-1][1] if beats else {}
        if last.get("Reason") != "stop":
            bad(s, "no heartbeat at the end")
        for k in ("KernelDropped", "Unaccounted", "DecodeErrors", "OutputErrors", "RateLimited"):
            if last.get(k):
                bad(s, k, last[k])
        if last.get("Snapshot") != ("none" if not row["snapshot"] else facts["snapshot"]) and last.get("Snapshot") != "full":
            bad(s, "snapshot:", last.get("Snapshot"))
        if row["profile"] != last.get("Profile"):
            bad(s, "profile in the heartbeat:", last.get("Profile"))
    if "files" in sinks:
        f = next(f for f in glob.glob(f"{d}/out/events-*.json") if f != old)
        st = os.stat(f)
        if st.st_mode & 0o777 != 0o640 or st.st_uid != uid:
            bad(f"file: mode {st.st_mode & 0o777:o}, owner {st.st_uid}")
        if os.path.exists(old) != (row["keep_hours"] == 0):
            bad(f"keep-hours {row['keep_hours']}: the old file is {'still there' if os.path.exists(old) else 'gone'}")
    log = said()
    if mark in log or SECRET in log:
        bad("the sensor's own log has something of a process in it")
    if (row["log_level"] == "error" and log.strip()) or "panic" in log:
        bad("log:", log[-300:])
    return n, row, wrong, f"{total} events"


def live(o):
    if os.geteuid():
        sys.exit("--live needs root")
    table = event_table(o.readme)
    o.pub = f"{o.dir}/bin"; os.chmod(o.dir, 0o711); os.mkdir(o.pub, 0o755); os.chmod(o.pub, 0o755)
    for f in ("yelloweyed", "ye-kern"):
        shutil.copy(f"{o.kit}/{f}", o.pub); os.chmod(f"{o.pub}/{f}", 0o755)
    facts = json.loads(subprocess.run([f"{o.pub}/ye-kern", "--check", "--json"], capture_output=True, text=True).stdout)
    st = subprocess.run(["auditctl", "-s"], capture_output=True, text=True) if shutil.which("auditctl") else None
    facts["auditing"] = bool(st and re.search(r"^enabled [12]", st.stdout, re.M))
    rows = list(enumerate(pairwise(FACTORS)))
    todo = rows
    if o.shard:
        i, k = map(int, o.shard.split("/")); todo = rows[i::k]
    if o.only:
        todo = [rows[int(x)] for x in o.only.split(",")]
    lacking = sorted(k for k, v in facts["programs"].items() if not v["ok"])
    print(f"live: {len(todo)} of {len(rows)} runs cover every pair of {len(FACTORS)} settings; kernel {facts['release']}, not running here: {' '.join(lacking) or 'nothing'}", flush=True)
    bad, t0, refused, table_rows = 0, time.time(), 0, []
    with cf.ThreadPoolExecutor(o.jobs) as ex:
        for f in cf.as_completed([ex.submit(live_one, o, table, facts, n, r) for n, r in todo]):
            n, row, wrong, note = f.result()
            refused += note.startswith("strict")
            table_rows.append((n, row, wrong, note))
            if wrong:
                bad += 1
                print(f"FAIL {n:03} {' '.join(f'{k}={v}' for k, v in row.items() if v != FACTORS[k][0])}" + "".join(f"\n       {w}" for w in wrong[:6]), flush=True)
    print(f"live: {len(todo) - bad} of {len(todo)} as expected in {time.time() - t0:.0f} s; {refused} did not start because of strict, as they have to")
    if o.out:
        with open(o.out, "w") as f:
            f.write(f"# Configuration matrix, kernel {facts['release']}\n\nEvery pair of these settings is in at least one run. Only what differs from the default is shown.\n\n| Run | Settings | Result |\n|---|---|---|\n")
            for n, row, wrong, note in sorted(table_rows, key=lambda x: x[0]):
                f.write(f"| {n} | {', '.join(f'{k}={v}' for k, v in row.items() if v != FACTORS[k][0])} | {'**' + '; '.join(wrong).replace('|', '/') + '**' if wrong else 'ok, ' + note} |\n")
    return bad


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--kit", default=os.path.join(HERE, "../../sensor/bin", "aarch64" if os.uname().machine == "aarch64" else "")); a.add_argument("--readme", default=os.path.join(HERE, "../../README.md"))
    a.add_argument("--check", action="store_true"); a.add_argument("--mistakes", action="store_true"); a.add_argument("--live", action="store_true")
    a.add_argument("--jobs", type=int, default=2); a.add_argument("--shard", default=""); a.add_argument("--only", default=""); a.add_argument("--out", default="")
    a.add_argument("--account", default="yelloweye"); a.add_argument("--start", type=int, default=60, help="seconds a sensor may take to start"); a.add_argument("--settle", type=float, default=0.8)
    a.add_argument("--keep", action="store_true"); a.add_argument("--mark", default=""); a.add_argument("--dir", default="")
    o = a.parse_args()
    if o.mark:
        return do_acts(o.mark, o.dir)
    if not (o.check or o.mistakes or o.live):
        a.error("--check, --mistakes or --live")
    o.dir = tempfile.mkdtemp(prefix="yemx.", dir="/var/tmp")
    o.work = tempfile.mkdtemp(prefix="yemx.", dir=os.path.expanduser("~"))
    bad = 0
    try:
        for want, f in ((o.check, check_all), (o.mistakes, mistakes), (o.live, live)):
            if want:
                bad += f(o)
    finally:
        for f in glob.glob(f"/var/tmp/yemx*{os.getpid():x}-quiet"):
            os.unlink(f)
        shutil.rmtree(o.work)
        if o.keep:
            print("kept:", o.dir)
        else:
            shutil.rmtree(o.dir)
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
