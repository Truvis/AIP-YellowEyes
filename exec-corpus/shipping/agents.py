#!/usr/bin/env python3
"""agents.py: the configurations in shipping/agents/, each run by the program it is for.

  python3 -I agents.py [--events DIR] [--only fluent-bit,filebeat,otel-collector,rsyslog] [--out FILE.md]

The file of the kit is used as it is, except for what a reader has to change too: the address and
the password of the destination, which become a receiver of this script, and the paths, which become
those of the test. Then as in lab.py: event files written the way the sensor writes them, a new file
in the middle, the receiver away for some seconds, the agent killed with SIGKILL and started again.
At the end the receiver has to have every event.

Needs docker (DOCKER_HOST) for Fluent Bit, Filebeat and the OpenTelemetry Collector, and rsyslogd with
rsyslog-gnutls on this host; openssl. Root, because the agents read files of the group that may.
"""
import argparse, base64, collections, concurrent.futures as cf, datetime, json, os, shutil, subprocess, sys, tempfile, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lab  # noqa: E402

AGENTS = f"{lab.KIT}/shipping/agents"


def config(name, d, changes):
    """The kit's file with some lines replaced. Each pattern has to be in it, or the test has lost touch with the file."""
    s = open(f"{AGENTS}/{name}").read()
    for old, new in [("/var/log/yelloweye", f"{d}/logs"), *changes]:
        if old not in s:
            raise RuntimeError(f"{name} has no {old!r}")
        s = s.replace(old, new)
    open(f"{d}/{name}", "w").write(s)
    return f"{d}/{name}"


def docker(*a):
    return subprocess.run(["docker", *a], capture_output=True, text=True, check=True).stdout


class Agent:
    """A container on the host's network that sees the test's directory under its own path."""
    parsed = False
    hard = True             # killed with SIGKILL; False: only stopped, see there

    def __init__(self, d):
        self.d, self.got, self.c = d, [], None
        for x in ("logs", "state"):
            os.makedirs(f"{d}/{x}")
        self.set_up()

    def start(self):
        self.c = docker("run", "-d", "--network", "host", "--user", "0", "-v", f"{self.d}:{self.d}", "--entrypoint", self.argv[0], self.image, *self.argv[1:]).strip()

    def kill(self):
        if not self.hard:
            docker("stop", "-t", "20", self.c)
        docker("rm", "-f", self.c)

    def text(self):
        r = subprocess.run(["docker", "logs", "--tail", "12", self.c], capture_output=True, text=True)
        return r.stdout + r.stderr

    def version(self):
        return self.image.rpartition(":")[2]

    def lines(self):
        return self.got

    def outage(self, on):
        self.r.outage(on)

    def close(self):
        self.r.close()


class FluentBit(Agent):
    image, name = "fluent/fluent-bit:4.2.0", "fluent-bit.yaml"
    parsed = True       # its JSON has the same fields and other spaces

    def set_up(self):
        self.r = lab.Mock(self.take)
        c = config(self.name, self.d, [("/var/lib/fluent-bit", f"{self.d}/state"), ("host: collector.example.com", "host: 127.0.0.1"), ("port: 443", f"port: {self.r.port}"), ("tls: true\n      # The default", "tls: false\n      # The default"), ("CHANGE-ME", "lab-token")])
        self.argv = ["/fluent-bit/bin/fluent-bit", "-c", c]

    def take(self, method, path, headers, body):
        if headers.get("Authorization") != "Bearer lab-token" or path != "/yelloweye":
            return 403
        self.got += lab.rows(body)
        return 200


class Filebeat(Agent):
    image, name = "docker.elastic.co/beats/filebeat:9.2.3", "filebeat.yml"
    parsed = True

    def set_up(self):
        self.r = lab.Mock(self.take)
        c = config(self.name, self.d, [("https://elastic.example.com:9200", f"http://127.0.0.1:{self.r.port}"), ("id:CHANGE-ME", "id:lab-token")])
        os.chmod(c, 0o600)
        self.argv = ["filebeat", "-e", "-c", c, "--path.data", f"{self.d}/state", "--strict.perms=false"]

    def take(self, method, path, headers, body):
        """Elasticsearch as far as Filebeat needs it: its version, and the bulk interface."""
        if headers.get("Authorization") != "ApiKey " + base64.b64encode(b"id:lab-token").decode():
            return 401
        more = {"X-Elastic-Product": "Elasticsearch"}
        if path == "/":
            return 200, json.dumps({"name": "lab", "cluster_name": "lab", "cluster_uuid": "x", "version": {"number": "9.2.3", "build_flavor": "default"}, "tagline": "You Know, for Search"}).encode(), more
        if path.startswith("/_license"):
            return 200, b'{"license":{"status":"active","type":"basic","uid":"x"}}', more
        if path.startswith("/_bulk"):
            rows = lab.rows(body)
            for op, doc in zip(rows[::2], rows[1::2]):
                op, doc = json.loads(op), json.loads(doc)
                if op.get("create", {}).get("_index") != "logs-yelloweye-default":
                    return 400, json.dumps(op).encode(), more
                # Filebeat puts these beside what the event has: in the ECS format that is its own members of "agent".
                for k in ("log", "input", *(("host", "agent", "ecs") if "ActionType" in doc else ())):
                    doc.pop(k, None)
                for k in ("ephemeral_id", "id", "name"):
                    doc.get("agent", {}).pop(k, None)
                if "TimeGenerated" in doc and doc.pop("@timestamp")[:23] != doc["TimeGenerated"][:23]:
                    doc["wrong time"] = True
                if isinstance(doc.get("AdditionalFields"), str):         # the index template wants an object
                    doc["not an object"] = True
                self.got.append(json.dumps(doc))
            return 200, json.dumps({"errors": False, "items": [{"create": {"status": 201}}] * (len(rows) // 2)}).encode(), more
        return 200, b"{}", more


class Otel(Agent):
    image, name = "otel/opentelemetry-collector-contrib:0.141.0", "otel-collector.yaml"

    def set_up(self):
        self.r = lab.Mock(self.take)
        c = config(self.name, self.d, [("/var/lib/otelcol/yelloweye", f"{self.d}/state"), ("endpoint: https://otel.example.com:4318", f"endpoint: http://127.0.0.1:{self.r.port}\n    encoding: json"), ("CHANGE-ME", "lab-token")])
        self.argv = ["/otelcol-contrib", "--config", c]

    def take(self, method, path, headers, body):
        if headers.get("Authorization") != "Bearer lab-token" or path != "/v1/logs":
            return 403
        for res in json.loads(body)["resourceLogs"]:
            for scope in res["scopeLogs"]:
                for rec in scope["logRecords"]:
                    line = rec["body"]["stringValue"]
                    at = json.loads(line).get("TimeGenerated")
                    ms = int(rec.get("timeUnixNano", 0)) // 10**6
                    if at and ms != round(datetime.datetime.fromisoformat(at.replace("Z", "+00:00")).timestamp() * 1000):
                        line = f"wrong time {ms} for {at}"
                    self.got.append(line)
        return 200


def unconfined(*argv):
    """The policy of Ubuntu lets rsyslogd read its own directories only, and the test has its files elsewhere."""
    on = shutil.which("aa-exec") and os.path.exists("/sys/kernel/security/apparmor/profiles")
    return [*(("aa-exec", "-p", "unconfined", "--") if on else ()), *argv]


class Rsyslog(Agent):
    """rsyslogd of this host with a configuration of its own, to a TLS listener with a private authority."""
    name = "rsyslog.conf"
    lossy = True

    class Listener(lab.Syslog):
        """The header has the time at which rsyslog read the line, and this host's name."""
        header = r"<134>1 (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d+(?:Z|[+-]\d\d:\d\d)) (\S+) yelloweye - - - (\{.*)"
        same = False

    def set_up(self):
        self.r = self.Listener(self.d)
        port = self.r.port
        c = config(self.name, self.d, [('target="siem.example.com" port="6514"', f'target="127.0.0.1" port="{port}"'), ('StreamDriverPermittedPeers="siem.example.com"', 'StreamDriverPermittedPeers="localhost"'),
                                       ("/etc/ssl/certs/ca-certificates.crt", f"{self.d}/ca.crt"), ('action.resumeInterval="10"', 'action.resumeInterval="2"')])
        s = open(c).read()
        open(c, "w").write(f'global(workDirectory="{self.d}/state")\n' + s)
        self.argv = unconfined("rsyslogd", "-n", "-f", c, "-i", f"{self.d}/pid")

    def start(self):
        self.p = subprocess.Popen(self.argv, stdout=open(f"{self.d}/out", "a"), stderr=subprocess.STDOUT)

    def kill(self):
        self.p.kill(); self.p.wait()
        if os.path.exists(f"{self.d}/pid"):
            os.unlink(f"{self.d}/pid")

    def text(self):
        return open(f"{self.d}/out").read()[-1500:]

    def version(self):
        return subprocess.run(["rsyslogd", "-v"], capture_output=True, text=True).stdout.split()[1]

    def lines(self):
        return list(self.r.lines())


TESTS = {"fluent-bit": FluentBit, "filebeat": Filebeat, "otel-collector": Otel, "rsyslog": Rsyslog}


def one(name, events):
    d = tempfile.mkdtemp(prefix="yeagent.")
    a = None
    try:
        a = TESTS[name](d)

        def canon(line):
            if not a.parsed:
                return line
            e = json.loads(line)
            if isinstance(e.get("AdditionalFields"), str):
                e["AdditionalFields"] = json.loads(e["AdditionalFields"])
            return json.dumps(e, sort_keys=True)
        parts = [events[i::6] for i in range(6)]
        first, second = f"{d}/logs/events-2026122410.json", f"{d}/logs/events-2026122411.json"
        lab.write(first, parts[0], 0)               # there before the agent
        a.start(); time.sleep(12)
        lab.write(first, parts[1], 1)
        a.outage(True); lab.write(first, parts[2], 3); time.sleep(8); a.outage(False)
        time.sleep(4)
        a.kill()                                    # and what is written meanwhile
        lab.write(first, parts[3], 1); lab.write(second, parts[4], 1)
        a.start(); time.sleep(5)
        lab.write(second, parts[5], 2)
        want = collections.Counter(canon(x) for x in events)
        end = time.time() + 60
        while time.time() < end:
            got = collections.Counter(canon(x) for x in list(a.lines()))
            if not want.keys() - got.keys():
                break
            time.sleep(2)
        missing, foreign = want.keys() - got.keys(), got.keys() - want.keys()
        twice = sum(n - want[x] for x, n in got.items() if x in want and n > want[x])
        ok = not foreign and (not missing or getattr(a, "lossy", False) and len(missing) < len(want) / 20)
        note = f"{len(want) - len(missing)} of {len(want)} events, {twice} twice"
        if foreign:
            x = sorted(foreign)[0]
            note += f", {len(foreign)} not as sent, first: {x[:700]}"
        if missing and getattr(a, "lossy", False):
            note += " (syslog has no answer for a message: what was on its way when the connection broke is gone)"
        if not ok:
            note += "\n" + a.text()[-1500:]
        return name, a.version(), ok, note
    except Exception as x:  # noqa: BLE001
        return name, "", False, f"{type(x).__name__}: {str(x)[:500]} {getattr(x, 'stderr', '') or ''}"
    finally:
        if a:
            for f in (a.kill, a.close):
                try:
                    f()
                except Exception:  # noqa: BLE001
                    pass
        shutil.rmtree(d, ignore_errors=True)


def main():
    o = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    o.add_argument("--events"); o.add_argument("--only", default=""); o.add_argument("--jobs", type=int, default=2); o.add_argument("--out"); o.add_argument("--max", type=int, default=2000)
    o = o.parse_args()
    events = lab.load(o.events, o.max)
    names = [n for n in TESTS if not o.only or n in o.only.split(",")]
    rows = []
    with cf.ThreadPoolExecutor(o.jobs) as ex:
        for name, version, ok, note in ex.map(lambda n: one(n, events), names):
            print(f"{'ok  ' if ok else 'FAIL'} {name:15} {version:9} {note}", flush=True)
            rows.append(f"| {name} | {version} | {'ok' if ok else 'FAIL'} | {note.splitlines()[0]} |")
    if o.out:
        open(o.out, "w").write("| Agent | Version | Result | Events |\n|---|---|---|---|\n" + "\n".join(rows) + "\n")
    return any("FAIL" in r for r in rows)


if __name__ == "__main__":
    sys.exit(main())
