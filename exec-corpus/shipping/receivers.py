#!/usr/bin/env python3
"""receivers.py: the configurations in shipping/receivers/, each run by the program it is for.

  python3 -I receivers.py --vector PATH [--pantherlog PATH] [--events DIR] [--only rsyslog,panther] [--out FILE.md]

The events go the way they go in earnest: files as the sensor writes them, the shipper with the
configuration of setup.sh, the receiver with the file of the kit. Changed in that file is only what a
reader has to change too: names, certificates, passwords, paths. At the end the receiver has to have
every event with every member as it was sent. (What an outage or a crash does is the business of lab.py.)

  rsyslog      also: names of hosts that try to lead out of the directory, a message of somebody else, 41
               hosts at once, a server that has imtcp loaded already
  syslog-ng    the same
  logstash     into a real Elasticsearch over TLS with an API key and the kit's index template; a wrong password
  graylog      a Syslog TCP input with TLS, the rule in a pipeline
  panther      Panther's own pantherlog; an event of something else, and one without a member it must have
  secops       NOT Google's parser, which runs in a tenant only: a reading of what its documentation says
               about the few filters used, strict about what it says goes wrong (a field nobody has set)

Needs docker (DOCKER_HOST) for all but rsyslog, panther and secops; rsyslogd with rsyslog-gnutls; openssl. Root.
"""
import argparse, base64, collections, datetime, glob, json, os, re, shutil, socket, ssl, subprocess, sys, tempfile, time, urllib.error, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import lab  # noqa: E402
from agents import unconfined  # noqa: E402

RECEIVERS = f"{lab.KIT}/shipping/receivers"
VECTOR = PANTHERLOG = None


def config(name, changes):
    """The kit's file with some lines replaced. Each pattern has to be in it, or the test has lost touch with the file."""
    s = open(f"{RECEIVERS}/{name}").read()
    for old, new in changes:
        if old not in s:
            raise RuntimeError(f"{name} has no {old!r}")
        s = s.replace(old, new)
    return s


def certificates(d):
    """An authority and a certificate for localhost, readable for the accounts inside the containers."""
    os.makedirs(d)
    run = lambda *a: subprocess.run(["openssl", *a], check=True, capture_output=True, cwd=d)
    run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=lab authority", "-keyout", "ca.key", "-out", "ca.crt", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    run("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-keyout", "server.key", "-out", "server.csr")
    open(f"{d}/ext", "w").write("subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nauthorityKeyIdentifier=keyid\n")
    run("x509", "-req", "-in", "server.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2", "-extfile", "ext", "-out", "server.crt")
    for f in glob.glob(f"{d}/*"):
        os.chmod(f, 0o644)


def listening(port):
    with socket.create_connection(("127.0.0.1", port), 1):
        return True


def same(event):
    """An event as something to compare: AdditionalFields as an object, whichever way it came."""
    e = json.loads(event) if isinstance(event, str) else dict(event)
    if isinstance(e.get("AdditionalFields"), str):
        e["AdditionalFields"] = json.loads(e["AdditionalFields"])
    return json.dumps(e, sort_keys=True)


def ship(d, destination, settings, events, arrived, seconds=60):
    """Two files of events through the shipper; back when all have arrived, or when the time is up."""
    os.makedirs(f"{d}/ship")
    s = lab.Shipper(VECTOR, destination, settings, f"{d}/ship")
    half = len(events) // 2
    lab.write(f"{d}/ship/logs/events-2026122410.json", events[:half], 0.1)
    s.start()
    try:
        lab.write(f"{d}/ship/logs/events-2026122411.json", events[half:], 1)
        want = {same(e) for e in events}
        try:
            lab.until("the arrival of every event", seconds, lambda: want <= {same(e) for e in arrived()})
        except RuntimeError:
            print(s.text()[-1500:], file=sys.stderr)
    finally:
        s.stop()
    return verdict(events, arrived())


def verdict(events, got):
    want, got = collections.Counter(map(same, events)), collections.Counter(map(same, got))
    missing, foreign = want.keys() - got.keys(), got.keys() - want.keys()
    note = f"{len(want) - len(missing)} of {len(want)} events"
    if foreign:
        note += f", {len(foreign)} not as sent, first: {sorted(foreign)[0][:600]}"
    return not missing and not foreign, note


class Central:
    """A syslog server that writes files. What rsyslog and syslog-ng have in common."""
    def __init__(self, d):
        self.d, self.port = d, lab.free_port()
        certificates(f"{d}/tls")
        os.makedirs(f"{d}/a/b/central")
        os.chmod(f"{d}/a/b/central", 0o777)
        self.out = f"{d}/a/b/central"
        self.start()
        lab.until("the start", 30, lambda: listening(self.port))

    def lines(self):
        return [l for f in sorted(glob.glob(f"{self.out}/events-*.json")) for l in lab.rows(open(f, "rb").read())]

    def test(self, events):
        ok, note = ship(self.d, "syslog", {"SYSLOG_ADDRESS": f"localhost:{self.port}", "TLS_CA_FILE": f"{self.d}/tls/ca.crt"}, events, self.lines)
        ctx = ssl.create_default_context(cafile=f"{self.d}/tls/ca.crt")
        # As many hosts at the same time as a default of ten connections would not take.
        conns = [ctx.wrap_socket(socket.create_connection(("127.0.0.1", self.port)), server_hostname="localhost") for _ in range(40)]
        line = lambda host, app, text: f"<134>1 2026-12-24T10:00:00.000Z {host} {app} - - - {text}\n".encode()
        for i, c in enumerate(conns):
            c.sendall(line(f"many{i}", "yelloweye", json.dumps({"n": i})))
        names = ["../../../etc/x", "..", "../up", "/tmp/yelloweye-out", "%2e%2e%2fx"]
        for n in names:
            conns[0].sendall(line(n, "yelloweye", json.dumps({"host": n})))
        conns[0].sendall(line("other", "sshd", '{"somebody": "else"}') + line("other", "yelloweye", "no event"))
        conns[0].sendall(line("long", "yelloweye", json.dumps({"long": "x" * 300000})))
        want = {json.dumps({"n": i}) for i in range(40)} | {json.dumps({"host": n}) for n in names} | {json.dumps({"long": "x" * 300000})}
        try:
            lab.until("the other messages", 20, lambda: want <= set(self.lines()))
        except RuntimeError:
            ok = False
            note += f"; missing: {sorted(x[:80] for x in want - set(self.lines()))}"
        for c in conns:
            c.close()
        outside = [p for r, _, fs in os.walk(self.d) for p in (os.path.join(r, f) for f in fs) if p.endswith(".json") and os.path.dirname(p) != self.out and not p.startswith(f"{self.d}/ship/")] + glob.glob("/tmp/yelloweye-out*")
        foreign = [l for l in self.lines() if "somebody" in l or "no event" in l]
        modes = {oct(os.stat(f).st_mode & 0o777) for f in glob.glob(f"{self.out}/*")}
        hours = {os.path.basename(f) for f in glob.glob(f"{self.out}/events-many0-*")}
        if outside or foreign or modes != {"0o640"} or hours != {"events-many0-2026122410.json"}:
            ok = False
            note += f"; outside {outside}, foreign {foreign}, modes {modes}, hours {hours}"
        return ok, note + "; 41 hosts at once, 5 names that try to lead out of the directory, a message of 300 KB"


class Rsyslog(Central):
    def start(self):
        d = self.d
        os.makedirs(f"{d}/work")
        c = config("rsyslog.conf", [("/etc/rsyslog.d/tls", f"{d}/tls"), ("/var/log/yelloweye-central", self.out), ('port="6514"', f'port="{self.port}"')])
        open(f"{d}/c.conf", "w").write(f'global(workDirectory="{d}/work")\n' + c)
        check = subprocess.run(unconfined("rsyslogd", "-N1", "-f", f"{d}/c.conf"), capture_output=True, text=True)
        if check.returncode or re.search(r"error|warning", check.stderr, re.I):
            raise RuntimeError(check.stderr)
        # A server that takes syslog already has imtcp loaded. There rsyslog may complain about the second
        # "module" and about nothing else, or the port would be open without TLS.
        open(f"{d}/before.conf", "w").write('module(load="imtcp")\ninput(type="imtcp" port="1514")\n' + c)
        check = subprocess.run(unconfined("rsyslogd", "-N1", "-f", f"{d}/before.conf"), capture_output=True, text=True)
        said = [l for l in check.stderr.splitlines() if not re.search(r"config validation run|End of config|'imtcp' already in this config", l)]
        if said:
            raise RuntimeError("behind another imtcp: " + " ".join(said))
        self.p = subprocess.Popen(unconfined("rsyslogd", "-n", "-f", f"{d}/c.conf", "-i", f"{d}/pid"), stdout=open(f"{d}/out", "w"), stderr=subprocess.STDOUT)

    def version(self):
        return subprocess.run(["rsyslogd", "-v"], capture_output=True, text=True).stdout.split()[1]

    def close(self):
        self.p.terminate(); self.p.wait(20)


class SyslogNg(Central):
    image = "balabit/syslog-ng:4.8.0"

    def start(self):
        d = self.d
        c = config("syslog-ng.conf", [("/etc/syslog-ng/tls", f"{d}/tls"), ("/var/log/yelloweye-central", self.out), ("port(6514)", f"port({self.port})")])
        open(f"{d}/c.conf", "w").write('@version: 4.8\n@include "scl.conf"\n' + c)
        self.r = lab.Docker(self.image, "-F", "--no-caps", "-f", f"{d}/c.conf", mounts=(f"{d}:{d}",), run=("--network", "host", "--entrypoint", "/usr/sbin/syslog-ng"))

    def version(self):
        return self.image.rpartition(":")[2]

    def close(self):
        log = subprocess.run(["docker", "logs", self.r.name], capture_output=True, text=True)
        said = [l for l in (log.stdout + log.stderr).splitlines() if re.search(r"warn|error", l, re.I)]
        if said:
            print("syslog-ng said:", *said[:5], sep="\n  ", file=sys.stderr)
        self.r.close()


class Logstash:
    image, elastic = "docker.elastic.co/logstash/logstash-oss:9.2.3", "docker.elastic.co/elasticsearch/elasticsearch:9.2.3"

    def __init__(self, d):
        self.d, self.l = d, None
        certificates(f"{d}/tls")
        env = ("discovery.type=single-node", "ELASTIC_PASSWORD=lab-pass", "ES_JAVA_OPTS=-Xms768m -Xmx768m", "xpack.ml.enabled=false", "cluster.routing.allocation.disk.threshold_enabled=false", "xpack.security.http.ssl.enabled=true",
               "xpack.security.http.ssl.key=/usr/share/elasticsearch/config/tls/server.key", "xpack.security.http.ssl.certificate=/usr/share/elasticsearch/config/tls/server.crt")
        self.e = lab.Docker(self.elastic, ports=(9200,), env=env, mounts=(f"{d}/tls:/usr/share/elasticsearch/config/tls:ro",))
        self.base, self.ctx = f"https://localhost:{self.e.ports[9200]}", ssl.create_default_context(cafile=f"{d}/tls/ca.crt")
        lab.until("Elasticsearch", 150, lambda: self.ask("GET", "/_cluster/health")["status"] in ("green", "yellow"))
        self.ask("PUT", "/_index_template/yelloweye", json.load(open(f"{lab.KIT}/shipping/consumers/elastic-index-template.json")))
        # An API key with the two privileges shipping/README.md names, and what Logstash asks for on top.
        k = self.ask("POST", "/_security/api_key", {"name": "logstash", "role_descriptors": {"w": {"cluster": ["monitor"], "indices": [{"names": ["logs-yelloweye-default"], "privileges": ["auto_configure", "create_doc"]}]}}})
        self.port = lab.free_port()
        c = config("logstash.conf", [("port => 8443", f"port => {self.port}"), ("/etc/logstash/tls", f"{d}/tls"), ("https://elastic.example.com:9200", self.base), ("    data_stream => true", f'    ssl_certificate_authorities => ["{d}/tls/ca.crt"]\n    data_stream => true')])
        open(f"{d}/yelloweye.conf", "w").write(c)
        self.l = lab.Docker(self.image, "-f", f"{d}/yelloweye.conf", "--path.data", "/tmp/data", mounts=(f"{d}:{d}",),
                            run=("--network", "host", "-e", "YELLOWEYE_HTTP_PASSWORD=p%w \"1", "-e", f"YELLOWEYE_ELASTIC_API_KEY={k['id']}:{k['api_key']}", "-e", "LS_JAVA_OPTS=-Xms512m -Xmx512m"))
        try:
            lab.until("Logstash", 120, lambda: listening(self.port))
        except RuntimeError:
            print(subprocess.run(["docker", "logs", "--tail", "15", self.l.name], capture_output=True, text=True).stdout, file=sys.stderr)
            raise

    def ask(self, method, path, body=None):
        h = {"Authorization": "Basic " + base64.b64encode(b"elastic:lab-pass").decode(), "Content-Type": "application/json"}
        r = urllib.request.Request(self.base + path, method=method, headers=h, data=json.dumps(body).encode() if body is not None else None)
        return json.loads(urllib.request.urlopen(r, timeout=20, context=self.ctx).read())

    def lines(self):
        try:
            self.ask("POST", "/logs-yelloweye-default/_refresh")
        except urllib.error.HTTPError:
            return []
        out, after = [], None
        while True:
            q = {"size": 5000, "sort": [{"_doc": "asc"}], "query": {"match_all": {}}, **({"search_after": after} if after else {})}
            hits = self.ask("POST", "/logs-yelloweye-default/_search", q)["hits"]["hits"]
            if not hits:
                return [self.checked(h["_source"]) for h in out]
            out += hits; after = hits[-1]["sort"]

    @staticmethod
    def checked(e):
        """Without what a data stream and Logstash add, once that is known to be right."""
        ours = e.pop("data_stream", None)
        if ours != {"type": "logs", "dataset": "yelloweye", "namespace": "default"}:
            e["wrong stream"] = ours
        e.pop("@version", None)
        if "TimeGenerated" in e and e.pop("@timestamp") != e["TimeGenerated"]:
            e["wrong time"] = True
        return e

    def test(self, events):
        s = {"HTTP_URL": f"https://localhost:{self.port}", "TLS_CA_FILE": f"{self.d}/tls/ca.crt"}
        auth = lambda p: "Basic " + base64.b64encode(f"yelloweye:{p}".encode()).decode()
        ok, note = ship(self.d, "http", {**s, "HTTP_AUTH_VALUE": auth('p%w "1')}, events, self.lines, 90)
        aside = self.ask("GET", "/logs-yelloweye-default::failures/_count")["count"]
        try:
            urllib.request.urlopen(urllib.request.Request(s["HTTP_URL"], data=b"{}\n", headers={"Authorization": auth("wrong")}), timeout=10, context=self.ctx)
            code = 200
        except urllib.error.HTTPError as e:
            code = e.code
        return ok and code == 401 and not aside, note + f"; {aside} in the failure store; a wrong password: {code}"

    def version(self):
        return self.image.rpartition(":")[2]

    def close(self):
        for c in (self.l, self.e):
            if c:
                c.close()


class Graylog:
    image = "graylog/graylog:7.0"

    def __init__(self, d):
        self.d, self.all = d, []
        certificates(f"{d}/tls")
        self.net = f"yegl-{os.getpid()}"
        subprocess.run(["docker", "network", "create", self.net], check=True, capture_output=True)
        on = lambda name: ("--network", self.net, "--network-alias", name)
        self.all.append(lab.Docker("mongo:7.0", run=on("mongodb")))
        self.all.append(lab.Docker("opensearchproject/opensearch:2.19.1", env=("discovery.type=single-node", "plugins.security.disabled=true", "OPENSEARCH_JAVA_OPTS=-Xms1g -Xmx1g", "action.auto_create_index=false", "OPENSEARCH_INITIAL_ADMIN_PASSWORD=Lab-pass-1234", "cluster.routing.allocation.disk.threshold_enabled=false"), run=on("search")))
        import hashlib
        self.g = lab.Docker(self.image, ports=(9000, 6514), mounts=(f"{d}/tls:/tls:ro",), run=on("graylog"),
                            env=("GRAYLOG_PASSWORD_SECRET=lab-secret-lab-secret-lab-secret", "GRAYLOG_ROOT_PASSWORD_SHA2=" + hashlib.sha256(b"lab-pass").hexdigest(), "GRAYLOG_HTTP_EXTERNAL_URI=http://127.0.0.1:{p9000}/",
                                 "GRAYLOG_MONGODB_URI=mongodb://mongodb:27017/graylog", "GRAYLOG_ELASTICSEARCH_HOSTS=http://search:9200"))
        self.all.append(self.g)
        self.base = f"http://127.0.0.1:{self.g.ports[9000]}/api"
        lab.until("Graylog", 200, lambda: self.ask("GET", "/system/lbstatus", raw=True) == b"ALIVE")
        # As in the documentation of the input: Syslog TCP with a certificate. The rest is as the form comes.
        types = self.ask("GET", "/system/inputs/types/org.graylog2.inputs.syslog.tcp.SyslogTCPInput")
        c = {k: v["default_value"] for k, v in types["requested_configuration"].items() if v.get("default_value") not in (None, "")}
        c.update(port=6514, bind_address="0.0.0.0", tls_enable=True, tls_cert_file="/tls/server.crt", tls_key_file="/tls/server.key")
        self.defaults = {k: c.get(k) for k in ("max_message_size", "use_null_delimiter")}
        self.ask("POST", "/system/inputs", {"title": "yelloweye", "type": "org.graylog2.inputs.syslog.tcp.SyslogTCPInput", "global": True, "configuration": c})
        rule = self.ask("POST", "/system/pipelines/rule", {"title": "yelloweye", "description": "", "source": open(f"{RECEIVERS}/graylog-rule.txt").read()})
        pipe = self.ask("POST", "/system/pipelines/pipeline", {"title": "yelloweye", "description": "", "source": f'pipeline "yelloweye"\nstage 0 match either\nrule "{rule["title"]}"\nend'})
        self.ask("POST", "/system/pipelines/connections/to_stream", {"stream_id": "000000000000000000000001", "pipeline_ids": [pipe["id"]]})
        # Pipelines have to run after the message is assigned to its stream; that is Graylog's own order.
        lab.until("the input", 60, lambda: listening(self.g.ports[6514]))
        time.sleep(3)

    def ask(self, method, path, body=None, raw=False):
        h = {"Authorization": "Basic " + base64.b64encode(b"admin:lab-pass").decode(), "Content-Type": "application/json", "X-Requested-By": "lab", "Accept": "*/*"}
        try:
            b = urllib.request.urlopen(urllib.request.Request(self.base + path, method=method, headers=h, data=json.dumps(body).encode() if body is not None else None), timeout=30).read()
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"{method} {path}: {e.code} {e.read()[:500]}") if e.code < 500 else e
        return b if raw else json.loads(b or b"null")

    OWN = re.compile(r"^(gl2_.*|_id|streams|message|full_message|source|timestamp|level|facility|facility_num|application_name|process_id|message_id|msg_id|sequence_id|structured_data)$")

    def documents(self):
        s = self.all[1]
        out = json.loads(s.run("curl", "-s", "-H", "Content-Type: application/json", "http://localhost:9200/graylog_*/_search?size=10000", "-d", '{"query":{"match_all":{}}}'))
        return [h["_source"] for h in out["hits"]["hits"]]

    def lines(self):
        self.all[1].run("curl", "-s", "-XPOST", "http://localhost:9200/graylog_*/_refresh")
        out = []
        for e in self.documents():
            mine = {k: v for k, v in e.items() if not self.OWN.match(k)}
            if mine:
                if e["source"] != mine["DeviceName"] or e["timestamp"].replace(" ", "T") + "Z" != mine["TimeGenerated"]:
                    mine["wrong header"] = [e["source"], e["timestamp"]]
                out.append(mine)
        return out

    def test(self, events):
        # Graylog keeps no field that is empty. The sensor leaves those out; gen_events.py writes some.
        events = [json.dumps({k: v for k, v in json.loads(e).items() if v != ""}) for e in events]
        ok, note = ship(self.d, "syslog", {"SYSLOG_ADDRESS": f"localhost:{self.g.ports[6514]}", "TLS_CA_FILE": f"{self.d}/tls/ca.crt"}, events, self.lines, 90)
        failed = self.ask("GET", "/system/indexer/failures?limit=5&offset=0")
        return ok and not failed["total"], note + f"; {failed['total']} failures of the indexer; the input's defaults: {self.defaults}"

    def version(self):
        return self.image.rpartition(":")[2]

    def close(self):
        for c in reversed(self.all):
            c.close()
        subprocess.run(["docker", "network", "rm", self.net], capture_output=True)


class Panther:
    def __init__(self, d):
        self.d = d
        if not PANTHERLOG:
            raise RuntimeError("--pantherlog PATH: https://docs.panther.com/panther-developer-workflows/pantherlog")

    def parse(self, lines):
        open(f"{self.d}/in", "w").write("".join(x + "\n" for x in lines))
        r = subprocess.run([PANTHERLOG, "parse", "--path", f"{RECEIVERS}/panther-schema.yml", "--schemas", "Custom.Yelloweye", f"{self.d}/in"], capture_output=True, text=True)
        return [json.loads(x) for x in r.stdout.splitlines()]

    def test(self, events):
        got = self.parse(events)
        times = sum(e["p_event_time"] != e["TimeGenerated"] for e in got)
        flat = sum(not isinstance(e.get("AdditionalFields", {}), dict) for e in got)
        # Panther writes a time without the zeros at its end.
        z = lambda e: {k: re.sub(r"\.?0+Z$", "Z", v) if k in ("TimeGenerated", "ProcessCreationTime", "InitiatingProcessCreationTime") else v for k, v in e.items() if not k.startswith("p_")}
        ok, note = verdict([json.dumps(z(json.loads(e))) for e in events], [z(e) for e in got])
        e = json.loads(events[0]); del e["ActionType"]
        others = self.parse([json.dumps(e), '{"ts":1,"uid":"C1","id.orig_h":"192.0.2.1"}', '{"@timestamp":"2026-12-24T10:00:00Z","event":{"action":"ProcessCreated"}}'])
        return ok and not times and not flat and not others, note + f"; of 3 events of something else {len(others)} taken"

    def version(self):
        return re.search(r"VERSION:\s+(\S+)", subprocess.run([PANTHERLOG, "help"], capture_output=True, text=True).stdout).group(1)

    def close(self):
        pass


# What the parser uses of a "Noun" (principal, target, src), with the types of Google's list.
UDM_NOUN = {"hostname": str, "ip": [str], "port": int, "user.userid": str, "file.full_path": str, "process.pid": str, "process.command_line": str,
            "process.file.full_path": str, "process.file.sha256": str, "process.parent_process.pid": str}


class Secops:
    """The parser for Google SecOps, read the way Google's documentation of the syntax says it is read. It is as strict
    as that says the real one is: a field nobody has set may not be used in "if" or "replace", "replace" takes only
    text. What it makes is compared with the types of Google's list of UDM fields and with what each type of event
    needs. It cannot know what the documentation leaves out.
      https://docs.cloud.google.com/chronicle/docs/reference/parser-syntax
      https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list
      https://docs.cloud.google.com/chronicle/docs/unified-data-model/udm-usage"""
    UDM = {**{f"{n}.{k}": v for n in ("principal", "target", "src") for k, v in UDM_NOUN.items()},
           **{f"metadata.{k}": str for k in ("vendor_name", "product_name", "product_version", "product_event_type", "product_log_id")},
           "metadata.event_type": {"PROCESS_LAUNCH", "PROCESS_TERMINATION", "FILE_CREATION", "FILE_DELETION", "FILE_MODIFICATION", "FILE_MOVE", "FILE_READ", "NETWORK_CONNECTION", "NETWORK_DNS", "USER_LOGIN", "GENERIC_EVENT"},
           "network.ip_protocol": {"TCP", "UDP"}, "network.direction": {"INBOUND", "OUTBOUND"}, "network.application_protocol": {"DNS"}, "network.dns.questions": [{"name": str}],
           "extensions.auth.type": {"MACHINE"}, "security_result": [{"category": [{"AUTH_VIOLATION"}], "action": [{"BLOCK"}]}]}

    def __init__(self, d):
        text = open(f"{RECEIVERS}/secops-parser.conf").read()
        self.toks = re.findall(r'"[^"]*"|=>|==|!=|[{}\[\],]|[@\w.]+', re.sub(r"(?m)^\s*#.*$", "", text))
        self.i = 0
        assert self.next() == "filter"
        self.tree = self.block()
        assert self.i == len(self.toks), "something behind the end"

    # From text to a tree.
    def next(self, want=None):
        t = self.toks[self.i]; self.i += 1
        if want and t != want:
            raise RuntimeError(f"{want!r} expected, not {t!r}, at {' '.join(self.toks[max(0, self.i - 8):self.i + 3])}")
        return t

    def block(self):
        out = []
        self.next("{")
        while self.toks[self.i] != "}":
            name = self.next()
            if name == "if":
                arms = [(self.condition(), self.block())]
                while self.toks[self.i] == "else":
                    self.next()
                    if self.toks[self.i] == "if":
                        self.next(); arms.append((self.condition(), self.block()))
                    else:
                        arms.append((None, self.block()))
                out.append(("if", arms))
            else:
                out.append((name, self.options()))
        self.next("}")
        return out

    def options(self):
        out = []
        self.next("{")
        while self.toks[self.i] != "}":
            k = self.next().strip('"'); self.next("=>")
            t = self.toks[self.i]
            out.append((k, self.options() if t == "{" else self.array() if t == "[" else self.next().strip('"')))
        self.next("}")
        if len({k for k, _ in out}) != len(out):
            raise RuntimeError(f"a name twice in {out}")
        return out

    def array(self):
        out = []
        self.next("[")
        while self.toks[self.i] != "]":
            out.append(self.next().strip('"'))
            if self.toks[self.i] == ",":
                self.next()
        self.next("]")
        return out

    def condition(self):
        """Terms with "and" and "or" between them; not both in one condition, so there is no order to get wrong."""
        terms, word = [], None
        while True:
            self.next("["); name = self.next(); self.next("]")
            op = self.toks[self.i] if self.toks[self.i] in ("==", "!=", "in") else None
            if op:
                self.next()
            terms.append((name, op, (self.array() if op == "in" else self.next().strip('"')) if op else None))
            if self.toks[self.i] == "{":
                return word, terms
            w = self.next()
            if w not in ("and", "or") or word not in (None, w):
                raise RuntimeError(f"a condition with {word} and {w}")
            word = w

    # From an event to a UDM event.
    def run(self, message):
        self.v, self.out, self.time, self.errors = {"message": message}, [], None, []
        try:
            self.do(self.tree)
        except StopIteration:
            return None
        return self.out

    def get(self, name):
        if name not in self.v:
            raise RuntimeError(f"{name} is used, and nobody has set it")
        return self.v[name]

    def true(self, c):
        word, terms = c
        r = []
        for name, op, x in terms:
            v = self.get(name)
            r.append(v is True if op is None else v in x if op == "in" else (v == x) == (op == "=="))
        return any(r) if word == "or" else all(r)

    def do(self, tree):
        for name, o in tree:
            if name == "if":
                for c, body in o:
                    if c is None or self.true(c):
                        self.do(body)
                        break
                continue
            o = dict(o)
            flag = o.pop("on_error", None)
            try:
                getattr(self, "f_" + name)(o)
                if flag:
                    self.v[flag] = False
            except (ValueError, TypeError) as x:
                if not flag:
                    raise RuntimeError(f"{name} {o}: {x}")
                self.v[flag] = True
                self.errors.append(flag)

    def f_drop(self, o):
        raise StopIteration

    def f_json(self, o):
        e = json.loads(self.get(o["source"]))
        if not isinstance(e, dict):
            raise ValueError("no object")
        self.v.update(e)

    def f_date(self, o):
        if set(o["match"][1:]) - {"ISO8601", "RFC3339"}:
            raise RuntimeError("another format of time")
        self.time = datetime.datetime.fromisoformat(self.get(o["match"][0]).replace("Z", "+00:00"))

    def f_mutate(self, o):
        for how, pairs in o.items():
            for a, b in pairs:
                if how == "replace":
                    def value(m):
                        x = self.get(m[1])
                        if not isinstance(x, str):
                            raise RuntimeError(f"replace with {m[1]}, which is no text: {x!r}")
                        return x
                    self.v[a] = re.sub(r"%\{([^}]+)\}", value, b)
                elif how == "convert":
                    x = self.get(a)
                    self.v[a] = str(x) if b == "string" else {"integer": int}[b](x)
                elif how == "rename":
                    if a in self.v:
                        self.v[b] = self.v.pop(a)
                elif how == "merge":
                    if b == "event":
                        n = "event.idm.read_only_udm."
                        self.out.append({k[len(n):]: x for k, x in self.v.items() if k.startswith(n)})
                        continue
                    x = self.v[b] if b in self.v else {k[len(b) + 1:]: y for k, y in self.v.items() if k.startswith(b + ".")}
                    if a.endswith(".ip"):
                        import ipaddress
                        ipaddress.ip_address(x)
                    if x != {}:
                        self.v.setdefault(a, []).append(x)
                else:
                    raise RuntimeError(f"mutate {how}")

    def fits(self, v, t):
        if isinstance(t, list):
            return isinstance(v, list) and all(self.fits(x, t[0]) for x in v)
        if isinstance(t, dict):
            return isinstance(v, dict) and all(k in t and self.fits(x, t[k]) for k, x in v.items())
        return v in t if isinstance(t, set) else type(v) is t

    def wrong(self, u):
        """What is not right in a UDM event, by Google's tables."""
        w = [f"{k}={v!r}" for k, v in u.items() if k not in self.UDM or not self.fits(v, self.UDM[k])]
        has = lambda *p: any(u.get(x) for x in p)
        kind, machine = u.get("metadata.event_type"), has("principal.hostname", "principal.ip")
        need = {"PROCESS_LAUNCH": has("target.process.pid"), "PROCESS_TERMINATION": has("target.process.pid"), "FILE_MOVE": has("src.file.full_path") and has("target.file.full_path"),
                "NETWORK_CONNECTION": has("target.ip") and has("network.ip_protocol") and has("target.port"), "NETWORK_DNS": has("network.dns.questions") and has("network.application_protocol"),
                "USER_LOGIN": has("target.user.userid") and has("target.hostname") and has("extensions.auth.type") and not has("principal.hostname")}
        if not need.get(kind, has("target.file.full_path") if str(kind).startswith("FILE_") else True):
            w.append(f"{kind} without what it needs")
        if not machine and kind != "USER_LOGIN":
            w.append("no machine in principal")
        return w

    def test(self, events):
        base = {"TimeGenerated": "2026-12-24T10:00:00.123Z", "DeviceName": "web-01", "DeviceId": "x", "SensorBootId": "b-1", "SensorVersion": "ref-0.8.0", "ReportId": 7}
        net = {"LocalIP": "192.0.2.1", "LocalPort": 22, "RemoteIP": "203.0.113.9", "RemotePort": 50000, "Protocol": "Tcp", "InitiatingProcessId": 9}
        made = [("LogonSuccess", {"AccountName": "ann", "RemoteIP": "203.0.113.9"}, {"metadata.event_type": "USER_LOGIN", "principal.ip": ["203.0.113.9"], "target.user.userid": "ann", "target.hostname": "web-01"}),
                ("LogonSuccess", {"AccountName": "ann"}, {"metadata.event_type": "USER_LOGIN", "target.hostname": "web-01"}),
                ("LogonFailed", {"AccountName": "ann", "RemoteIP": "2001:db8::1"}, {"security_result": [{"category": ["AUTH_VIOLATION"], "action": ["BLOCK"]}]}),
                ("LogonFailed", {"RemoteIP": "203.0.113.9"}, {"metadata.event_type": "GENERIC_EVENT"}),
                ("DnsQuery", {**net, "Protocol": "Udp", "RemotePort": 53, "RemoteUrl": "example.com"}, {"metadata.event_type": "NETWORK_DNS", "network.dns.questions": [{"name": "example.com"}], "target.port": 53}),
                ("ConnectionSuccess", net, {"principal.ip": ["192.0.2.1"], "principal.port": 22, "target.ip": ["203.0.113.9"], "target.port": 50000, "network.direction": "OUTBOUND", "principal.hostname": "web-01"}),
                ("InboundConnectionAccepted", net, {"principal.ip": ["203.0.113.9"], "principal.port": 50000, "target.ip": ["192.0.2.1"], "target.port": 22, "network.direction": "INBOUND", "target.hostname": "web-01", "target.process.pid": "9"}),
                ("FileRenamed", {"FolderPath": "/b", "PreviousFolderPath": "/a", "InitiatingProcessId": 9}, {"metadata.event_type": "FILE_MOVE", "src.file.full_path": "/a", "target.file.full_path": "/b"}),
                ("SensitiveFileRead", {"FolderPath": "/etc/shadow", "InitiatingProcessId": 9}, {"metadata.event_type": "FILE_READ"}),
                ("FileCapabilitiesChanged", {"FolderPath": "/x", "InitiatingProcessId": 9}, {"metadata.event_type": "FILE_MODIFICATION"}),
                ("NotKnownYet", {}, {"metadata.event_type": "GENERIC_EVENT", "metadata.product_event_type": "NotKnownYet", "metadata.product_log_id": "b-1/7"})]
        bad, kinds = [], collections.Counter()
        for e, want in [(e, {}) for e in events] + [(json.dumps({**base, "ActionType": a, **more}), want) for a, more, want in made]:
            out = self.run(e)
            if not out or len(out) != 1 or self.time is None:
                bad.append(f"{len(out or [])} events for {e[:200]}"); continue
            u = out[0]
            kinds[u["metadata.event_type"]] += 1
            w = self.wrong(u) + [f"{k} is {u.get(k)!r}, not {v!r}" for k, v in want.items() if u.get(k) != v] + self.errors
            if w:
                bad.append(f"{json.loads(e)['ActionType']}: {w}")
        for e in ("no JSON", '{"@timestamp":"2026-12-24T10:00:00Z"}', "[1]"):
            if self.run(e) is not None:
                bad.append(f"taken: {e}")
        return not bad, f"{len(events) + len(made)} events, {len(bad)} wrong{': ' + bad[0][:600] if bad else ''}; {dict(kinds)}; not Google's parser"

    def version(self):
        return "-"

    def close(self):
        pass


TESTS = {"rsyslog": Rsyslog, "syslog-ng": SyslogNg, "logstash": Logstash, "graylog": Graylog, "panther": Panther, "secops": Secops}


def main():
    global VECTOR, PANTHERLOG
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--vector"); a.add_argument("--pantherlog"); a.add_argument("--events"); a.add_argument("--only", default=""); a.add_argument("--out"); a.add_argument("--max", type=int, default=2000)
    o = a.parse_args()
    VECTOR, PANTHERLOG = o.vector, o.pantherlog
    events, rows = lab.load(o.events, o.max), []
    # One name is not a destination of the shipper here, so what is typed wrong is said and not passed over.
    names = o.only.split(",") if o.only else list(TESTS)
    for name in names:
        d, r = tempfile.mkdtemp(prefix="yerecv."), None
        os.chmod(d, 0o755)
        version = ""
        try:
            r = TESTS[name](d)
            version = r.version()
            ok, note = r.test(events)
        except Exception as x:  # noqa: BLE001
            ok, note = False, f"{type(x).__name__}: {str(x)[:900]} {getattr(x, 'stderr', '') or ''}"
        finally:
            if r:
                r.close()
            shutil.rmtree(d, ignore_errors=True)
        print(f"{'ok  ' if ok else 'FAIL'} {name:10} {version:9} {note}", flush=True)
        rows.append(f"| {name} | {version} | {'ok' if ok else 'FAIL'} | {note.splitlines()[0]} |")
    if o.out:
        open(o.out, "w").write("| Receiver | Version | Result | What arrived |\n|---|---|---|---|\n" + "\n".join(rows) + "\n")
    return any("| FAIL |" in r for r in rows)


if __name__ == "__main__":
    sys.exit(main())
