#!/usr/bin/env python3
"""lab.py: does every event reach every destination, through an outage and a crash of the shipper?

  python3 -I lab.py --vector PATH [--vector PATH2] [--events DIR] [--only s3,kafka] [--jobs N] [--out FILE.md]

For each destination of shipping/vector: start a receiver, make the configuration with setup.sh
--print, start Vector with it, write event files the way the sensor does (line by line, a new file in
the middle), freeze the receiver for some seconds, have it refuse the credentials for some, kill Vector with SIGKILL and start it
again, and read back what the receiver has. Every line has to be there, unchanged; lines that are
there twice are counted (delivery is "at least once"). Then once more with a wrong secret: nothing
may arrive, and Vector has to say so.

  --poison        events the destination will never take: passed over in the end, and nothing with them
  --backlog MB    for the buckets: so many megabytes of event files waiting, of three days, one an hour. They
                  go out within the memory the unit allows, and what comes afterwards in large objects. gcs
                  needs no docker

Receivers are the real programs in containers where there is one that may be used freely (S3: the
Versity gateway, Azurite, Kafka, Elasticsearch, OpenSearch, Loki) and otherwise a
stand-in of this file that checks what the vendor's documentation says a request looks like (Google
Cloud Storage, Splunk HEC, LogScale, Datadog, Google SecOps, the Logs Ingestion API, any HTTP collector, syslog over TLS).

Without --events: what sentinel/tools/gen_events.py makes. With it: a directory with event files, for
example in the format "ecs". Needs docker (DOCKER_HOST) and openssl; no root.
"""
import argparse, base64, collections, concurrent.futures as cf, datetime, email.utils, glob, gzip, hashlib, hmac, http.server, json, os, re, shutil, signal, socket, ssl, subprocess, sys, tempfile, threading, time, urllib.error, urllib.parse, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(os.path.dirname(HERE))
AZ_KEY = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw=="   # Azurite's published development key


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_get(url, data=None, headers=None, timeout=20):
    with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=headers or {}), timeout=timeout) as r:
        return r.read()


def until(what, seconds, f):
    end = time.time() + seconds
    while time.time() < end:
        try:
            r = f()
            if r:
                return r
        except (OSError, ValueError, KeyError, urllib.error.URLError, subprocess.CalledProcessError):
            pass
        time.sleep(0.5)
    raise RuntimeError(f"{what} did not happen within {seconds} s")


class Docker:
    """A container that is gone when the test is over, whatever happens."""
    def __init__(self, image, *args, ports=(), env=(), mounts=(), run=()):
        self.ports = {p: free_port() for p in ports}
        args = [a.format(**{f"p{k}": v for k, v in self.ports.items()}) for a in args]
        self.name = f"yeship-{os.getpid()}-{free_port()}"
        cmd = ["docker", "run", "-d", "--rm", "--name", self.name]
        for p, h in self.ports.items():
            cmd += ["-p", f"127.0.0.1:{h}:{p}"]
        for e in env:
            cmd += ["-e", e.format(**{f"p{k}": v for k, v in self.ports.items()})]
        for m in mounts:
            cmd += ["-v", m]
        subprocess.run([*cmd, *run, image, *args], check=True, capture_output=True, text=True)

    def outage(self, on):
        # On a busy machine a container with many threads does not always freeze at the first try.
        for i in range(5):
            r = subprocess.run(["docker", "pause" if on else "unpause", self.name], capture_output=True, text=True)
            if not r.returncode:
                return
            time.sleep(1)
        raise RuntimeError(r.stderr.strip())

    def run(self, *cmd):
        return subprocess.run(["docker", "exec", self.name, *cmd], check=True, capture_output=True).stdout.decode()

    def close(self):
        subprocess.run(["docker", "rm", "-f", self.name], capture_output=True)


class Mock:
    """An HTTP server that hands every request to a function: (path, headers, body) -> status."""
    def __init__(self, take, port=0, host="127.0.0.1"):
        me = self
        self.down, self.seen = 0, collections.Counter()

        class H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def answer(self):
                b = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                if self.headers.get("Transfer-Encoding") == "chunked":
                    b = b""
                    while (n := int(self.rfile.readline(), 16)):
                        b += self.rfile.read(n); self.rfile.readline()
                    self.rfile.readline()
                if self.headers.get("Content-Encoding") == "gzip":
                    b = gzip.decompress(b)
                with me.lock:
                    r = me.down if me.down else take(self.command, self.path, self.headers, b)
                    code, out, more = (*r, {})[:3] if isinstance(r, tuple) else (r, b"{}", {})
                    me.seen[code] += 1
                self.send_response(code); self.send_header("Content-Length", str(len(out))); self.send_header("Content-Type", "application/json")
                for k, v in more.items():
                    self.send_header(k, v)
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(out)
            do_GET = do_POST = do_PUT = do_HEAD = answer

            def log_message(self, *a):
                pass
        self.lock = threading.Lock()
        self.srv = http.server.ThreadingHTTPServer((host, port), H)
        self.srv.handle_error = lambda *a: None         # a shipper that is killed leaves its connections open
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def outage(self, on):
        self.down = 503 if on else 0

    def refuse(self, on):
        self.down = 403 if on else 0

    def close(self):
        self.srv.shutdown(); self.srv.server_close()


# --- the destinations: each a class with settings (for setup.sh), secrets that are wrong, lines() -----

class Base:
    parsed = False          # True: what comes back is an event as fields, not the line
    wrong = {}              # settings that must keep everything out
    quiet = False           # True: with a wrong secret there is nothing in Vector's log to look for
    extra = ()

    def close(self):
        self.r.close()

    def outage(self, on):
        self.r.outage(on)

    def refuse(self, on):
        """The destination no longer takes the credentials for a while, as when a token has run out."""
        if hasattr(getattr(self, "r", None), "refuse"):
            self.r.refuse(on)
            return True


class S3(Base):
    """Versity's S3 gateway on a directory: checks the SigV4 signature of each request."""
    def __init__(self, d):
        self.dir = f"{d}/s3"; os.makedirs(f"{self.dir}/yelab-logs"); os.chmod(self.dir, 0o777); os.chmod(f"{self.dir}/yelab-logs", 0o777)
        self.r = Docker("versity/versitygw:latest", "--port", ":7070", "--access", "labkey", "--secret", "lab+secret/1=", "posix", "/data", ports=(7070,), mounts=(f"{self.dir}:/data",))
        self.set = {"S3_BUCKET": "yelab-logs", "S3_ENDPOINT": f"http://127.0.0.1:{self.r.ports[7070]}", "AWS_ACCESS_KEY_ID": "labkey", "AWS_SECRET_ACCESS_KEY": "lab+secret/1=", "S3_BATCH_SECONDS": "2"}
        self.wrong = {"AWS_SECRET_ACCESS_KEY": "not-it"}
        until("the gateway", 60, lambda: self.up())

    def up(self):
        try:
            http_get(self.set["S3_ENDPOINT"])
        except urllib.error.HTTPError:
            return True

    def objects(self):
        for p in glob.glob(f"{self.dir}/yelab-logs/yelloweye/**/*.gz", recursive=True):
            yield os.path.relpath(p, f"{self.dir}/yelab-logs"), open(p, "rb").read()

    def lines(self):
        for name, b in self.objects():
            m = re.fullmatch(r"yelloweye/dt=(\d{4}-\d\d-\d\d)/hour=(\d\d)/([\w.-]+)-\d{8}T\d{6}Z-[0-9a-f-]{36}\.(json|log)\.gz", name)
            if not m:
                raise RuntimeError(f"an object with an unexpected name: {name}")
            for l in rows(gzip.decompress(b)):
                e = json.loads(l)
                t, h = e.get("TimeGenerated") or e["@timestamp"], e.get("DeviceName") or e["host"]["name"]
                if (t[:10], t[11:13], h) != m.groups()[:3]:
                    raise RuntimeError(f"an event of {t} {h} is in {name}")
                yield l


class AzureBlob(S3):
    """Azurite, Microsoft's emulator: checks the Shared Key signature."""
    def __init__(self, d):
        self.r = Docker("mcr.microsoft.com/azure-storage/azurite:latest", "azurite-blob", "--blobHost", "0.0.0.0", "--skipApiVersionCheck", ports=(10000,))
        self.base = f"http://127.0.0.1:{self.r.ports[10000]}/devstoreaccount1"
        self.set = {"AZURE_CONTAINER": "yelab-logs", "AZURE_BATCH_SECONDS": "2",
                    "AZURE_CONNECTION_STRING": f"DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey={AZ_KEY};BlobEndpoint={self.base};"}
        self.wrong = {"AZURE_CONNECTION_STRING": self.set["AZURE_CONNECTION_STRING"].replace("Eby8", "Xby8")}
        until("Azurite", 60, lambda: self.req("PUT", "/yelab-logs", "restype=container") is not None)

    def req(self, method, path, query=""):
        date, ver = email.utils.formatdate(usegmt=True), "2021-12-02"
        q = "".join(f"\n{k}:{urllib.parse.unquote(v)}" for k, v in sorted(x.split("=", 1) for x in query.split("&") if x))
        res = "/devstoreaccount1/devstoreaccount1" + urllib.parse.quote(path)
        text = f"{method}\n\n\n\n\n\n\n\n\n\n\n\nx-ms-date:{date}\nx-ms-version:{ver}\n{res}{q}"
        sig = base64.b64encode(hmac.new(base64.b64decode(AZ_KEY), text.encode(), hashlib.sha256).digest()).decode()
        r = urllib.request.Request(self.base + urllib.parse.quote(path) + ("?" + query if query else ""), method=method, headers={"x-ms-date": date, "x-ms-version": ver, "Authorization": f"SharedKey devstoreaccount1:{sig}"})
        return urllib.request.urlopen(r, timeout=20).read()

    def objects(self):
        mark = ""
        while True:
            x = self.req("GET", "/yelab-logs", "comp=list&restype=container" + (f"&marker={mark}" if mark else "")).decode()
            for n in re.findall(r"<Name>([^<]+)</Name>", x):
                yield n, self.req("GET", "/yelab-logs/" + n)
            m = re.search(r"<NextMarker>([^<]+)</NextMarker>", x)
            if not m:
                return
            mark = m.group(1)


class GCS(S3):
    """Cloud Storage's XML interface as Vector uses it: HEAD of the bucket, one PUT for an object, a bearer token."""
    # fake-gcs-server knows the JSON interface only.
    def __init__(self, d):
        self.got = []
        self.r = Mock(self.take)
        self.set = {"GCS_BUCKET": "yelab-logs", "GCS_ENDPOINT": f"http://127.0.0.1:{self.r.port}", "GCS_BATCH_SECONDS": "2", "GCP_CREDENTIALS_FILE": service_account(d, self.r.port)}

    def take(self, method, path, headers, body):
        if path == "/token":
            return 200, json.dumps({"access_token": "ya29.lab", "token_type": "Bearer", "expires_in": 3600}).encode()
        if headers.get("Authorization") != "Bearer ya29.lab":
            return 401
        if not path.startswith("/yelab-logs"):
            return 404
        if method == "PUT":
            self.got.append((urllib.parse.unquote(path).removeprefix("/yelab-logs/"), gzip.compress(body) if headers.get("Content-Encoding") == "gzip" else body))
        return 200

    def objects(self):
        return list(self.got)


def service_account(d, port):
    """The key file of a service account that does not exist, with a token address on this host."""
    k = subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"], capture_output=True, text=True, check=True).stdout
    open(f"{d}/gcp.json", "w").write(json.dumps({"type": "service_account", "project_id": "yelab", "private_key_id": "1", "private_key": k, "client_email": "yelab@yelab.iam.gserviceaccount.com", "client_id": "1",
                                                 "token_uri": f"http://127.0.0.1:{port}/token", "auth_uri": f"http://127.0.0.1:{port}/auth",
                                                 "auth_provider_x509_cert_url": f"http://127.0.0.1:{port}/certs", "client_x509_cert_url": f"http://127.0.0.1:{port}/certs/1"}))
    return f"{d}/gcp.json"


class Kafka(Base):
    """Apache Kafka in KRaft mode, one broker, with a SASL/PLAIN listener."""
    def __init__(self, d):
        self.port = free_port()
        jaas = 'org.apache.kafka.common.security.plain.PlainLoginModule required username="ship" password="lab-pass" user_ship="lab-pass";'
        env = ["KAFKA_NODE_ID=1", "KAFKA_PROCESS_ROLES=broker,controller", "KAFKA_LISTENERS=IN://:9092,CONTROLLER://:9093,OUT://:9094", f"KAFKA_ADVERTISED_LISTENERS=IN://localhost:9092,OUT://127.0.0.1:{self.port}",
               "KAFKA_LISTENER_SECURITY_PROTOCOL_MAP=IN:PLAINTEXT,CONTROLLER:PLAINTEXT,OUT:SASL_PLAINTEXT", "KAFKA_INTER_BROKER_LISTENER_NAME=IN", "KAFKA_CONTROLLER_LISTENER_NAMES=CONTROLLER", "KAFKA_CONTROLLER_QUORUM_VOTERS=1@localhost:9093",
               "KAFKA_OFFSETS_TOPIC_REPLICATION_FACTOR=1", "KAFKA_TRANSACTION_STATE_LOG_REPLICATION_FACTOR=1", "KAFKA_TRANSACTION_STATE_LOG_MIN_ISR=1", "KAFKA_SASL_ENABLED_MECHANISMS=PLAIN",
               f"KAFKA_LISTENER_NAME_OUT_PLAIN_SASL_JAAS_CONFIG={jaas}", "KAFKA_HEAP_OPTS=-Xmx384m"]
        self.r = Docker("apache/kafka:latest", env=[e.replace("{", "{{").replace("}", "}}") for e in env], run=("-p", f"127.0.0.1:{self.port}:9094"))
        self.set = {"KAFKA_BROKERS": f"127.0.0.1:{self.port}", "KAFKA_SASL_MECHANISM": "PLAIN", "KAFKA_USER": "ship", "KAFKA_PASSWORD": "lab-pass"}
        self.wrong = {"KAFKA_PASSWORD": "not-it"}
        until("Kafka", 90, lambda: self.r.run("/opt/kafka/bin/kafka-topics.sh", "--bootstrap-server", "localhost:9092", "--create", "--if-not-exists", "--topic", "yelloweye", "--partitions", "3"))

    def lines(self):
        # The time is for the reader to be let in as well as to read: on a busy machine that is longer than it sounds.
        for l in rows(self.r.run("/opt/kafka/bin/kafka-console-consumer.sh", "--bootstrap-server", "localhost:9092", "--topic", "yelloweye", "--from-beginning", "--timeout-ms", "20000", "--formatter-property", "print.key=true").encode()):
            key, _, line = l.partition("\t")
            e = json.loads(line)
            if key != (e.get("DeviceName") or e["host"]["name"]):
                raise RuntimeError(f"a record with the key {key}")
            yield line


class Elastic(Base):
    """Elasticsearch with security on: an account of its own and the kit's index template."""
    parsed = True
    image, env, user, password, template = "docker.elastic.co/elasticsearch/elasticsearch:9.2.3", ("discovery.type=single-node", "xpack.security.http.ssl.enabled=false", "ELASTIC_PASSWORD=lab-pass", "ES_JAVA_OPTS=-Xms768m -Xmx768m", "xpack.ml.enabled=false", "cluster.routing.allocation.disk.threshold_enabled=false"), "elastic", "lab-pass", "elastic-index-template.json"
    index, name = "logs-yelloweye-default", "yelloweye"

    def __init__(self, d):
        self.r = Docker(self.image, ports=(9200,), env=self.env)
        self.base = f"http://127.0.0.1:{self.r.ports[9200]}"
        self.h = {"Authorization": "Basic " + base64.b64encode(f"{self.user}:{self.password}".encode()).decode(), "Content-Type": "application/json"}
        until(self.image, 150, lambda: json.loads(http_get(self.base + "/_cluster/health", headers=self.h))["status"] in ("green", "yellow"))
        self.put(f"/_index_template/{self.name}", open(f"{KIT}/shipping/consumers/{self.template}").read())
        self.settings()

    def settings(self):
        self.set = {"ELASTIC_URL": self.base, "ELASTIC_USER": self.user, "ELASTIC_PASSWORD": self.password}
        self.wrong = {"ELASTIC_PASSWORD": "not-it"}

    def put(self, path, body):
        r = urllib.request.Request(self.base + path, data=body.encode(), method="PUT", headers=self.h)
        return urllib.request.urlopen(r, timeout=30).read()

    def lines(self):
        http_get(f"{self.base}/{self.index}/_refresh", b"", self.h)
        after = None
        while True:
            q = {"size": 5000, "query": {"match_all": {}}, "sort": [{"@timestamp": "asc"}, {"_doc": "asc"}]}
            x = json.loads(http_get(f"{self.base}/{self.index}/_search?scroll=1m" if not after else f"{self.base}/_search/scroll", json.dumps(q if not after else {"scroll": "1m", "scroll_id": after}).encode(), self.h))
            after = x["_scroll_id"]
            if not x["hits"]["hits"]:
                return
            for h in x["hits"]["hits"]:
                s = h["_source"]
                s.pop("data_stream", None)
                if "TimeGenerated" in s:
                    s.pop("@timestamp", None)
                yield json.dumps(s)


class ElasticTrial(Elastic):
    """The same with a trial licence, which has the features of the Enterprise one."""
    env = (*Elastic.env, "xpack.license.self_generated.type=trial")


class OpenSearch(Elastic):
    """OpenSearch with its security plugin and TLS off (the plugin needs a certificate), the kit's index template."""
    image, env, user, password, template = "opensearchproject/opensearch:latest", ("discovery.type=single-node", "DISABLE_SECURITY_PLUGIN=true", "DISABLE_INSTALL_DEMO_CONFIG=true", "cluster.routing.allocation.disk.threshold_enabled=false", "OPENSEARCH_JAVA_OPTS=-Xms768m -Xmx768m"), "x", "x", "opensearch-index-template.json"
    index = "yelloweye-*"

    def settings(self):
        self.set = {"OPENSEARCH_URL": self.base}


class Loki(Base):
    # It refuses what is an hour behind the newest of its stream. So the events are those of half a day that waited:
    # with a recording of a few minutes nobody noticed that the rest never arrived.
    hours = 12

    def __init__(self, d):
        self.r = Docker("grafana/loki:latest", ports=(3100,))
        self.base = f"http://127.0.0.1:{self.r.ports[3100]}"
        self.set = {"LOKI_URL": self.base}
        until("Loki", 90, lambda: b"ready" in http_get(self.base + "/ready"))

    def lines(self):
        # A search does not look into Loki's memory for what is older than about two and a half hours,
        # and a recording is soon older than that.
        urllib.request.urlopen(urllib.request.Request(self.base + "/flush", b"", method="POST"), timeout=30).close()
        time.sleep(3)
        seen, start = set(), 0
        for l in json.loads(http_get(self.base + "/loki/api/v1/label/action/values?since=720h"))["data"]:
            start = 0
            while True:
                q = urllib.parse.urlencode({"query": '{job="yelloweye",action="%s"}' % l, "limit": 5000, "direction": "forward", "start": start or int((time.time() - 29 * 86400) * 1e9), "end": int((time.time() + 86400) * 1e9)})
                got = [(int(t), v, s["stream"]["host"]) for s in json.loads(http_get(f"{self.base}/loki/api/v1/query_range?{q}"))["data"]["result"] for t, v in s["values"]]
                new = [g for g in got if g not in seen]
                for g in new:
                    seen.add(g)
                    yield g[1]
                if not new or len(got) < 5000:
                    break
                start = max(g[0] for g in got)


class Hec(Base):
    """The HTTP Event Collector: token, concatenated objects with event, time, host, source and sourcetype."""
    sourcetype = "yelloweye:json"

    def __init__(self, d):
        self.got = []
        self.r = Mock(self.take)
        self.settings()

    def settings(self):
        self.set = {"SPLUNK_HEC_URL": f"http://127.0.0.1:{self.r.port}", "SPLUNK_HEC_TOKEN": "0a1b2c3d-lab", "SPLUNK_INDEX": "linux"}
        self.wrong = {"SPLUNK_HEC_TOKEN": "not-it"}

    def take(self, method, path, headers, body):
        path = path.split("?")[0]
        if path == "/services/collector/health/1.0" or path == "/services/collector/health":
            return 200
        if method != "POST" or path not in ("/services/collector/event", "/services/collector/event/1.0", "/services/collector"):
            return 404
        if headers.get("Authorization") != "Splunk 0a1b2c3d-lab":
            return 403, b'{"text":"Invalid token","code":4}'
        d, i, t = json.JSONDecoder(), 0, body.decode()
        while i < len(t):
            o, i = d.raw_decode(t, i)
            while i < len(t) and t[i].isspace():
                i += 1
            e = json.loads(o["event"])
            ts = e.get("TimeGenerated") or e["@timestamp"]
            want = email.utils.datetime.datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
            if abs(o["time"] - want) > 0.0011 or o["host"] != (e.get("DeviceName") or e["host"]["name"]) or o["sourcetype"] != self.sourcetype or o["source"] != "yelloweye":
                return 400
            self.got.append(o["event"])
        return 200, b'{"text":"Success","code":0}'

    def lines(self):
        return list(self.got)


class ElasticWriter(Hec):
    """Elasticsearch as an account sees it that may write into the stream and nothing else: a 403 for the rest."""
    parsed = True

    def settings(self):
        self.asked = set()
        self.set = {"ELASTIC_URL": f"http://127.0.0.1:{self.r.port}", "ELASTIC_API_KEY": "lab-key"}
        self.wrong = {"ELASTIC_API_KEY": "not-it"}

    def take(self, method, path, headers, body):
        if headers.get("Authorization") != "ApiKey lab-key":
            return 401
        if path.split("?")[0] != "/_bulk":
            self.asked.add(path)
            return 403, b'{"error":{"type":"security_exception","reason":"action [cluster:monitor/main] is unauthorized"},"status":403}'
        l = [json.loads(x) for x in rows(body)]
        if any(list(a) != ["create"] or a["create"].get("_index") != "logs-yelloweye-default" or "_type" in a["create"] for a in l[::2]):
            return 400
        for e in l[1::2]:
            e.pop("data_stream", None)
            if "TimeGenerated" in e:
                e.pop("@timestamp", None)
            self.got.append(json.dumps(e))
        return 200, json.dumps({"took": 1, "errors": False, "items": [{"create": {"_index": "x", "status": 201}}] * (len(l) // 2)}).encode()

    def lines(self):
        if self.asked:
            raise RuntimeError(f"it asked for more than it may: {self.asked}")
        return super().lines()


class LogScale(Hec):
    sourcetype = "json"

    def settings(self):
        self.set = {"LOGSCALE_URL": f"http://127.0.0.1:{self.r.port}", "LOGSCALE_TOKEN": "0a1b2c3d-lab"}
        self.wrong = {"LOGSCALE_TOKEN": "not-it"}


class Datadog(Hec):
    parsed = True

    def settings(self):
        self.set = {"DATADOG_ENDPOINT": f"http://127.0.0.1:{self.r.port}", "DATADOG_API_KEY": "0a1b2c3d-lab"}
        self.wrong = {"DATADOG_API_KEY": "not-it"}

    def take(self, method, path, headers, body):
        if headers.get("DD-API-KEY") != "0a1b2c3d-lab":
            return 403
        if path != "/api/v2/logs":
            return 200
        for o in json.loads(body):
            e = o.get("message", o)
            if o.get("ddsource") != "yelloweye" or not o.get("hostname") or not o.get("timestamp"):
                return 400
            e = {k: v for k, v in e.items() if k not in ("ddsource", "service", "hostname", "timestamp", "ddtags", "status")} if isinstance(e, dict) else json.loads(e)
            self.got.append(json.dumps(e))
        return 202


class SecOps(Hec):
    """The unstructured ingestion interface: entries with log_text and ts_rfc3339, a bearer token from the service account."""
    def __init__(self, d):
        self.d, self.got = d, []
        self.r = Mock(self.take)
        self.set = {"SECOPS_ENDPOINT": f"http://127.0.0.1:{self.r.port}", "SECOPS_CUSTOMER_ID": "0f3c9a1e-5b7d-4e2a-8c6b-1d0e9f8a7b6c", "SECOPS_LOG_TYPE": "YELLOWEYE_CUSTOM", "GCP_CREDENTIALS_FILE": service_account(d, self.r.port)}

    def take(self, method, path, headers, body):
        if path == "/token":
            return 200, json.dumps({"access_token": "ya29.lab", "token_type": "Bearer", "expires_in": 3600}).encode()
        if headers.get("Authorization") != "Bearer ya29.lab":
            return 401
        if path != "/v2/unstructuredlogentries:batchCreate":
            return 200
        o = json.loads(body)
        if o["log_type"] != "YELLOWEYE_CUSTOM" or o["customer_id"] != self.set["SECOPS_CUSTOMER_ID"]:
            return 400
        for e in o["entries"]:
            x = json.loads(e["log_text"])
            if e["ts_rfc3339"][:19] != (x.get("TimeGenerated") or x["@timestamp"])[:19]:
                return 400
            self.got.append(e["log_text"])
        return 200


class Http(Hec):
    def settings(self):
        # With a % in the address and in the secret, as a signature has them: Vector must not take it for a date.
        self.set = {"HTTP_URL": f"http://127.0.0.1:{self.r.port}/in/yelloweye?sig=%2Fa%Yb%3D", "HTTP_AUTH_HEADER": "X-Lab-Key", "HTTP_AUTH_VALUE": "0a1b%Y2c3d-lab"}
        self.wrong = {"HTTP_AUTH_VALUE": "not-it"}

    def take(self, method, path, headers, body):
        if headers.get("X-Lab-Key") != "0a1b%Y2c3d-lab":
            return 403
        if path != "/in/yelloweye?sig=%2Fa%Yb%3D":
            return 404
        self.got += rows(body)
        return 200


class HttpProxy(Http):
    """The same through a web proxy: the collector's name does not exist, so nothing gets there without it."""
    def settings(self):
        super().settings()
        self.set |= {"HTTP_URL": "http://collector.invalid/in/yelloweye?sig=%2Fa%Yb%3D", "HTTPS_PROXY": f"http://127.0.0.1:{self.r.port}"}

    def take(self, method, path, headers, body):
        return super().take(method, path.removeprefix("http://collector.invalid"), headers, body) if path.startswith("http://collector.invalid/") else 400


class HttpLimit(Http):
    """A collector with a limit for a request, as Panther and Sumo Logic have one. HTTP_BATCH_BYTES has to keep every
    request below it from the beginning, also when much is waiting: one that is larger fails the test, although
    run.sh would get over a 413."""
    limit = 100000

    def settings(self):
        super().settings()
        self.set |= {"HTTP_BATCH_BYTES": str(self.limit)}

    def take(self, method, path, headers, body):
        if len(body) > self.limit:
            self.got.append(json.dumps({"larger than the limit": len(body)}))
            return 413
        return super().take(method, path, headers, body)


class Syslog(Base):
    """A TLS listener with a certificate of a private authority. RFC 5424, one message in a line."""
    lossy = True            # TCP has no answer per message
    header, same = r"<134>1 (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z) (\S+) yelloweye - - - (\{.*)", True      # same: with the event's own time and host

    def __init__(self, d):
        self.d, self.got, self.down, self.conns = d, [], False, []
        self.port = free_port()
        run = lambda *a: subprocess.run(["openssl", *a], check=True, capture_output=True, cwd=d)
        run("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=lab authority", "-keyout", "ca.key", "-out", "ca.crt", "-addext", "basicConstraints=critical,CA:TRUE")
        run("req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=localhost", "-keyout", "srv.key", "-out", "srv.csr")
        open(f"{d}/ext", "w").write("subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n")
        run("x509", "-req", "-in", "srv.csr", "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial", "-days", "2", "-extfile", "ext", "-out", "srv.crt")
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); self.ctx.load_cert_chain(f"{d}/srv.crt", f"{d}/srv.key")
        self.set = {"SYSLOG_ADDRESS": f"localhost:{self.port}", "TLS_CA_FILE": f"{d}/ca.crt"}
        self.wrong = {"TLS_CA_FILE": "/etc/ssl/certs/ca-certificates.crt"}
        self.open()

    def open(self):
        self.s = socket.create_server(("127.0.0.1", self.port))
        threading.Thread(target=self.accept, args=(self.s,), daemon=True).start()

    def accept(self, s):
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=self.read, args=(c,), daemon=True).start()

    def read(self, c):
        try:
            c = self.ctx.wrap_socket(c, server_side=True)
            self.conns.append(c)
            buf = b""
            while (b := c.recv(65536)):
                *full, buf = (buf + b).split(b"\n")
                for l in full:
                    m = re.fullmatch(self.header, l.decode())
                    e = json.loads(m.group(3))
                    if self.same and (m.group(1), m.group(2)) != (e.get("TimeGenerated") or e["@timestamp"], e.get("DeviceName") or e["host"]["name"]):
                        raise ValueError("header")
                    self.got.append(m.group(3))
        except (OSError, AttributeError, ValueError):
            pass

    def outage(self, on):
        if on:
            self.s.shutdown(socket.SHUT_RDWR); self.s.close()
            for c in self.conns:
                try:
                    c.shutdown(socket.SHUT_RDWR); c.close()
                except OSError:
                    pass
            self.conns = []
        else:
            self.open()

    def lines(self):
        return list(self.got)

    def close(self):
        try:
            self.s.close()
        except OSError:
            pass


class File(Base):
    def __init__(self, d):
        self.dir = f"{d}/share"; os.makedirs(self.dir)
        self.set = {"FILE_DIR": self.dir}

    def outage(self, on):
        pass

    def close(self):
        pass

    def lines(self):
        for p in glob.glob(f"{self.dir}/dt=*/hour=*/*.json"):
            yield from rows(open(p, "rb").read())


class Sentinel(Hec):
    """The Logs Ingestion API and, at 169.254.169.254, the instance metadata service with a managed identity."""
    parsed, netns = True, True

    def __init__(self, d):
        self.got = []
        self.r = Mock(self.take)
        self.imds = Mock(self.identity, 80, "169.254.169.254")
        self.set = {"SENTINEL_ENDPOINT": f"http://127.0.0.1:{self.r.port}", "SENTINEL_DCR_ID": "dcr-0f3c9a1e5b7d4e2a8c6b1d0e9f8a7b6c"}

    def identity(self, method, path, headers, body):
        if not path.startswith("/metadata/identity/oauth2/token?") or headers.get("Metadata") != "true" or "monitor.azure.com" not in path:
            return 400
        return 200, json.dumps({"access_token": "ey.lab", "expires_in": "3599", "expires_on": str(int(time.time()) + 3599), "resource": "https://monitor.azure.com/", "token_type": "Bearer"}).encode()

    def take(self, method, path, headers, body):
        if headers.get("Authorization") != "Bearer ey.lab":
            return 401
        if path.split("?")[0] != "/dataCollectionRules/dcr-0f3c9a1e5b7d4e2a8c6b1d0e9f8a7b6c/streams/Custom-Json-LinuxSensorEvents":
            return 404
        for o in json.loads(body):
            if not re.match(r"\d{4}-\d\d-\d\dT", o["TimeGenerated"]):
                return 400
            self.got.append(json.dumps(o))
        return 204, b""

    def close(self):
        self.r.close(); self.imds.close()


class S3Role(S3):
    """S3 with the role of an EC2 instance: keys from the instance metadata service, version 2."""
    netns = True

    def __init__(self, d):
        self.got = []
        self.r = Mock(self.put)
        self.imds = Mock(self.identity, 80, "169.254.169.254")
        self.set = {"S3_BUCKET": "yelab-logs", "S3_ENDPOINT": f"http://127.0.0.1:{self.r.port}", "S3_BATCH_SECONDS": "2"}

    def identity(self, method, path, headers, body):
        if path == "/latest/api/token":
            return (200, b"lab-token", {"X-Aws-Ec2-Metadata-Token-Ttl-Seconds": "21600"}) if method == "PUT" else 405
        if headers.get("X-aws-ec2-metadata-token") != "lab-token":
            return 401
        role = "/latest/meta-data/iam/security-credentials/"
        if path.rstrip("/") == role.rstrip("/"):
            return 200, b"yelab-role"
        if path == role + "yelab-role":
            return 200, json.dumps({"Code": "Success", "Type": "AWS-HMAC", "AccessKeyId": "ASIALAB", "SecretAccessKey": "x", "Token": "session-lab", "Expiration": "2099-01-01T00:00:00Z", "LastUpdated": "2026-01-01T00:00:00Z"}).encode()
        return 404

    def put(self, method, path, headers, body):
        if "Credential=ASIALAB/" not in (headers.get("Authorization") or "") or headers.get("X-Amz-Security-Token") != "session-lab":
            return 403
        if method == "PUT":
            if "aws-chunked" in (headers.get("Content-Encoding") or ""):
                body = b"".join(self.chunks(body))
            body = body if body[:2] == b"\x1f\x8b" else gzip.compress(body)       # Mock has undone the Content-Encoding
            self.got.append((urllib.parse.unquote(path.split("?")[0]).removeprefix("/yelab-logs/"), body))
        return 200, b""

    @staticmethod
    def chunks(b):
        while b:
            n, _, b = b.partition(b"\r\n")
            n = int(n.split(b";")[0], 16)
            if not n:
                return
            yield b[:n]
            b = b[n + 2:]

    def objects(self):
        return list(self.got)

    def close(self):
        self.r.close(); self.imds.close()


class S3RoleProxy(S3Role):
    """The same behind a web proxy. The name of the bucket's host does not exist, so nothing gets there without
    the proxy, and the proxy does not know the metadata service, so nothing works if that is asked through it."""
    def __init__(self, d):
        super().__init__(d)
        self.set |= {"S3_ENDPOINT": "http://s3.invalid", "HTTPS_PROXY": f"http://127.0.0.1:{self.r.port}"}

    def put(self, method, path, headers, body):
        return super().put(method, path.removeprefix("http://s3.invalid"), headers, body) if path.startswith("http://s3.invalid/") else 502


TESTS = {"s3": S3, "s3 (role)": S3Role, "s3 (role behind a proxy)": S3RoleProxy, "azure-blob": AzureBlob, "gcs": GCS, "kafka": Kafka, "splunk": Hec, "logscale": LogScale, "elastic": Elastic, "elastic (may only write)": ElasticWriter, "elastic (trial licence)": ElasticTrial, "opensearch": OpenSearch, "loki": Loki, "datadog": Datadog,
         "sentinel": Sentinel, "secops": SecOps, "http": Http, "http (proxy)": HttpProxy, "http (limit)": HttpLimit, "syslog": Syslog, "file": File}
WHAT = {"s3": "Versity S3 gateway", "s3 (role)": "stand-in for S3 and the metadata service", "s3 (role behind a proxy)": "the same behind a web proxy", "azure-blob": "Azurite", "kafka": "Apache Kafka", "elastic": "Elasticsearch", "elastic (trial licence)": "Elasticsearch with the paid features", "opensearch": "OpenSearch", "loki": "Grafana Loki", "file": "a directory", "syslog": "stand-in (TLS)"}


BARE = False            # --bare: Vector by itself, to see what run.sh is for


class Shipper:
    def __init__(self, vector, name, settings, d):
        self.d, self.vector = d, vector
        os.makedirs(f"{d}/logs"); os.makedirs(f"{d}/secrets"); os.makedirs(f"{d}/state")
        args = [x for k, v in settings.items() for x in ("--set", f"{k}={v}")]
        r = subprocess.run([f"{KIT}/shipping/setup.sh", "--print", name, *args], capture_output=True, text=True)
        if r.returncode:
            raise RuntimeError(r.stderr)
        c = re.sub(r"/etc/yelloweye/ship/[a-z0-9-]+\.secrets", f"{d}/secrets", r.stdout).replace("/var/log/yelloweye/", f"{d}/logs/")
        c = re.sub(r"(?m)^data_dir: .*", f"data_dir: {d}/state", c)
        c = c.replace("glob_minimum_cooldown_ms: 15000", "glob_minimum_cooldown_ms: 5000")      # so that it takes less time
        c = c.replace(", max_events: 500}", "}")      # as setup.sh installs it: that is for a Vector without run.sh
        head = open(f"{KIT}/shipping/vector/{name}.yaml").read()
        for kind, k in re.findall(r"(?m)^#: (secret|file)  *([A-Z_0-9]+)", head):
            if k in settings:
                open(f"{d}/secrets/{k}", "w").write(open(settings[k]).read() if kind == "file" else (settings[k].replace("%", "{{ percent }}") if k == "HTTP_AUTH_VALUE" else settings[k]) + "\n")
        open(f"{d}/c.yaml", "w").write(c)
        self.log = open(f"{d}/vector.log", "a")
        self.p, self.on, self.starts = None, False, 0

    def start(self):
        """What yelloweye-ship@.service does: run.sh, and again when it ends (after 1 s here, 10 s there)."""
        env = {k: v for k, v in os.environ.items() if not k.lower().endswith("_proxy") and not k.startswith(("AWS_", "VECTOR_", "GOOGLE_"))}
        env.update(YELLOWEYE_VECTOR=self.vector, YELLOWEYE_SHIP_CONF=f"{self.d}/c.yaml", YELLOWEYE_SHIP_STATE=f"{self.d}/state", YELLOWEYE_SHIP_PATIENCE=str(self.patience), YELLOWEYE_SHIP_STILL="6", YELLOWEYE_SHIP_PAUSE="1", YELLOWEYE_SHIP_SAVE="0", YELLOWEYE_SHIP_LOOK="5")
        self.on, self.p = True, None

        def loop():
            while self.on:
                self.starts += 1
                self.p = subprocess.Popen([self.vector, "--quiet", "--config", f"{self.d}/c.yaml"] if BARE else [f"{KIT}/shipping/run.sh", "lab"], stdout=self.log, stderr=self.log, env=env, start_new_session=True)
                self.p.wait()
                time.sleep(1)
        self.t = threading.Thread(target=loop, daemon=True); self.t.start()
        until("the start", 5, lambda: self.p)

    patience = 3600

    def kill(self):
        """SIGKILL for both at once, as when the host loses its power."""
        self.on = False
        os.killpg(self.p.pid, signal.SIGKILL); self.t.join()

    def stop(self):
        self.on = False
        if self.p and self.p.poll() is None:
            self.p.terminate()
            try:
                self.p.wait(25)
            except subprocess.TimeoutExpired:
                os.killpg(self.p.pid, signal.SIGKILL)
        if self.p:
            self.t.join()

    def rss(self):
        try:
            kids = [str(self.p.pid)] if BARE else open(f"/proc/{self.p.pid}/task/{self.p.pid}/children").read().split()
        except OSError:         # between two starts
            return 0
        return max([int(m.group(1)) // 1024 for k in kids for m in [re.search(r"VmHWM:\s+(\d+)", open(f"/proc/{k}/status").read())] if m] or [0])

    def text(self):
        return re.sub(r"\x1b\[[0-9;]*m", "", open(f"{self.d}/vector.log").read())

    def confirmed(self):
        try:
            return sum(c["position"] for c in json.load(open(f"{self.d}/state/" + ("yelloweye/checkpoints.json" if BARE else "confirmed.json")))["checkpoints"])
        except (OSError, ValueError):
            return 0


def rows(b):
    """The lines of what arrived. splitlines() would also cut at U+2028 and others, which can be in the name of a file."""
    return [l for l in b.decode().split("\n") if l]


def load(directory, most):
    """The events of a test: those of the files in a directory, or made ones."""
    if directory:
        events = [l for p in sorted(glob.glob(f"{directory}/*.json")) for l in rows(open(p, "rb").read())]
    else:
        events = subprocess.run([sys.executable, "-I", f"{KIT}/sentinel/tools/gen_events.py", "--stdout", "--hosts", "4", "--rounds", "30"], capture_output=True, text=True, check=True).stdout.splitlines()
    if len(events) < 100:                                       # with none, every receiver has all of them
        sys.exit(f"{len(events)} events in {directory or 'gen_events.py'}: too few for a test")
    return events[:most] if most else events


def write(path, lines, seconds):
    """As the sensor writes: some lines at a time, now and then a write that ends inside a line."""
    with open(path, "ab", buffering=0) as f:
        n = max(1, len(lines) // 40)
        for i in range(0, len(lines), n):
            b = "".join(l + "\n" for l in lines[i:i + n]).encode()
            f.write(b[:-7]); time.sleep(seconds / 80); f.write(b[-7:]); time.sleep(seconds / 80)


def stretch(events, hours):
    """The same events as if they had been waiting for that long: their times spread evenly over the hours up to
    now, in their order."""
    at = lambda e: datetime.datetime.fromisoformat((e.get("TimeGenerated") or e["@timestamp"]).replace("Z", "+00:00")).timestamp()
    rows = sorted((json.loads(l) for l in events), key=at); now = time.time(); first, last = at(rows[0]), at(rows[-1])
    for e in rows:
        t = now - hours * 3600 * (last - at(e)) / ((last - first) or 1)
        e["TimeGenerated" if "TimeGenerated" in e else "@timestamp"] = datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    return [json.dumps(e, separators=(",", ":"), ensure_ascii=False) for e in rows]


def one(name, vector, events):
    """There before it starts, an outage (503, or the container frozen), SIGKILL, a new file, a refusal (403)."""
    d = tempfile.mkdtemp(prefix="yeship.")
    ship = re.sub(r" .*", "", name)
    note, r, s = [], None, None
    def as_text(v):
        return {k: as_text(x) for k, x in v.items() if x != {}} if isinstance(v, dict) else sorted(map(as_text, v), key=str) if isinstance(v, list) else v if isinstance(v, str) else json.dumps(v)

    def canon(line):
        e = json.loads(line)
        if isinstance(e.get("AdditionalFields"), str):      # a search engine gets the object that is in the string
            e["AdditionalFields"] = json.loads(e["AdditionalFields"])
        # With an Enterprise or a trial licence Elasticsearch does not keep the document but puts it together
        # again from its fields ("synthetic source"): what is in a "flattened" one comes back as text, lists
        # sorted and empty objects not at all. With a Basic licence that happens too, now and then, to an
        # index made in the first seconds of a new Elasticsearch, before it has its licence.
        if ship == "elastic":
            for x in (e, e.get("yelloweye", {})):
                if isinstance(x.get("AdditionalFields"), dict):
                    x["AdditionalFields"] = as_text(x["AdditionalFields"])
        return json.dumps(e, sort_keys=True)
    try:
        r = TESTS[name](d)
        if getattr(r, "hours", 0):
            events = stretch(events, r.hours)
        s = Shipper(vector, ship, r.set, d + "/a") if not os.makedirs(d + "/a") else None
        cut = [len(events) * x // 10 for x in (0, 3, 6, 7, 9, 10)]
        parts = [events[i:j] for i, j in zip(cut, cut[1:])]
        write(f"{d}/a/logs/events-2026122410.json", parts[0], 0.1)       # there before the shipper
        t0 = time.time(); s.start()
        time.sleep(3)
        r.outage(True)
        write(f"{d}/a/logs/events-2026122410.json", parts[1], 3)         # written while the destination is down
        time.sleep(3)
        r.outage(False)
        time.sleep(2)
        s.kill()                                                         # and the shipper dies
        write(f"{d}/a/logs/events-2026122410.json", parts[2], 0.5)
        s.start()
        time.sleep(3)
        # Now the destination does not take the credentials for a while. No restart after this one:
        # what a shipper gives up on here, and only here, would never come back.
        refused = r.refuse(True)
        write(f"{d}/a/logs/events-2026122411.json", parts[3], 2)
        time.sleep(4 if refused else 0)
        if refused:
            r.refuse(False)
        write(f"{d}/a/logs/events-2026122411.json", parts[4], 0.5)
        total = sum(os.path.getsize(p) for p in glob.glob(f"{d}/a/logs/*"))
        lossy = getattr(r, "lossy", False)
        try:
            until("confirmation of all bytes", 40, lambda: s.confirmed() == total)
        except RuntimeError as e:
            note.append(f"{e}: {s.confirmed()} of {total}; " + " / ".join(l[:260] for l in s.text().splitlines()[-3:]))
        secs = time.time() - t0
        rss = s.rss()
        s.stop()
        got = collections.Counter(canon(l) for l in r.lines()) if r.parsed else collections.Counter(r.lines())
        want = collections.Counter(canon(l) for l in events) if r.parsed else collections.Counter(events)
        if r.parsed and name == "sentinel":        # the time comes back as Vector writes it
            strip = lambda c: collections.Counter({json.dumps({k: v for k, v in json.loads(l).items() if k != "TimeGenerated"}, sort_keys=True): n for l, n in c.items()})
            got, want = strip(got), strip(want)
        missing, foreign, twice = sum(1 for l in want if l not in got), [l for l in got if l not in want], sum(n - want[l] for l, n in got.items() if l in want and n > want[l])
        if "Vector does not take" in s.text():
            note.append("run.sh could not make the configuration with small requests")
        ok = not foreign and (missing == 0 or lossy) and not note
        res = f"{len(want) - missing} of {len(want)} events, {twice} twice" + (f", {len(foreign)} not as sent, first: {foreign[0][:300]}" if foreign else "") + f"; {secs:.0f} s; at most {rss} MiB"
        if missing and lossy:
            res += f"; {missing} lost with the connection, as the template says"
        errs = [l for l in s.text().splitlines() if re.search(r"panick|dropping the request|Events dropped", l)]
        if errs and not lossy:
            res += f"; Vector gave up on a request, {s.starts - 2} restarts brought it back"
        neg = "-"
        if r.wrong:                                                       # the same with a wrong secret
            n0 = len(list(r.lines()))
            os.makedirs(d + "/b"); w = Shipper(vector, ship, {**r.set, **r.wrong}, d + "/b")
            write(f"{d}/b/logs/events-2026122412.json", [l.replace("SensorBootId\":\"", "SensorBootId\":\"wrong") for l in events[:50]], 0.1)
            w.start()
            try:
                until("a complaint", 25, lambda: re.search(r"ERROR|WARN", w.text()))
                said = True
            except RuntimeError:
                said = False
            time.sleep(1); c = w.confirmed(); w.stop()
            more = len(list(r.lines())) - n0
            neg = "refused, and said so" if said and not more and not c else f"arrived {more}, confirmed {c} bytes, complaint: {said}"
            ok = ok and said and not more and not c
            m = re.search(r"(?:ERROR|WARN)[^\n]*", w.text())
            note.append("with a wrong secret: " + (m.group(0)[:260] if m else ""))
        return name, ok, res, neg, note
    except Exception as x:  # noqa: BLE001
        tail = (s.text()[-1500:] if s and s.p else "") if s else ""
        return name, False, f"{type(x).__name__}: {str(x)[:600]} {getattr(x, 'stderr', '') or ''} {tail}", "-", note
    finally:
        if s:
            s.stop()
        if r:
            r.close()
        if os.environ.get("KEEP"):
            print("kept", d)
        else:
            shutil.rmtree(d, ignore_errors=True)


MARK = "yelab-poison"


def refusing(cls, status, words=b"{}"):
    """A stand-in that will never take a request with such an event in it."""
    class Refusing(cls):
        def take(self, method, path, headers, body):
            return (status, words) if MARK.encode() in body else super().take(method, path, headers, body)
    return Refusing


class ElasticNoStore(Elastic):
    """Without the failure store, as before 9.1: what does not fit the index is refused."""
    def __init__(self, d):
        super().__init__(d)
        t = json.load(open(f"{KIT}/shipping/consumers/{self.template}")); t["template"]["data_stream_options"] = {"failure_store": {"enabled": False}}
        self.put(f"/_index_template/{self.name}", json.dumps(t))


class ElasticStore(Elastic):
    """With it: the events that do not fit are taken, and are found beside the stream."""
    def aside(self, want):
        n = [0]
        def there():            # a new document can be counted after a second or, on a busy machine, some more
            n[0] = json.loads(http_get(f"{self.base}/{self.index}::failures/_count", headers=self.h))["count"]
            return n[0] >= want
        try:
            until("the failure store", 20, there)
        except RuntimeError:
            pass
        return n[0]


# Destination: receiver, and what is wrong with the event. The real ones object by themselves.
POISON = {
    "http": (refusing(Http, 422), {}),
    "splunk": (refusing(Hec, 400, b'{"text":"Invalid data format","code":6,"invalid-event-number":0}'), {}),
    "datadog": (refusing(Datadog, 413), {}),
    "elastic": (ElasticNoStore, {"FileName": {"a": "text field, and here is an object"}}),
    "elastic (failure store)": (ElasticStore, {"FileName": {"a": "text field, and here is an object"}}),
    "opensearch": (OpenSearch, {"FileName": {"a": "text field, and here is an object"}}),
    "loki": (Loki, {"TimeGenerated": "2020-01-01T00:00:00.000Z"}),
}


def poison(name, vector, events):
    """What the destination objects to is passed over in the end, nothing else is lost with it, and a wrong
    setting is not taken for that."""
    d = tempfile.mkdtemp(prefix="yeship."); os.chmod(d, 0o755); r = s = None
    key = lambda l: (lambda e: (e["DeviceName"], e["SensorBootId"], e["ReportId"]))(json.loads(l))
    logs, total = f"{d}/a/logs/", lambda: sum(os.path.getsize(p) for p in glob.glob(f"{d}/a/logs/*"))
    try:
        cls, wrong = POISON[name]
        if getattr(cls, "hours", 0):
            events = stretch(events, cls.hours)
        r = cls(d); os.makedirs(d + "/a")
        s = Shipper(vector, name.split()[0], r.set, d + "/a"); s.patience = 8
        # Twelve of 3,000, far apart, so that others are delivered between them.
        base = list({key(l): l for l in events}.values())
        base = (base + [l.replace('"SensorBootId":"', '"SensorBootId":"y') for l in base])[:3300]
        # In the order of their times, as a sensor writes them: Loki refuses what is an hour behind the newest of its stream.
        base.sort(key=lambda l: json.loads(l).get("TimeGenerated") or json.loads(l).get("@timestamp", ""))
        events, late = base[:3000], base[3000:]
        at = set(range(150, 3000, 240)); bad = set()
        for i in at:
            events[i] = json.dumps({**json.loads(events[i]), "Marker": MARK, **wrong}, separators=(",", ":")); bad.add(key(events[i]))
        write(logs + "events-2026122410.json", events, 1); s.start()
        t0 = time.time(); time.sleep(5); early = s.confirmed()
        if name == "splunk":            # and on top of it a token that is refused for a while
            time.sleep(4); r.refuse(True); time.sleep(5); r.refuse(False)
        until("the events behind them", 90, lambda: s.confirmed() == total())
        secs = time.time() - t0
        got = {key(l) for l in r.lines()}
        lost = {key(l) for l in events} - got
        if hasattr(r, "aside"):
            s.stop(); n = r.aside(len(bad))
            return name, lost == bad and n == len(bad) and not s.text(), f"{len(at)} of {len(events)} events do not fit the index: all are taken, {n} of them into the failure store; {len(events) - len(lost)} are in the stream; no restart, nothing in the journal"
        said = sum(int(n) for n in re.findall(r"passed over (\d+) events", s.text()))
        ok = early < total() and secs >= 8 and bad <= lost and len(lost - bad) <= (0 if r.parsed and name != "datadog" else 19 * len(at)) and said >= len(lost)
        what = f"{len(at)} of {len(events)} events are refused for what is in them{' and the token for 5 s' if name == 'splunk' else ''}: held up for {secs:.0f} s (patience 8 s), then passed over with {len(lost - bad)} others that shared a request with them; {len(events) - len(lost)} arrived; the journal speaks of {said}"
        if name == "http":
            # A setting that is wrong: everything is answered with 400, for much longer than the patience.
            # It is put right just after a try to pass over something: within one the requests that were refused
            # before would count as single events (shipping/README.md says so).
            until("the usual size again", 40, lambda: "back to requests of the usual size" in s.text())
            r.r.down = 400
            write(logs + "events-2026122411.json", late, 1); t0 = time.time()
            until("a try to pass over something", 40, lambda: "so it is not single events" in s.text())
            tried = s.text().count("so it is not single events"); r.r.down = 0; wrong_for = time.time() - t0
            until("what was refused", 60, lambda: s.confirmed() == total())
            gone = len({key(l) for l in late} - {key(l) for l in r.lines()})
            ok = ok and tried >= 1 and not gone
            what += f". Then 400 for everything for {wrong_for:.0f} s: {tried} times nothing was passed over; {gone} of {len(late)} events lost"
            # A crash while Vector was writing a position that is not confirmed: it prefers that file.
            s.stop(); pos = f"{d}/a/state/yelloweye/checkpoints"
            write(logs + "events-2026122412.json", [l.replace('"SensorBootId":"', '"SensorBootId":"x') for l in late], 0.1)
            c = json.load(open(pos + ".json")); one = [x for x in c["checkpoints"] if x["position"] == os.path.getsize(logs + "events-2026122411.json")]
            for x in one:
                write(logs + "events-2026122411.json", late[:20], 0.1); x["position"] = os.path.getsize(logs + "events-2026122411.json")
            json.dump(c, open(pos + ".new.json", "w")); n = len(r.got); s.start()
            until("everything after the crash", 60, lambda: s.confirmed() == total())
            ok = ok and one and len(r.got) - n >= len(late) + 20
            what += f". Then a crash that leaves a position nobody has confirmed: {len(r.got) - n} of {len(late) + 20} new events arrived"
        s.stop()
        return name, bool(ok), what
    except Exception as x:  # noqa: BLE001
        return name, False, f"{type(x).__name__}: {x} {s.text()[-1500:] if s else ''}"
    finally:
        if s: s.stop()
        if r: r.close()
        if os.environ.get("KEEP"):
            print("kept", d)
        else:
            shutil.rmtree(d, ignore_errors=True)


def backlog(name, vector, megabytes):
    """Three days of event files that are all waiting when the shipper starts, and then a busy host."""
    d = tempfile.mkdtemp(prefix="yeship."); r = s = None
    try:
        r = TESTS[name](d); os.makedirs(d + "/a")
        s = Shipper(vector, name, {k: "20" if k.endswith("_BATCH_SECONDS") else v for k, v in r.set.items()}, d + "/a")
        pad, n = "x" * 520, megabytes * 1000000 // 72 // 765
        def line(k, t):
            return '{"TimeGenerated":"%s.%03dZ","DeviceName":"web-01","SensorBootId":"b","ActionType":"ProcessCreated","ReportId":%d,"FileName":"bash","ProcessCommandLine":"%s%040d%s"}\n' % (time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t)), k % 1000, k, pad, k, "y" * 60)
        first = int(time.time()) // 3600 * 3600 - 72 * 3600
        for h in range(72):
            with open(time.strftime(f"{d}/a/logs/events-%Y%m%d%H.json", time.gmtime(first + h * 3600)), "w") as f:
                f.writelines(line(h * n + i, first + h * 3600 + i * 3599 // n) for i in range(n))
        total = sum(os.path.getsize(p) for p in glob.glob(f"{d}/a/logs/*"))
        t0, rss = time.time(), [0]
        def done():
            rss.append(s.rss())
            return s.confirmed() == total or rss[-1] > 900
        s.start(); until("the end of the backlog", 60 + megabytes // 3, done); secs = time.time() - t0
        if rss[-1] > 900:
            return name, False, f"{total // 1000000} MB waiting: the shipper has {rss[-1]} MiB, and the unit gives it 512"
        many = len(list(r.objects()))
        # Back to the usual size, and a host with 300 events a second for 45 seconds: an object every 20.
        if not BARE:
            until("the usual size", 40, lambda: "back to objects of the usual size" in s.text())
        time.sleep(4)
        with open(time.strftime(f"{d}/a/logs/events-%Y%m%d%H.json", time.gmtime()), "a", buffering=1) as f:
            for i in range(45 * 300):
                f.write(line(72 * n + i, time.time())); time.sleep(0.3 if i % 100 == 0 else 0)
        time.sleep(3); s.stop()
        got = collections.Counter(json.loads(l)["ReportId"] for _, b in r.objects() for l in rows(gzip.decompress(b)))
        later = len(list(r.objects())) - many
        if "Vector does not take" in s.text():
            return name, False, "run.sh could not make the configuration with small objects"
        ok = len(got) == 72 * n + 45 * 300 and max(rss) <= 384 and later <= 6
        return name, ok, f"{total // 1000000} MB waiting in 72 files: delivered in {secs:.0f} s in {many} objects, with at most {max(rss)} MiB (the unit allows 512); then 300 events a second for 45 s: {later} objects; {len(got)} of {72 * n + 45 * 300} events, {sum(got.values()) - len(got)} twice"
    except Exception as x:  # noqa: BLE001
        return name, False, f"{type(x).__name__}: {x} {s.text()[-1500:] if s else ''}"
    finally:
        if s: s.stop()
        if r: r.close()
        shutil.rmtree(d, ignore_errors=True)


def main():
    global BARE
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--vector", action="append", required=True); a.add_argument("--events", default=""); a.add_argument("--only", default=""); a.add_argument("--jobs", type=int, default=4); a.add_argument("--out", default=""); a.add_argument("--max", type=int, default=0)
    a.add_argument("--bare", action="store_true"); a.add_argument("--poison", action="store_true"); a.add_argument("--backlog", type=int, default=0, metavar="MB")
    o = a.parse_args(); BARE = o.bare
    for v in o.vector:
        if not os.access(v, os.X_OK):
            sys.exit(f"{v}: not a program")
    if o.backlog:
        bad = 0
        for v, n in ((v, n) for v in o.vector for n in ("s3", "azure-blob", "gcs") if not o.only or n in o.only.split(",")):
            n, ok, what = backlog(n, v, o.backlog); bad += not ok
            print("ok  " if ok else "FAIL", n, subprocess.run([v, "--version"], capture_output=True, text=True).stdout.split()[1], what, flush=True)
        return bool(bad)
    events = load(o.events, o.max)
    if o.poison:
        bad = 0
        with cf.ThreadPoolExecutor(o.jobs) as ex:
            for f in cf.as_completed([ex.submit(lambda n, v: (v, *poison(n, v, events)), n, v) for v in o.vector for n in POISON if not o.only or n in o.only.split(",")]):
                v, n, ok, what = f.result(); bad += not ok
                print("ok  " if ok else "FAIL", n, subprocess.run([v, "--version"], capture_output=True, text=True).stdout.split()[1], what, flush=True)
        return bool(bad)
    names = [n for n in TESTS if not o.only or n in o.only.split(",")]
    # The metadata services of the clouds are at one address, so those tests run in a network
    # namespace of their own, where this host may have that address.
    if os.environ.get("YESHIP_NETNS") != "1" and any(getattr(TESTS[n], "netns", False) for n in names):
        inside = [n for n in names if getattr(TESTS[n], "netns", False)]
        names = [n for n in names if n not in inside]
        cmd = ["unshare", "-rn", "sh", "-c", 'ip link set lo up && ip addr add 169.254.169.254/32 dev lo && exec "$0" "$@"', sys.executable, "-I", os.path.abspath(__file__), "--jobs", "1", "--only", ",".join(inside)]
        for v in o.vector:
            cmd += ["--vector", v]
        if o.events:
            cmd += ["--events", o.events]
        if o.max:
            cmd += ["--max", str(o.max)]
        more = subprocess.Popen(cmd, env={**os.environ, "YESHIP_NETNS": "1"}, stdout=subprocess.PIPE, text=True)
    else:
        more = None
    print(f"{len(events)} events, {sum(len(l) + 1 for l in events)} bytes", file=sys.stderr)
    bad, table = 0, []
    with cf.ThreadPoolExecutor(o.jobs) as ex:
        fs = {ex.submit(one, n, v, events): v for v in o.vector for n in names}
        for f in cf.as_completed(fs):
            v = subprocess.run([fs[f], "--version"], capture_output=True, text=True).stdout.split()[1]
            n, ok, res, neg, note = f.result()
            bad += not ok
            table.append(f"| {n} | {WHAT.get(n, 'stand-in')} | {v} | {'ok' if ok else '**FAIL**'} | {res} | {neg} |")
            print(f"{'ok  ' if ok else 'FAIL'} {n:12} {v} {res}; wrong secret: {neg}" + "".join(f"\n       {x}" for x in note), flush=True)
    if more:
        out = more.communicate()[0]
        print(out, end="")
        bad += more.returncode != 0
        table += [f"| {m[2].strip()} | {WHAT.get(m[2].strip(), 'stand-in')} | {m[3]} | {'ok' if m[1].strip() == 'ok' else '**FAIL**'} | {m[4]} | {m[5]} |" for m in re.finditer(r"(?m)^(ok  |FAIL) (.{12,}?) (\d\S*) (.*); wrong secret: (.*)$", out)]
    if o.out:
        with open(o.out, "w") as f:
            f.write("| Destination | Receiver | Vector | Result | Events | With a wrong secret |\n|---|---|---|---|---|---|\n" + "\n".join(sorted(table)) + "\n")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
