#!/usr/bin/env python3
"""kubernetes.py: the two DaemonSets of kubernetes/ on a real node. As root, with docker.

  sudo python3 -I kubernetes.py [--k3s IMAGE] [--bin DIR] [--keep]

Starts Kubernetes on this very host: k3s, taken out of its official image and run by systemd where there is
one. Not in a container (kind, k3d), because there "the node's PID namespace" is the one of that container.
Builds the images of kubernetes/Dockerfile, and then does what kubernetes/README.md says: the blocks of commands and
files are taken from there, with the registry and the collector replaced by what is here. Then it looks at
what arrives at a collector, and at what becomes of a sensor that hangs and a shipper that is replaced.

The host should be one to throw away: k3s changes its network, and the event files stay in /var/log/yelloweye.
  --bin DIR   the programs of k3s, unpacked already     --keep   leave the cluster running
"""
import argparse, collections, gzip, hashlib, http.server, json, os, re, shutil, signal, socket, subprocess, sys, tempfile, threading, time
HERE = os.path.dirname(os.path.abspath(__file__)); KIT = os.path.dirname(os.path.dirname(HERE))
IMAGE = "rancher/k3s:v1.34.4-k3s1@sha256:a5f627f1ed014dede348fdc77bc7e452d03712a8daff000e0f2667d28f9a2d11"
WORD = "from-the-secret-" + hashlib.sha256(os.urandom(16)).hexdigest()[:12]
bad = 0
got, lock = [], threading.Lock()


def row(ok, what, detail=""):
    global bad
    bad += not ok
    print(f"{'ok  ' if ok else 'FAIL'} {what}{': ' + str(detail) if detail != '' else ''}"[:900], flush=True)
    return ok


def sh(*a, **k):
    return subprocess.run(a, capture_output=True, text=True, timeout=k.pop("timeout", 300), **k)


def wait(f, seconds, every=0.5):
    end = time.time() + seconds
    while time.time() < end:
        v = f()
        if v:
            return v
        time.sleep(every)
    return None


class Collector(http.server.BaseHTTPRequestHandler):
    """Takes what comes with the right word in the header, and nothing else."""
    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        if self.headers.get("Content-Encoding") == "gzip":
            body = gzip.decompress(body)
        ok = self.headers.get("Authorization") == WORD
        if ok:
            with lock:
                got.extend(json.loads(l) for l in body.splitlines() if l.strip())
        self.send_response(200 if ok else 401); self.send_header("Content-Length", "0"); self.end_headers()

    def log_message(self, *a):
        pass


def events(test):
    with lock:
        return [e for e in got if test(e)]


def more(e):
    a = e.get("AdditionalFields") or "{}"
    return json.loads(a) if isinstance(a, str) else a


def line(e):
    return e.get("ProcessCommandLine") or ""


def status(pid):
    return dict(l.split(":\t", 1) for l in open(f"/proc/{pid}/status").read().splitlines() if ":\t" in l)


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--k3s", default=IMAGE); a.add_argument("--bin", default=""); a.add_argument("--keep", action="store_true")
    o = a.parse_args()
    d = tempfile.mkdtemp(prefix="yekube.", dir="/var/tmp"); os.chmod(d, 0o755)
    addr = sh("hostname", "-I").stdout.split()[0]
    # Nothing here goes through a proxy but the pulls of docker, which has its own settings.
    env = {k: v for k, v in os.environ.items() if k.lower() not in ("http_proxy", "https_proxy", "all_proxy")}

    # ---- a node
    if not o.bin:
        o.bin = f"{d}/k3s/bin"; os.mkdir(f"{d}/k3s")
        r = sh("sh", "-ec", f"docker pull -q {o.k3s}; c=$(docker create {o.k3s}); docker cp $c:/bin {d}/k3s/ >/dev/null; docker rm $c >/dev/null")
        if r.returncode:
            sys.exit("cannot get k3s: " + r.stderr[-500:])
    env["PATH"] = f"{o.bin}:{o.bin}/aux:/usr/sbin:/usr/bin:/sbin:/bin"; env["KUBECONFIG"] = f"{d}/kubeconfig"
    serve = [f"{o.bin}/k3s", "server", "--data-dir", f"{d}/data", "--write-kubeconfig", env["KUBECONFIG"], "--flannel-backend", "host-gw", "--disable-cloud-controller",
             "--disable-helm-controller", "--disable", "traefik,metrics-server,servicelb,local-storage,coredns"]
    unit = f"yekube-{os.getpid()}"
    systemd = os.path.isdir("/run/systemd/system")
    log = open(f"{d}/k3s.log", "wb")
    if systemd:
        sh("systemd-run", f"--unit={unit}", "-p", "Delegate=yes", "-p", "KillMode=mixed", "-p", f"StandardError=file:{d}/k3s.log", f"--setenv=PATH={env['PATH']}", *serve)
        node = None
    else:
        node = subprocess.Popen(serve, env=env, stdout=log, stderr=log, start_new_session=True)
    kubectl = lambda *x, **k: sh(f"{o.bin}/kubectl", *x, env=env, **k)

    def stop():
        if o.keep:
            print(f"left running: KUBECONFIG={env['KUBECONFIG']} {o.bin}/kubectl"); return
        if systemd:
            sh("systemctl", "stop", unit)
        elif node.poll() is None:
            node.terminate(); node.wait(60)
        # What runs in pods goes on without k3s. All of it is in this directory's containerd.
        for p in filter(str.isdigit, os.listdir("/proc")):
            try:
                if "containerd-shim" in (c := open(f"/proc/{p}/cmdline").read()) and "/run/k3s/containerd" in c:
                    kids = [int(k) for k in os.listdir("/proc") if k.isdigit() and open(f"/proc/{k}/stat").read().rsplit(")", 1)[1].split()[1] == p]
                    for k in [*kids, int(p)]:
                        os.kill(k, signal.SIGKILL)
            except (OSError, IndexError):
                pass
        time.sleep(1)
        # The file systems of the containers, the innermost first, and then the directory itself.
        mounts = [l.split()[4] for l in open("/proc/self/mountinfo")]
        for m in reversed([m for m in mounts if m.startswith((f"{d}/", "/run/k3s/", "/var/lib/kubelet/pods/"))]):
            sh("umount", "-l", m)
        if not any(l.split()[4].startswith(f"{d}/") for l in open("/proc/self/mountinfo")):
            shutil.rmtree(d, ignore_errors=True)

    try:
        return run(o, d, addr, env, kubectl)
    finally:
        stop()


def run(o, d, addr, env, kubectl):
    ready = wait(lambda: " Ready" in kubectl("get", "nodes", "--no-headers").stdout, 90)
    if not row(ready, "a node of Kubernetes on this host", kubectl("get", "nodes", "--no-headers", "-o", "wide").stdout.strip() or open(f"{d}/k3s.log", errors="replace").read()[-600:]):
        return 1
    version = json.loads(kubectl("version", "-o", "json").stdout)["serverVersion"]["gitVersion"]

    # ---- the blocks of the README, in their order
    text = open(f"{KIT}/kubernetes/README.md").read()
    block = lambda start, kind="bash": next(b for b in re.findall(rf"```{kind}\n(.*?)```", text, re.S) if b.startswith(start))
    work = f"{d}/work"; os.mkdir(work)
    ignore = lambda p, names: [n for n in names if n in (".git", "results", "node_modules")]
    shutil.copytree(KIT, f"{work}/yelloweye", ignore=ignore, symlinks=True)

    def do(what, block, *swap):
        for x, y in swap:
            if x not in block:
                row(False, f"README.md, {what}", f"no longer has {x!r}"); return None
            block = block.replace(x, y)
        r = sh("bash", "-ec", block, env=env, cwd=work, timeout=600)
        row(r.returncode == 0, f"README.md: {what}", (r.stdout.strip().splitlines() or [""])[-1] if r.returncode == 0 else (r.stdout + r.stderr)[-700:])
        return r

    do("the images", block("git clone"), ("git clone https://github.com/Truvis/AIP-YellowEyes yelloweye\n", ""), ("--platform linux/amd64,linux/arm64 ", ""), ("registry.example.com/", "docker.io/library/"), ("--push", "--load"), ("docker buildx", "docker buildx"))
    config = f"{d}/data/agent/etc/containerd/config.toml"
    pause = re.search(r'"([^"]*pause:[^"]*)"', open(config).read())[1]
    r = sh("bash", "-ec", f"docker pull -q {pause}; docker pull -q alpine:3; docker save {pause} alpine:3 yelloweye:0.9.0 yelloweye-ship:0.9.0 -o {d}/images.tar; ctr -n k8s.io images import {d}/images.tar", env={**env, "CONTAINERD_ADDRESS": "/run/k3s/containerd/containerd.sock", "CONTAINERD_NAMESPACE": "k8s.io"})
    row(r.returncode == 0, "the images are on the node", "" if r.returncode == 0 else r.stderr[-500:])
    web = http.server.ThreadingHTTPServer((addr, 0), Collector); threading.Thread(target=web.serve_forever, daemon=True).start()
    do("the configuration of the shipper", block("yelloweye/shipping/setup.sh"), ("https://collector.example.com/yelloweye", f"http://{addr}:{web.server_port}/in"))
    row(WORD not in open(f"{work}/ship.yaml").read() and "from-the-secret" not in open(f"{work}/ship.yaml").read(), "the secret is not in it")
    open(f"{work}/kustomization.yaml", "w").write(block("apiVersion: kustomize", "yaml").replace("registry.example.com/", "docker.io/library/"))
    open(f"{work}/auth", "w").write(WORD)
    name = sh("hostname").stdout.strip()
    kubectl("taint", "nodes", "--all", "yelab=taken:NoSchedule")
    do("the secret and the two DaemonSets", block("kubectl apply -f"))
    pods = lambda part: json.loads(kubectl("-n", "yelloweye", "get", "pods", "-o", "json", "-l", f"app.kubernetes.io/component={part}").stdout)["items"]
    r = kubectl("-n", "yelloweye", "rollout", "status", "daemonset/yelloweye-ship", "--timeout", "90s")
    if not row(r.returncode == 0 and len(pods("sensor")) == len(pods("ship")) == 1, "both run, on a node with a taint as well", "" if r.returncode == 0 else r.stderr[-300:] + kubectl("-n", "yelloweye", "describe", "pods").stdout[-1500:]):
        return 1
    kubectl("taint", "nodes", "--all", "yelab-")
    started = [l for l in kubectl("-n", "yelloweye", "logs", "daemonset/yelloweye").stdout.splitlines() if "started:" in l]
    row(started, "the sensor's log", started and started[0])

    # ---- rights
    procs = {}
    for p in filter(str.isdigit, os.listdir("/proc")):
        try:
            c = open(f"/proc/{p}/cmdline").read().split("\0")
            if c[0] in ("/yelloweyed", "/ye-kern") or c[0].endswith("/vector") and "ship.yaml" in " ".join(c):
                procs[os.path.basename(c[0])] = (int(p), status(p))
        except OSError:
            pass
    ok = set(procs) == {"yelloweyed", "ye-kern", "vector"} and all(int(s["CapEff"], 16) == int(s["CapPrm"], 16) == 0 and s["NoNewPrivs"] == "1" and s["Seccomp"] == "2" for _, s in procs.values())
    row(ok, "no process has a capability left, all have a seccomp filter and cannot get more", {n: (s["Uid"].split()[0], s["Gid"].split()[0], s["CapEff"], "may have " + s["CapBnd"]) for n, (_, s) in procs.items()})
    row(procs.get("vector") and procs["vector"][1]["Uid"].split()[0] == "10001", "the shipper is not root")
    files = [f for f in os.listdir("/var/log/yelloweye") if f.startswith("events-")]
    newest = max((f"/var/log/yelloweye/{f}" for f in files), key=os.path.getmtime)
    st = os.stat(newest); row((st.st_mode & 0o777, st.st_uid, st.st_gid) == (0o640, 0, 10001), "the event files", f"{st.st_mode & 0o777:o} {st.st_uid}:{st.st_gid}")

    # ---- what a pod and the node do
    script = "echo x > /root/yelab-file; chmod 4755 /root/yelab-file; /bin/true yelab-pod; cat /etc/shadow > /dev/null; sleep 600"
    kubectl("run", "yelab", "--image=docker.io/library/alpine:3", "--image-pull-policy=Never", "--restart=Never", "--", "sh", "-c", script)
    kubectl("wait", "--for=condition=Ready", "pod/yelab", "--timeout=60s")
    kubectl("exec", "yelab", "--", "/bin/true", "yelab-exec")
    subprocess.run(["/bin/true", "yelab-node"])
    cid = json.loads(kubectl("get", "pod", "yelab", "-o", "json").stdout)["status"]["containerStatuses"][0]["containerID"].split("//")[1]
    row(wait(lambda: events(lambda e: "yelab-node" in line(e)), 60), "what a program of the node does arrives at the collector, which wants the word from the Secret", f"{len(got)} events there")
    time.sleep(2)
    mine = events(lambda e: e.get("ContainerId") == cid)
    for what, f in (("a program of the pod", lambda e: e["ActionType"] == "ProcessCreated" and line(e) == "/bin/true yelab-pod"),
                    ("kubectl exec", lambda e: e["ActionType"] == "ProcessCreated" and line(e) == "/bin/true yelab-exec"),
                    ("a new file, by its path in the container", lambda e: e["ActionType"] == "FileCreated" and e.get("FolderPath") == "/root/yelab-file"),
                    ("a change of mode", lambda e: e["ActionType"] == "FileModeChanged" and e.get("FileMode") == "4755"),
                    ("the password file read", lambda e: e["ActionType"] == "SensitiveFileRead" and e.get("FolderPath") == "/etc/shadow")):
        row(any(f(e) for e in mine), f"with the container's ID from Kubernetes: {what}")
    r = sh("bash", "-ec", block("kubectl get pods -A"), env={**env, "CONTAINER_ID": cid}) if shutil.which("jq") else None
    row(r and r.stdout.strip() == "default/yelab", "README.md: the pod for an event", r.stdout.strip() if r else "no jq here")
    e = (events(lambda e: line(e) == "/bin/true yelab-node" and e["ActionType"] == "ProcessCreated") or [{}])[0]
    machine = open("/etc/machine-id").read().strip()
    row((e.get("DeviceName"), e.get("DeviceId"), e.get("ContainerId") or "", e.get("AccountName")) == (name, machine, "", "root") and e.get("InitiatingProcessFileName"), "an event of the node has its name, its machine id, the account and the parent",
        {k: e.get(k) for k in ("DeviceName", "DeviceId", "AccountName", "InitiatingProcessFileName")})
    beat = (events(lambda e: e["ActionType"] == "SensorHeartbeat") or [{}])[-1]; b = more(beat)
    row(b.get("PidNamespace") == "host" and b.get("ProcLookups") == "on" and b.get("Snapshot") in ("full", "lite") and not b.get("ModulesMissing"), "the heartbeat", {k: b.get(k) for k in ("PidNamespace", "ProcLookups", "Snapshot", "ProgramsMissing", "ModulesMissing", "KernelDropped")})

    # ---- a shipper that is replaced, while a sensor hangs
    def starts():
        """The sensors that have written their first heartbeat on this node, by the id of their start."""
        return {e.get("SensorBootId") for f in os.listdir("/var/log/yelloweye") for l in open(f"/var/log/yelloweye/{f}", errors="replace")
                if '"SensorHeartbeat"' in l and l.endswith("}\n") and more(e := json.loads(l)).get("Reason") == "start"}
    before = starts()
    kern = procs["ye-kern"][0]; os.kill(kern, signal.SIGSTOP); hung = time.time()
    old = pods("ship")[0]["metadata"]["name"]
    kubectl("-n", "yelloweye", "delete", "pod", old)
    r = kubectl("-n", "yelloweye", "rollout", "status", "daemonset/yelloweye-ship", "--timeout", "60s")
    row(r.returncode == 0 and pods("ship")[-1]["metadata"]["name"] != old, "the shipper's pod was replaced")
    count = lambda: next((c["restartCount"] for p in pods("sensor") for c in p["status"].get("containerStatuses", [])), 0)
    # Not by "ready": from 1.35 on a container that was started again can have that from the one before it, until
    # its own startup probe has run (kubelet_pods.go takes "started" over by the name of the container).
    ready = wait(lambda: count() >= 1 and pods("sensor")[0]["status"]["containerStatuses"][0]["ready"] and time.time() - hung, 240, 1)
    works = wait(lambda: starts() - before and time.time() - hung, 60, 0.2)
    row(ready and works, "a sensor whose loader hangs is started again", f"ready for Kubernetes after {ready or 0:.0f} s, its first heartbeat seen after {works or 0:.0f} s")
    subprocess.run(["/bin/true", "yelab-after"])
    row(wait(lambda: events(lambda e: line(e) == "/bin/true yelab-after"), 60), "and what happens then arrives, through the new shipper",
        "" if events(lambda e: line(e) == "/bin/true yelab-after") else "on the node: " + str(sum("yelab-after" in l for f in os.listdir("/var/log/yelloweye") for l in open(f"/var/log/yelloweye/{f}", errors="replace"))) + " events; the shipper: " + kubectl("-n", "yelloweye", "logs", "daemonset/yelloweye-ship", "--tail=5").stdout[-400:])
    with lock:
        ids = collections.Counter((e.get("SensorBootId"), e.get("ReportId")) for e in got)
    by = collections.defaultdict(list)
    for s, n in ids:
        by[s].append(n)
    holes = {s: max(n) - min(n) + 1 - len(n) for s, n in by.items()}
    row(len(by) >= 2 and not any(holes.values()), "nothing is missing between the first and the last event of each start", f"{len(ids)} events, {sum(ids.values()) - len(ids)} of them twice, starts {len(by)}, holes {sum(holes.values())}")

    # ---- a change of the settings, a mistake in them, and the end
    shutil.copy(f"{work}/yelloweye/kubernetes/sensor/yelloweyed.json", work)
    extra = re.search(r"```yaml\n(  - \{name: yelloweye-config.*?\n)```", text)[1]
    k = open(f"{work}/kustomization.yaml").read(); open(f"{work}/kustomization.yaml", "w").write(k + extra)
    c = open(f"{work}/yelloweyed.json").read(); open(f"{work}/yelloweyed.json", "w").write(c.replace('"verbose"', '"minimal"'))
    kubectl("apply", "-k", work)
    r = kubectl("-n", "yelloweye", "rollout", "status", "daemonset/yelloweye", "--timeout", "90s")
    row(r.returncode == 0 and wait(lambda: [x for x in events(lambda e: e["ActionType"] == "SensorHeartbeat") if "minimal" in json.dumps(more(x))], 60), "another yelloweyed.json restarts the sensor with it", r.stderr[-200:])
    r = kubectl("delete", "-k", work, "--timeout=120s")
    gone = wait(lambda: not [p for p in filter(str.isdigit, os.listdir("/proc")) if os.path.exists(f"/proc/{p}/cmdline") and open(f"/proc/{p}/cmdline").read().startswith(("/yelloweyed", "/ye-kern"))], 60)
    last = [more(json.loads(l)) for f in sorted(os.listdir("/var/log/yelloweye")) for l in open(f"/var/log/yelloweye/{f}", errors="replace") if '"SensorHeartbeat"' in l][-1]
    row(r.returncode == 0 and gone and last.get("Reason") == "stop", "README.md: removed. The sensor ended in order, and its files are still there", {"Reason": last.get("Reason"), "files": len(files)})
    print(f"Kubernetes {version}, {os.uname().release}, {'systemd' if os.path.isdir('/run/systemd/system') else 'no systemd'}, cgroup {'v2' if os.path.exists('/sys/fs/cgroup/cgroup.controllers') else 'v1'}: {bad} wrong")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
