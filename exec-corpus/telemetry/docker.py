#!/usr/bin/env python3
"""docker.py: the sensor and real Docker containers. As root, with docker (DOCKER_HOST) and a sensor of the kit.

  sudo -E python3 -I docker.py [--sensor DIR] [--config FILE]

  1. The sensor on the host sees what happens in a container: with the ID that docker gives it, the path
     as the container sees it, and "docker exec" as well.
  2. The sensor in a container, as README.md ("Containers") describes it: with the host's PID and network
     namespaces and three capabilities it reports a program that the host starts.
  3. INSTALL.md, "Without systemd", word for word: the two blocks of commands are taken from the file and
     run in a container of Debian and one of Alpine (which has the tools as packages).

Images: alpine:3, debian:12-slim. The Alpine part of 3 needs a way to Alpine's packages (https_proxy).
"""
import argparse, collections, json, os, re, subprocess, sys, tempfile, time
HERE = os.path.dirname(os.path.abspath(__file__)); KIT = os.path.dirname(os.path.dirname(HERE))
bad = 0


def row(ok, what, detail=""):
    global bad
    bad += not ok
    print(f"{'ok  ' if ok else 'FAIL'} {what}{': ' + str(detail) if detail != '' else ''}"[:500], flush=True)


def docker(*a, **k):
    return subprocess.run(["docker", *a], capture_output=True, text=True, timeout=k.get("timeout", 120), input=k.get("input"))


def events(path):
    out = []
    for l in open(path, errors="replace"):
        try:
            out.append(json.loads(l))
        except ValueError:
            pass
    return out


def started(path, seconds=40):
    end = time.time() + seconds
    while time.time() < end:
        if os.path.exists(path) and re.search(r'Reason\\*":\\*"start', open(path, errors="replace").read()):
            return True
        time.sleep(0.2)
    return False


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--sensor", default=f"{KIT}/sensor/bin"); a.add_argument("--config", default="")
    o = a.parse_args()
    d = tempfile.mkdtemp(prefix="yedocker.", dir="/var/tmp"); os.chmod(d, 0o755)
    conf = ["--config", o.config] if o.config else []
    out = f"{d}/host.json"

    # 1 on the host
    p = subprocess.Popen([f"{o.sensor}/yelloweyed", *conf, "--out-dir", "", "--stdout"], stdout=open(out, "wb"), stderr=open(f"{d}/host.err", "wb"), cwd="/")
    row(started(out), "the sensor on the host starts")
    docker("run", "-d", "--rm", "--name", "yelab1", "--network", "none", "alpine:3", "sh", "-c", "echo x > /root/yelab-file; chmod 4755 /root/yelab-file; /bin/true yelab-one; cat /etc/shadow > /dev/null; sleep 30")
    cid = docker("inspect", "-f", "{{.Id}}", "yelab1").stdout.strip()
    time.sleep(1); docker("exec", "yelab1", "/bin/true", "yelab-exec"); docker("exec", "yelab1", "busybox", "nsenter", "--help")
    docker("rm", "-f", "yelab1"); time.sleep(1); p.terminate(); p.wait(20)
    ev = events(out)
    marked = [e for e in ev if e["ActionType"].startswith("File") and e.get("FolderPath") == "/root/yelab-file" or re.match(r"/bin/true yelab-(one|exec)", e.get("ProcessCommandLine", ""))]
    row(len(cid) == 64 and len(marked) >= 4 and {e.get("ContainerId") for e in marked} == {cid}, "every event of the container has docker's own ID", f"{len(marked)} events, {cid[:12]}")
    ev = [e for e in ev if e.get("ContainerId") == cid]
    for what, f in (("a program", lambda e: e["ActionType"] == "ProcessCreated" and "yelab-one" in e.get("ProcessCommandLine", "") and "sh -c" not in e["ProcessCommandLine"]),
                    ("docker exec", lambda e: e["ActionType"] == "ProcessCreated" and "yelab-exec" in e.get("ProcessCommandLine", "")),
                    ("a new file, by its path in the container", lambda e: e["ActionType"] == "FileCreated" and e["FolderPath"] == "/root/yelab-file"),
                    ("a change of mode", lambda e: e["ActionType"] == "FileModeChanged" and e.get("FileMode") == "4755"),
                    ("the password file read", lambda e: e["ActionType"] == "SensitiveFileRead" and e["FolderPath"] == "/etc/shadow")):
        row(any(f(e) for e in ev), f"in the container: {what}")

    # 2 in a container: README.md's own commands, with this test's directories in the place of the host's
    text = open(f"{KIT}/README.md").read().split("### Containers", 1)[1].split("\n### ", 1)[0]
    block = re.search(r"```bash\n(.*?)```", text, re.S)[1]
    for a_, b_ in (("sudo ", ""), ("--name yelloweye", "--name yelab2"), ("/opt/yelloweye/sensor/bin", o.sensor), ("/opt/yelloweye", KIT), ("-v /etc/yelloweye:", f"-v {d}/etc:"), ("-v /var/log/yelloweye:", f"-v {d}/log:"),
                   ("-m 0750 /etc/yelloweye /var/log/yelloweye", f"-m 0750 {d}/etc {d}/log"), ("yelloweyed.json /etc/yelloweye/", f"yelloweyed.json {d}/etc/")):
        if a_ not in block:
            row(False, "README.md, Containers", f"no longer has {a_!r}")
        block = block.replace(a_, b_)
    if o.config:
        block = block.replace("docker run", f"install -m 0644 {o.config} {d}/etc/yelloweyed.json\ndocker run")
    docker("rm", "-f", "yelab2")
    r = subprocess.run(["bash", "-ec", block], capture_output=True, text=True)
    end = time.time() + 40
    logs = lambda: [f"{d}/log/{f}" for f in sorted(os.listdir(f"{d}/log")) if f.startswith("events-")] if os.path.isdir(f"{d}/log") else []
    while time.time() < end and not any('Reason' in open(f, errors="replace").read() for f in logs()):
        time.sleep(0.3)
    ok = r.returncode == 0 and bool(logs())
    row(ok, "the sensor in a container with three capabilities, as README.md has it, starts", "" if ok else (r.stderr + docker("logs", "yelab2").stderr)[-400:])
    subprocess.run(["/bin/true", "yelab-host"]); time.sleep(1.5)
    docker("stop", "-t", "15", "yelab2"); docker("rm", "-f", "yelab2")
    ev = [e for f in logs() for e in events(f)]
    e = next((e for e in ev if e["ActionType"] == "ProcessCreated" and "yelab-host" in e.get("ProcessCommandLine", "")), None)
    row(e and e.get("InitiatingProcessFileName"), "and reports a program of the host, with its parent", e and f"{e['ProcessCommandLine']} from {e.get('InitiatingProcessFileName')}")
    last = [json.loads(e["AdditionalFields"]) for e in ev if e["ActionType"] == "SensorHeartbeat"][-1:] or [{}]
    row(last[0].get("PidNamespace") == "host" and last[0].get("Reason") == "stop", "and ends in order", {k: last[0].get(k) for k in ("PidNamespace", "ProcLookups", "Reason", "KernelDropped")})

    # 3 without systemd
    text = open(f"{KIT}/INSTALL.md").read().split("## Without systemd", 1)[1].split("\n## ", 1)[0]
    setup, start = re.findall(r"```bash\n(.*?)```", text, re.S)
    for image, before in (("debian:12-slim", "true"), ("alpine:3", "apk add -q --no-cache setpriv shadow")):
        env = [x for v in ("https_proxy", "http_proxy") for x in ("-e", f"{v}={os.environ.get('HTTPS_PROXY', '')}")] if os.environ.get("HTTPS_PROXY") else []
        ca = ["-v", "/root/.ccr/ca-bundle.crt:/etc/ssl/certs/ca-certificates.crt:ro"] if os.path.exists("/root/.ccr/ca-bundle.crt") else []
        setup = re.sub(r"(?m)^(.*--doctor.*)$", r"\1 || [ $? = 3 ]", setup)        # 3: it runs, with warnings
        script = f"""set -e
{before}
cd /kit
{setup}
(sleep 8; /bin/true yelab-nosystemd; sleep 1; kill -TERM $(pidof yelloweyed)) &
{start.strip()}{' --config /c.json' if o.config else ''}
echo "ended $?"; stat -c 'file %a %U:%G' /var/log/yelloweye/events-*.json; grep -c yelab-nosystemd /var/log/yelloweye/events-*.json
"""
        r = docker("run", "--rm", "-i", "--pid", "host", "--network", "host", "--cap-add", "BPF", "--cap-add", "PERFMON", "--cap-add", "AUDIT_READ", *env, *ca, "-v", f"{KIT}:/kit:ro", *(["-v", f"{o.config}:/c.json:ro"] if o.config else []), image,
                   "sh", "-s", input=script, timeout=180)
        lines = r.stdout.strip().splitlines()[-3:]
        row(r.returncode == 0 and lines[0] == "ended 0" and lines[1] == "file 640 yelloweye:yelloweye-logreaders" and int(lines[2]) >= 1, f"INSTALL.md, without systemd, in {image}", " / ".join(lines) or r.stderr[-300:])
    print(f"{bad} wrong")
    subprocess.run(["rm", "-rf", d])
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
