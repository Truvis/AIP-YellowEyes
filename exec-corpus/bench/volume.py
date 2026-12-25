#!/usr/bin/env python3
"""bench/volume.py: how much each profile writes about the same work.

The work is done once, with the profile verbose, and the records of the kernel side are kept.
Then the daemon reads them again with each profile, so the numbers are about one and the same
activity. Only events of the work itself are counted, by the tree of its processes: what else runs
on the host does not matter. With --audit-rules auditd runs at the same time with those rules, and
the size of its log is counted the same way.

  sudo python3 -I exec-corpus/bench/volume.py --out /root/vol [--sensor sensor/bin] [--json FILE]
       [--audit-rules FILE --audit-root DIR --lib DIR]        (as for auditd/compare.py)
"""
import argparse
import collections
import glob
import gzip
import json
import os
import re
import signal
import socket
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
NAMES = ("minimal", "balanced", "verbose, detail basic", "verbose")
CONF = {"minimal": {"profile": "minimal"}, "balanced": {"profile": "balanced"}, "verbose, detail basic": {"profile": "verbose", "detail": "basic"}, "verbose": {"profile": "verbose"}}


def sh(cmd, d):
    subprocess.run(["sh", "-c", cmd], cwd=d, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def connections(d):
    s = socket.create_server(("127.0.0.1", 0), backlog=512)
    t = threading.Thread(target=lambda: [s.accept()[0].close() for _ in range(500)])
    t.start()
    for _ in range(500):
        socket.create_connection(s.getsockname()).close()
    t.join()


WORK = {
    "unpack 500 files and delete them": lambda d: sh("tar xf ../in.tar && rm -r t", d),
    "compile and link 10 C files": lambda d: sh("for i in 0 1 2 3 4 5 6 7 8 9; do echo \"int f$i(void){return $i;}\" > f$i.c; cc -O2 -c f$i.c; done; echo 'int main(){return 0;}' > m.c; cc -o m m.c f*.o", d),
    "100 commands of a shell script": lambda d: sh("i=0; while [ $i -lt 25 ]; do id -u; date +%s; grep root /etc/passwd | cut -d: -f1; i=$((i+1)); done", d),
    "500 TCP connections, both ends": connections,
}


def do_work(d):
    for i, (name, f) in enumerate(WORK.items()):
        w = f"{d}/w{i}"
        os.mkdir(w)
        pid = os.fork()
        if not pid:
            os.setsid()
            try:
                f(w)
            except BaseException as e:
                print(e, file=sys.stderr)
                os._exit(1)
            os._exit(0)
        print(json.dumps([pid, name, os.waitpid(pid, 0)[1]]), flush=True)


def measure(path, roots):
    """root pid -> (events, bytes, bytes gzipped, event types), and which process belongs to which root"""
    owner, out = {p: p for p in roots}, {p: [0, 0, [], collections.Counter()] for p in roots}
    for name in sorted(glob.glob(path + "/events-*.json")):
        for line in open(name, "rb"):
            e = json.loads(line)
            a, pp = e.get("InitiatingProcessId"), e.get("InitiatingProcessParentId")
            if a not in owner and pp in owner:
                owner[a] = owner[pp]
            pid = a if a is not None else e.get("ProcessId")
            if e["ActionType"] == "ProcessCreated" and e.get("ProcessId") not in owner and pid in owner:
                owner[e["ProcessId"]] = owner[pid]
            if e["ActionType"] == "ProcessExited":
                pid = e.get("ProcessId")
            if pid in owner:
                o = out[owner[pid]]
                o[0] += 1
                o[1] += len(line)
                o[2].append(line)
                o[3][e["ActionType"]] += 1
    return {p: (n, b, len(gzip.compress(b"".join(ls), 6)), c) for p, (n, b, ls, c) in out.items()}, owner


def audit_size(path, owner):
    """The records of auditd that belong to the work, by the serial number they share."""
    serial, size, count = {}, collections.Counter(), collections.Counter()
    lines = [x for n in sorted(glob.glob(path + "/audit.log*")) for x in open(n, errors="replace")]
    for x in lines:
        m = re.search(r"audit\([\d.]+:(\d+)\).* pid=(\d+)", x)
        if m:
            p = int(m[2])
            if p in owner and " key=(null)" not in x:
                serial[m[1]] = owner[p]
                count[owner[p]] += 1
    for x in lines:
        m = re.search(r"audit\([\d.]+:(\d+)\)", x)
        if m and m[1] in serial:
            size[serial[m[1]]] += len(x)
    return size, count


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out")
    ap.add_argument("--sensor", default=HERE + "/../../sensor/bin")
    ap.add_argument("--json")
    ap.add_argument("--audit-rules")
    ap.add_argument("--audit-root", default="")
    ap.add_argument("--lib")
    ap.add_argument("--work", help=argparse.SUPPRESS)
    o = ap.parse_args()
    if o.work:
        return do_work(o.work)
    if os.geteuid() or not o.out:
        ap.error("run as root, with --out")
    out = os.path.abspath(o.out)
    os.makedirs(out, mode=0o700)
    os.makedirs(f"{out}/in/t")
    os.mkdir(f"{out}/work")
    for i in range(500):
        with open(f"{out}/in/t/file{i}.txt", "w") as f:
            f.write("x" * (i % 97))
    subprocess.run(["tar", "cf", f"{out}/work/in.tar", "-C", f"{out}/in", "t"], check=True)
    for n in NAMES:
        with open(f"{out}/{n}.json", "w") as f:
            json.dump(CONF[n], f)
    procs, ctl = [], None
    if o.audit_rules:
        env = dict(os.environ, LD_LIBRARY_PATH=o.lib or "")
        ctl = lambda *a: subprocess.run([o.audit_root + "/usr/sbin/auditctl", *a], env=env, capture_output=True, text=True)
        if "No rules" not in ctl("-l").stdout or subprocess.run(["pgrep", "-x", "auditd"], capture_output=True).returncode == 0:
            sys.exit("volume: audit rules are loaded here, or auditd is running")
        for d in ("audit", "conf/plugins.d"):
            os.makedirs(f"{out}/{d}", mode=0o700)
        with open(out + "/conf/auditd.conf", "w") as f:
            f.write(f"local_events = yes\nwrite_logs = yes\nlog_file = {out}/audit/audit.log\nlog_format = RAW\nflush = NONE\nmax_log_file = 500\nmax_log_file_action = IGNORE\n"
                    f"space_left = 75\nspace_left_action = IGNORE\nadmin_space_left = 50\nadmin_space_left_action = IGNORE\ndisk_full_action = IGNORE\ndisk_error_action = IGNORE\n"
                    f"plugin_dir = {out}/conf/plugins.d\nq_depth = 2000\noverflow_action = IGNORE\n")
        os.chmod(out + "/conf/auditd.conf", 0o600)
    try:
        if ctl:
            procs.append(subprocess.Popen([o.audit_root + "/usr/sbin/auditd", "-n", "-c", out + "/conf"], env=env))
            time.sleep(1)
            ctl("-b", "65536"), ctl("-e", "1")
            for line in open(o.audit_rules):
                if line.startswith(("-a", "-w")):
                    ctl(*line.split())
        # --rate 0: no limit, so that nothing of the work is missing.
        procs.append(subprocess.Popen([o.sensor + "/yelloweyed", "--config", f"{out}/verbose.json", "--out-dir", f"{out}/live", "--rate", "0", "--record", f"{out}/frames"], stderr=open(out + "/sensor.log", "w")))
        for _ in range(100):
            if "started:" in open(out + "/sensor.log").read():
                break
            time.sleep(0.1)
        else:
            sys.exit("volume: the sensor did not start: " + open(out + "/sensor.log").read())
        time.sleep(1)
        r = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "--work", out + "/work"], stdout=subprocess.PIPE, text=True,
                           preexec_fn=(lambda: open("/proc/self/loginuid", "w").write("1000")) if ctl else None)
        time.sleep(2)
    finally:
        if ctl:
            ctl("-D"), ctl("-e", "0")
        for p in procs[::-1]:
            p.send_signal(signal.SIGTERM)
            p.wait(30)
    roots = {p: n for p, n, st in map(json.loads, r.stdout.splitlines()) if st == 0}
    if len(roots) != len(WORK):
        sys.exit("volume: some of the work failed")
    res = {}
    for n in NAMES:
        d = f"{out}/replay-{n.replace(', ', '-').replace(' ', '-')}"
        subprocess.run([o.sensor + "/yelloweyed", "--config", f"{out}/{n}.json", "--out-dir", d, "--frames", out + "/frames"], check=True, stderr=subprocess.DEVNULL)
        res[n], owner = measure(d, roots)
    if ctl:
        size, count = audit_size(out + "/audit", owner)
    print("| Work | " + " | ".join(NAMES) + (" | auditd with these rules |" if ctl else " |"))
    print("|---" * (len(NAMES) + 1 + bool(ctl)) + "|")
    kb = lambda b: f"{b / 1024:.0f} KB"
    for p, name in roots.items():
        row = [f"{res[n][p][0]} events, {kb(res[n][p][1])} ({kb(res[n][p][2])} gzipped)" for n in NAMES]
        print(f"| {name} | " + " | ".join(row) + (f" | {count[p]} events, {kb(size[p])} |" if ctl else " |"))
    total = {n: (sum(v[0] for v in res[n].values()), sum(v[1] for v in res[n].values())) for n in NAMES}
    print("| one event on average | " + " | ".join(f"{b // max(e, 1)} bytes" for e, b in total.values()) + (f" | {sum(size.values()) // max(sum(count.values()), 1)} bytes |" if ctl else " |"))
    if o.json:
        with open(o.json, "w") as f:
            json.dump({n: {roots[p]: {"events": v[0], "bytes": v[1], "gzip": v[2], "types": v[3]} for p, v in r.items()} for n, r in res.items()}, f, indent=1)


if __name__ == "__main__":
    sys.exit(main())
