#!/usr/bin/env python3
"""bench/sensorbench.py: what does the reference sensor cost, and does it lose anything?

LAB VM ONLY, as root. For each sensor configuration and each workload it starts a fresh
sensor, runs the workload ROUNDS times (bench/sysbench.c), stops the sensor and records:
  ns/op        median over the rounds, and the slowdown against the same workload with no sensor
  sensor CPU   CPU seconds used by ye-kern + yelloweyed per million operations
  accounting   kernel records submitted, dropped (ring full), rate limited, events written,
               every loss counter of the final heartbeat
With --progstat it repeats each workload once with kernel.bpf_stats_enabled=1 and reports the
average run time of each kernel program (that pass is slower; its ns/op is not reported).
With --audit-rules FILE it does the same with auditd and those rules in the sensor's place.

Usage: sudo python3 -I bench/sensorbench.py --bin ../sensor/bin [--rounds 5] [--progstat]
                                            [--only cfg,cfg] [--workloads w,w] [--out DIR]
                                            [--audit-rules FILE [--audit-root DIR --lib DIR]]

--audit-root and --lib: an auditd that was unpacked and not installed, and its libraries. The workloads
then run with the login id 1000, since most rules are about people who have logged in. While the other
configurations run, the one rule "-a never,task" is loaded: a kernel in which auditing was ever on does
some of the work for every system call of every process, with rules or without, until that rule is there.
"""
import argparse
import json
import os
import pathlib
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import time

# HERE: this directory, where sysbench.c and progstat.c are. TCK: clock ticks per second.
HERE = pathlib.Path(__file__).resolve().parent
TCK = os.sysconf("SC_CLK_TCK")

# The sensor configurations, from none to everything. The last one sets --wake-bytes 0, which
# leaves the wake-up of the reader to the kernel's rule for each record; the default wakes it
# once 64 KiB are waiting.
CONFIGS = [  # name, yelloweyed arguments (None: no sensor)
    ("no sensor", None),
    ("process", ["--modules", "process"]),
    ("process+network", ["--modules", "process,network"]),
    ("all modules (default)", []),
    ("all modules, no rate limit", ["--rate", "0"]),
    ("all modules, no rate limit, --verify-entry", ["--rate", "0", "--verify-entry"]),
    ("all modules, wake per record", ["--rate", "0", "--wake-bytes", "0"]),
]
# The workloads of sysbench.c with their sizes, and what each needs as its argument: an
# existing file, a directory, or the path of the true program.
WORKLOADS = [  # name, n, needs
    ("null", 3_000_000, ""),
    ("read", 2_000_000, ""),
    ("open", 500_000, "file"),
    ("opencreat", 500_000, "file"),
    ("create", 100_000, "dir"),
    ("connect", 20_000, ""),
    ("fork", 3_000, ""),
    ("exec", 3_000, "true"),
]


# cpu_of: user plus system CPU seconds of the given processes so far, from /proc/PID/stat.
def cpu_of(pids):
    total = 0.0
    for p in pids:
        try:
            f = pathlib.Path(f"/proc/{p}/stat").read_text().rsplit(")", 1)[1].split()
            total += (int(f[11]) + int(f[12])) / TCK
        except (OSError, IndexError, ValueError):
            pass
    return total


# children: the direct children of a process. For the daemon that is ye-kern.
def children(pid):
    try:
        return [int(x) for x in pathlib.Path(f"/proc/{pid}/task/{pid}/children").read_text().split()]
    except OSError:
        return []


# Sensor: one running sensor. The heartbeat is set to an hour, so there are only the start and
# the stop heartbeat, and the stop heartbeat carries the totals of the run. The constructor
# waits up to 15 s for the first heartbeat. stop() ends the sensor and returns the fields of
# its last heartbeat, the number of events, the bytes written and the events by type; then the
# sensor's directory is removed.
class Sensor:
    def __init__(self, bindir, args, work):
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="ev-", dir=work))
        self.log = open(self.dir / "stderr.log", "w")
        self.p = subprocess.Popen([str(bindir / "yelloweyed"), "--out-dir", str(self.dir / "events"), "--heartbeat", "1h", *args],
                                  stdout=subprocess.DEVNULL, stderr=self.log)
        deadline = time.time() + 15
        while time.time() < deadline:
            if self.p.poll() is not None:
                raise SystemExit(f"sensor exited at start: {(self.dir / 'stderr.log').read_text()}")
            if any(b'"SensorHeartbeat"' in f.read_bytes() for f in (self.dir / "events").glob("events-*.json")):
                break
            time.sleep(0.05)
        else:
            raise SystemExit("sensor did not start")
        self.pids = [self.p.pid, *children(self.p.pid)]

    def cpu(self):
        return cpu_of(self.pids)

    def stop(self):
        self.p.send_signal(signal.SIGTERM)
        try:
            self.p.wait(timeout=60)
        except subprocess.TimeoutExpired:
            self.p.kill()
        self.log.close()
        last, n, size = {}, 0, 0
        by = {}
        for f in sorted((self.dir / "events").glob("events-*.json")):
            data = f.read_bytes()
            size += len(data)
            for line in data.splitlines():
                n += 1
                e = json.loads(line)
                by[e["ActionType"]] = by.get(e["ActionType"], 0) + 1
                if e["ActionType"] == "SensorHeartbeat":
                    last = json.loads(e.get("AdditionalFields", "{}"))
        shutil.rmtree(self.dir, ignore_errors=True)
        return last, n, size, by


# Auditd: the same for auditd with a file of rules. Its events are counted by their serial numbers. The
# backlog is as large as the STIG's rules make it, and the flush is what auditd ships with.
class Auditd:
    def __init__(self, opts, work):
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="au-", dir=work))
        (self.dir / "plugins.d").mkdir(mode=0o700)
        (self.dir / "auditd.conf").write_text(
            f"local_events = yes\nwrite_logs = yes\nlog_file = {self.dir}/audit.log\nlog_format = RAW\nflush = INCREMENTAL_ASYNC\nfreq = 50\nmax_log_file = 4000\n"
            "max_log_file_action = IGNORE\nspace_left = 75\nspace_left_action = IGNORE\nadmin_space_left = 50\nadmin_space_left_action = IGNORE\n"
            f"disk_full_action = IGNORE\ndisk_error_action = IGNORE\nplugin_dir = {self.dir}/plugins.d\nq_depth = 2000\noverflow_action = IGNORE\n")
        os.chmod(self.dir / "auditd.conf", 0o600)
        self.ctl = opts.auditctl
        self.ctl("-D")
        self.p = subprocess.Popen([opts.audit_root + "/usr/sbin/auditd", "-n", "-c", str(self.dir)], env=opts.audit_env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1)
        self.ctl("-b", "8192")
        self.ctl("-e", "1")
        self.ctl("--reset-lost")
        for line in pathlib.Path(opts.audit_rules).read_text().splitlines():
            if line.startswith(("-a", "-w")):
                self.ctl(*line.split())
        kernel = [int(d.name) for d in pathlib.Path("/proc").iterdir() if d.name.isdigit() and self.comm(d) == "kauditd"]
        self.pids = [self.p.pid, *kernel]

    @staticmethod
    def comm(d):
        try:
            return (d / "comm").read_text().strip()
        except OSError:
            return ""

    def cpu(self):
        return cpu_of(self.pids)

    def stop(self):
        status = dict(x.split(None, 1) for x in self.ctl("-s").stdout.splitlines() if " " in x)
        self.ctl("-D")
        self.ctl("-a", "never,task")
        self.p.send_signal(signal.SIGTERM)
        self.p.wait(timeout=60)
        serials, size = set(), 0
        for f in self.dir.glob("audit.log*"):
            with open(f, "rb") as h:
                for line in h:
                    size += len(line)
                    serials.add(line.split(b"audit(", 1)[-1].split(b")", 1)[0])
        shutil.rmtree(self.dir, ignore_errors=True)
        return {"KernelDropped": int(status.get("lost", 0))}, len(serials), size, {}


def login_id():
    """In the child before the workload starts."""
    pathlib.Path("/proc/self/loginuid").write_text("1000")


# progstat runs the helper of that name and returns what it prints: run count and run time of
# every kernel program of the sensor. {} if the output is not JSON.
def progstat(tool):
    r = subprocess.run([str(tool)], capture_output=True, text=True, check=False)
    try:
        return json.loads(r.stdout)
    except ValueError:
        return {}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--rounds", type=int, default=5)
    ap.add_argument("--progstat", action="store_true")
    ap.add_argument("--only", default="")
    ap.add_argument("--workloads", default="")
    ap.add_argument("--scale", type=float, default=1.0, help="multiply every workload size")
    ap.add_argument("--out", default="")
    ap.add_argument("--label", default="")
    ap.add_argument("--audit-rules")
    ap.add_argument("--audit-root", default="")
    ap.add_argument("--lib", default="")
    a = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("sensorbench: run as root on a lab VM")
    configs, as_user = list(CONFIGS), None
    if a.audit_rules:
        a.audit_env = dict(os.environ, LD_LIBRARY_PATH=a.lib)
        a.auditctl = lambda *x: subprocess.run([a.audit_root + "/usr/sbin/auditctl", *x], env=a.audit_env, capture_output=True, text=True, check=False)
        if "No rules" not in a.auditctl("-l").stdout or subprocess.run(["pgrep", "-x", "auditd"], capture_output=True, check=False).returncode == 0:
            sys.exit("sensorbench: audit rules are loaded here, or auditd is running")
        a.auditctl("-a", "never,task")
        configs.append((f"auditd, {pathlib.Path(a.audit_rules).name}", Auditd))
        as_user = login_id
    bindir = pathlib.Path(a.bin).resolve()
    # A private work directory. sysbench has to build; progstat is only needed for --progstat and
    # may fail to build where libbpf's headers are missing.
    work = pathlib.Path(tempfile.mkdtemp(prefix="yebench-"))
    os.chmod(work, 0o700)
    for src in ("sysbench", "progstat"):
        libs = ["-lbpf", "-lelf", "-lz"] if src == "progstat" else []
        r = subprocess.run(["gcc", "-O2", "-o", str(work / src), str(HERE / f"{src}.c"), *libs], capture_output=True, text=True, check=False)
        if r.returncode and src == "sysbench":
            sys.exit(f"sensorbench: cannot build {src}: {r.stderr}")
    # The file, the directory and the program that the workloads take as their argument.
    (work / "file").write_text("x")
    (work / "dir").mkdir()
    true = shutil.which("true") or "/bin/true"
    argfor = {"file": str(work / "file"), "dir": str(work / "dir"), "true": true, "": ""}
    only = {x for x in re.split(r",(?! )", a.only) if x}     # the names have commas themselves, with a space behind
    wl = {x for x in a.workloads.split(",") if x}
    results, base = [], {}
    stats_path = pathlib.Path("/proc/sys/kernel/bpf_stats_enabled")
    try:
        # Every configuration with every workload. Each pair gets a sensor of its own, so that the
        # counters of the final heartbeat belong to that workload alone.
        for cname, cargs in configs:
            if only and cname not in only and cname != "no sensor" and cargs is not Auditd:
                continue
            for wname, n, need in WORKLOADS:
                if wl and wname not in wl:
                    continue
                n = max(1, int(n * a.scale))
                cmd = [str(work / "sysbench"), wname, str(n)] + ([argfor[need]] if need else [])
                sensor = Auditd(a, work) if cargs is Auditd else Sensor(bindir, cargs, work) if cargs is not None else None
                # The sensor's CPU time is read before and after the rounds. The 0.3 s before the second
                # reading give it time for what is still on its way.
                c0 = sensor.cpu() if sensor else 0.0
                runs = []
                for _ in range(a.rounds):
                    r = subprocess.run(cmd, capture_output=True, text=True, check=False, preexec_fn=as_user)
                    try:
                        runs.append(json.loads(r.stdout))
                    except ValueError:
                        sys.exit(f"sensorbench: {' '.join(cmd)} failed: {r.stdout} {r.stderr}")
                time.sleep(0.3)
                c1 = sensor.cpu() if sensor else 0.0
                row = {"config": cname, "workload": wname, "n": n, "rounds": a.rounds,
                       "ns_per_op": statistics.median(x["ns_per_op"] for x in runs),
                       "ns_min": min(x["ns_per_op"] for x in runs), "ns_max": max(x["ns_per_op"] for x in runs),
                       "incomplete": sum(1 for x in runs if x["done"] != x["n"])}
                if sensor:
                    hb, lines, size, by = sensor.stop()
                    ops = n * a.rounds
                    row.update({"sensor_cpu_per_mop": (c1 - c0) / ops * 1e6, "events": lines, "bytes": size, "by_action": by, "heartbeat": hb})
                    # The optional pass with kernel.bpf_stats_enabled=1: a second sensor, the workload once, and
                    # the difference between two progstat readings gives the runs and the average time of each
                    # program. The switch is set back to 0 at once, and again in the finally block below.
                    if a.progstat and cargs is not Auditd and stats_path.exists() and (work / "progstat").exists():
                        s2 = Sensor(bindir, cargs, work)
                        stats_path.write_text("1")
                        p0 = progstat(work / "progstat")
                        subprocess.run(cmd, capture_output=True, check=False)
                        p1 = progstat(work / "progstat")
                        stats_path.write_text("0")
                        s2.stop()
                        row["programs"] = {k: {"runs": v["run_cnt"] - p0.get(k, {}).get("run_cnt", 0),
                                               "avg_ns": (v["run_time_ns"] - p0.get(k, {}).get("run_time_ns", 0)) /
                                               max(1, v["run_cnt"] - p0.get(k, {}).get("run_cnt", 0)),
                                               "verified_insns": v["verified_insns"], "jited_len": v["jited_len"]}
                                           for k, v in p1.items() if v["run_cnt"] - p0.get(k, {}).get("run_cnt", 0) > 0}
                # The "no sensor" row of a workload is the base that every other row of that workload is
                # compared with.
                if cargs is None:
                    base[wname] = row["ns_per_op"]
                row["slowdown"] = row["ns_per_op"] / base[wname] if base.get(wname) else None
                results.append(row)
                extra = ""
                if sensor:
                    hb = row["heartbeat"]
                    extra = (f"  +{row['ns_per_op'] - base.get(wname, 0):.0f} ns  cpu/Mop {row['sensor_cpu_per_mop']:.2f}s  events {row['events']}"
                             f"  sub {hb.get('KernelSubmitted')} drop {hb.get('KernelDropped')} rate {hb.get('RateLimited')}")
                print(f"{cname:32s} {wname:10s} {row['ns_per_op']:10.1f} ns/op  x{row['slowdown'] or 1:.3f}{extra}", flush=True)
    finally:
        if stats_path.exists():
            try:
                stats_path.write_text("0")
            except OSError:
                pass
        if a.audit_rules:
            a.auditctl("-D")
            a.auditctl("-e", "0")
        shutil.rmtree(work, ignore_errors=True)
    # The report: a JSON file with every row, and a Markdown table.
    if a.out:
        out = pathlib.Path(a.out)
        out.mkdir(parents=True, exist_ok=True)
        tag = a.label or "sensorbench"
        (out / f"{tag}.json").write_text(json.dumps({"label": a.label, "uname": os.uname().release, "cpus": os.cpu_count(), "rows": results}, indent=1))
        md = [f"# Sensor cost: {a.label or bindir}", "", f"Kernel {os.uname().release}, {os.cpu_count()} CPUs, median of {a.rounds} rounds.", "",
              "| Configuration | Workload | ns/op | vs no sensor | added ns/op | sensor CPU s per 1M ops | events written | kernel submitted | ring-full drops | rate limited |",
              "|---|---|---|---|---|---|---|---|---|---|"]
        for r in results:
            hb = r.get("heartbeat", {})
            md.append(f"| {r['config']} | {r['workload']} | {r['ns_per_op']:.0f} | {'x%.3f' % r['slowdown'] if r['slowdown'] else ''} | "
                      f"{r['ns_per_op'] - base.get(r['workload'], r['ns_per_op']):.0f} | {'%.2f' % r['sensor_cpu_per_mop'] if 'sensor_cpu_per_mop' in r else ''} | "
                      f"{r.get('events', '')} | {hb.get('KernelSubmitted', '')} | {hb.get('KernelDropped', '')} | {hb.get('RateLimited', '')} |")
        if any("programs" in r for r in results):
            md += ["", "## Kernel program run time (kernel.bpf_stats_enabled=1; includes about 20 to 40 ns of timing overhead per run)", "",
                   "| Configuration | Workload | Program | Runs | Average ns per run | Verifier instructions | JIT bytes |", "|---|---|---|---|---|---|---|"]
            for r in results:
                for k, v in sorted(r.get("programs", {}).items()):
                    md.append(f"| {r['config']} | {r['workload']} | {k} | {v['runs']} | {v['avg_ns']:.0f} | {v['verified_insns']} | {v['jited_len']} |")
        (out / f"{tag}.md").write_text("\n".join(md) + "\n")
        print(f"sensorbench: wrote {out}/{tag}.md and .json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
