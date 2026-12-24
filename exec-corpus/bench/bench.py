#!/usr/bin/env python3
"""bench/bench.py: what does each exec observer cost, and what does it drop, under an exec storm?

LAB VM ONLY, as root. For every observer configuration it runs execstorm (fork + execv of a
uniquely named copy of /usr/bin/true, N times) RUNS times and records:
  rate       execs per second the storm achieved (median of runs)
  slowdown   rate relative to no observer
  hook cost  extra child sys time per exec vs no observer (in-kernel work on the exec path)
  observer   CPU used by the observer's own processes (auditd + kauditd, bpftrace, python)
  busy       whole-system busy CPU from /proc/stat
  captured   events of this run the observer actually wrote, and what it says it lost
Host changes (audit rule and backlog limit, /etc/ld.so.preload and /etc/snoopy.ini, a tracefs
mount) are restored on exit, Ctrl-C and SIGTERM. The audit configurations write roughly 1 KB of
audit log per exec and rotate the audit logs.

Usage: sudo python3 -I bench/bench.py [--n 10000] [--runs 3] [--only name,name]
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
import time

# HERE: this directory. KIT: the corpus directory above it (lib/, dev/). TCK: clock ticks per
# second, the unit of the CPU times in /proc.
HERE = pathlib.Path(__file__).resolve().parent
KIT = HERE.parent
TCK = os.sysconf("SC_CLK_TCK")


# run: a command with its output captured. A non-zero exit is not an exception.
def run(*a, **k):
    return subprocess.run(list(a), capture_output=True, text=True, check=False, **k)


def die(msg):
    sys.exit(f"bench: {msg}")


def secure_base():
    """Reuse lib/xcbase.sh: validated root-owned XC_BASE, fresh private bench directory."""
    r = run("bash", "-c", '. "$1"; xc_secure_base create; xc_fresh_dir "$XC_BASE/bench"', "_", str(KIT / "lib/xcbase.sh"))
    if r.returncode:
        die(r.stderr.strip())
    return pathlib.Path(r.stdout.strip())


# proc_cpu: user plus system CPU seconds the given processes have used so far, from
# /proc/PID/stat. The fields are counted from the closing parenthesis of the command name,
# because a name can contain spaces. A process that is gone counts as 0.
def proc_cpu(pids):
    total = 0.0
    for p in pids:
        try:
            f = pathlib.Path(f"/proc/{p}/stat").read_text().rsplit(")", 1)[1].split()
            total += (int(f[11]) + int(f[12])) / TCK          # utime, stime
        except (OSError, IndexError, ValueError):
            pass
    return total


# sys_busy: CPU seconds the whole system has been busy since boot, from the first line of
# /proc/stat: everything but idle and iowait.
def sys_busy():
    f = [int(x) for x in pathlib.Path("/proc/stat").read_text().splitlines()[0].split()[1:]]
    return (sum(f[:8]) - f[3] - f[4]) / TCK                     # all but idle and iowait


# children: the direct children of a process (of its main thread), from /proc.
def children(pid):
    try:
        return [int(x) for x in pathlib.Path(f"/proc/{pid}/task/{pid}/children").read_text().split()]
    except OSError:
        return []


# wait_for: wait until a file contains a text; gives up when the process that should write it
# has ended, or after the timeout.
def wait_for(path, needle, proc, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        if path.exists() and needle in path.read_text(errors="replace"):
            return True
        if proc.poll() is not None:
            return False
        time.sleep(0.25)
    return False


# stop: SIGINT, on which bpftrace prints its maps and exits. SIGKILL if that takes more than a
# minute.
def stop(proc, timeout=60):
    if proc and proc.poll() is None:
        proc.send_signal(signal.SIGINT)
        try:
            proc.wait(timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


class HostState:
    """Snapshot of everything the benchmark may change, restored exactly once."""

    # What is saved: the two files a snoopy deployment touches (content and mode, or the fact that
    # the file did not exist), the audit backlog limit, the keys of the audit rules this run adds,
    # and whether tracefs had to be mounted.
    def __init__(self, work):
        self.work, self.saved, self.restored = work, {}, False
        for f in ("/etc/ld.so.preload", "/etc/snoopy.ini"):
            p = pathlib.Path(f)
            self.saved[f] = (p.read_bytes(), p.stat().st_mode & 0o7777) if p.exists() else None
        st = run("auditctl", "-s").stdout
        m = re.search(r"^backlog_limit (\d+)", st, re.MULTILINE)
        self.backlog = int(m.group(1)) if m else None
        self.audit_keys = set()
        self.mounted = None
        if not pathlib.Path("/sys/kernel/tracing/events").is_dir() and \
                run("mount", "-t", "tracefs", "nodev", "/sys/kernel/tracing").returncode == 0:
            self.mounted = "/sys/kernel/tracing"

    # restore_files puts the two files back as they were, each through a temporary file and a
    # rename, so that no process ever reads a half-written /etc/ld.so.preload.
    def restore_files(self):
        for f, v in self.saved.items():
            p = pathlib.Path(f)
            if v is None:
                p.unlink(missing_ok=True)
            else:
                tmp = p.with_name(p.name + ".bench.tmp")
                tmp.write_bytes(v[0])
                os.chmod(tmp, v[1])
                os.replace(tmp, p)

    # restore undoes everything, once. It is called at the end of main and from the signal handler.
    def restore(self):
        if self.restored:
            return
        self.restored = True
        self.restore_files()
        for k in self.audit_keys:
            run("auditctl", "-D", "-k", k)
        if self.backlog is not None:
            run("auditctl", "-b", str(self.backlog))
        if self.mounted:
            run("umount", self.mounted)


# audit_lost: the kernel's count of audit records it had to drop (the "lost" line of
# auditctl -s).
def audit_lost():
    m = re.search(r"^lost (\d+)", run("auditctl", "-s").stdout, re.MULTILINE)
    return int(m.group(1)) if m else 0


# audit_pids: auditd, as the kernel knows it, and the kauditd kernel thread. Their CPU time is
# the audit observer's.
def audit_pids():
    st = run("auditctl", "-s").stdout
    m = re.search(r"^pid (\d+)", st, re.MULTILINE)
    pids = [int(m.group(1))] if m and m.group(1) != "0" else []
    return pids + [int(x) for x in run("pgrep", "-x", "kauditd").stdout.split()]


# ---- observers: start(ctx) -> (pids to meter, handle); finish(ctx, handle) -> (captured, lost) ----

# The baseline: nothing observes.
def obs_none():
    return {"name": "no observer", "start": lambda c: ([], None), "finish": lambda c, h: (None, None)}


# auditd with one rule for execve and execveat, under a given backlog limit (the kernel's
# queue of records that wait for auditd). The rule carries a key of this run, by which it is
# removed and searched for. The time is noted for ausearch, one second before the rule goes
# in. finish counts the SYSCALL records that name this run's target, and how much the kernel's
# lost counter grew.
def obs_audit(backlog):
    def start(c):
        if not re.search(r"^enabled 1", run("auditctl", "-s").stdout, re.MULTILINE) or not audit_pids()[:1]:
            raise RuntimeError("kernel audit not enabled with a running auditd")
        run("auditctl", "-b", str(backlog))
        key = f"bench{os.getpid()}"
        c["host"].audit_keys.add(key)
        c["audit_ts"] = (time.strftime("%x", time.localtime()), time.strftime("%H:%M:%S"))
        time.sleep(1)
        if run("auditctl", "-a", "always,exit", "-F", "arch=b64", "-S", "execve,execveat", "-k", key).returncode:
            raise RuntimeError("could not add audit rule")
        return audit_pids(), {"key": key, "lost0": audit_lost()}

    def finish(c, h):
        time.sleep(2)                       # let auditd drain its queue
        run("auditctl", "-D", "-k", h["key"])
        c["host"].audit_keys.discard(h["key"])
        lost = audit_lost() - h["lost0"]
        r = subprocess.run(["ausearch", "--raw", "-m", "SYSCALL", "-k", h["key"], "-ts", *c["audit_ts"]],
                           capture_output=True, text=True, errors="replace", env=dict(os.environ, LC_ALL="C"), check=False)
        return sum(1 for ln in r.stdout.splitlines() if ln.startswith("type=SYSCALL") and c["tag"] in ln), lost

    return {"name": f"auditd, execve rule, backlog_limit {backlog}", "start": start, "finish": finish}


# A bpftrace script as the observer. bpftrace says "Lost N events" when its buffer overflowed;
# those numbers are added up. For the counting script the number captured is the map entry of
# this run's target; for the printing script it is the number of lines that name the target.
def obs_bpftrace(script, label):
    def start(c):
        out = c["work"] / f"bt-{c['tag']}.log"
        text = (HERE / script).read_text()
        v = re.search(r"(\d+)\.(\d+)", subprocess.run(["bpftrace", "--version"], capture_output=True, text=True).stdout)
        if v and (int(v[1]), int(v[2])) < (0, 19):      # before 0.19 a tracepoint argument is written args->name
            text = text.replace("args.", "args->")
        (c["work"] / script).write_text(text)
        with open(c["work"] / f"bt-{c['tag']}.err", "w") as err:
            p = subprocess.Popen(["bpftrace", str(c["work"] / script), "-o", str(out)], stdout=subprocess.DEVNULL, stderr=err)
        if not wait_for(out, "Attaching", p):
            raise RuntimeError("bpftrace did not attach")
        time.sleep(1)
        return [p.pid], {"p": p, "out": out}

    def finish(c, h):
        stop(h["p"])
        text = h["out"].read_text(errors="replace") + (c["work"] / f"bt-{c['tag']}.err").read_text(errors="replace")
        lost = sum(int(x) for x in re.findall(r"Lost (\d+) events", text))
        if script == "bpf_count.bt":
            m = re.search(r"@execs\[[^\]]*" + re.escape(c["tag"]) + r"\]: (\d+)", text)
            return (int(m.group(1)) if m else 0), lost
        return sum(1 for ln in text.splitlines() if c["tag"] in ln), lost

    return {"name": label, "start": start, "finish": finish}


# snoopy, deployed for the run through /etc/ld.so.preload, with its output redirected into a
# file of the run by /etc/snoopy.ini. Refused if snoopy is deployed on this host already. Both
# files are written through a rename and are put back in finish. snoopy has no process of its
# own, so there is nothing to meter, and it reports no loss.
def obs_snoopy():
    def start(c):
        libs = sorted(p for d in ("/usr/lib", "/usr/lib64") if pathlib.Path(d).is_dir() for p in pathlib.Path(d).rglob("libsnoopy.so"))
        if not libs:
            raise RuntimeError("snoopy not installed")
        if c["host"].saved["/etc/ld.so.preload"] and b"libsnoopy" in c["host"].saved["/etc/ld.so.preload"][0]:
            raise RuntimeError("snoopy already deployed on this host; not redirecting it")
        log = c["work"] / f"snoopy-{c['tag']}.log"
        ini = pathlib.Path("/etc/snoopy.ini")
        tmp = ini.with_name("snoopy.ini.bench.tmp")
        tmp.write_text(f"[snoopy]\noutput = file:{log}\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, ini)
        pre = pathlib.Path("/etc/ld.so.preload")
        old = (c["host"].saved["/etc/ld.so.preload"] or (b"", 0))[0].decode()
        tmp = pre.with_name("ld.so.preload.bench.tmp")
        tmp.write_text("".join(f"{x}\n" for x in old.splitlines() if "libsnoopy" not in x) + f"{libs[0]}\n")
        os.chmod(tmp, 0o644)
        os.replace(tmp, pre)
        return [], {"log": log}

    def finish(c, h):
        c["host"].restore_files()           # put preload/ini back right away
        text = h["log"].read_text(errors="replace") if h["log"].exists() else ""
        return sum(1 for ln in text.splitlines() if c["tag"] in ln), None

    return {"name": "snoopy via /etc/ld.so.preload", "start": start, "finish": finish}


# The fixture sensor of dev/: a bpftrace child whose output a Python process turns into JSON
# lines. Both processes are metered.
def obs_fixture():
    def start(c):
        d = c["work"] / f"fixture-{c['tag']}"
        with open(c["work"] / f"fixture-{c['tag']}.err", "w") as err:
            p = subprocess.Popen([sys.executable, "-I", str(KIT / "dev/fixture_sensor.py"), "--dir", str(d)],
                                 stdout=subprocess.DEVNULL, stderr=err)
        for _ in range(60):                 # bpftrace child started, then give it time to attach
            if children(p.pid) or p.poll() is not None:
                break
            time.sleep(0.25)
        time.sleep(5)
        if p.poll() is not None or not children(p.pid):
            raise RuntimeError("fixture sensor did not start")
        return [p.pid, *children(p.pid)], {"p": p, "dir": d}

    def finish(c, h):
        time.sleep(2)
        h["p"].send_signal(signal.SIGTERM)
        try:
            h["p"].wait(60)
        except subprocess.TimeoutExpired:
            h["p"].kill()
        n = sum(1 for f in h["dir"].glob("events-*.json") for ln in f.read_text(errors="replace").splitlines() if c["tag"] in ln)
        err = (c["work"] / f"fixture-{c['tag']}.err").read_text(errors="replace")
        lost = sum(int(x) for x in re.findall(r"Lost (\d+) events", err)) or None
        return n, lost

    return {"name": "fixture sensor (bpftrace -> python -> JSONL)", "start": start, "finish": finish}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--n", type=int, default=10000)
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--only", default="")
    ap.add_argument("--workers", type=int, default=1, help="parallel exec loops (default 1; try the CPU count)")
    a = ap.parse_args()
    if os.geteuid() != 0:
        die("run as root on a lab VM")
    for b in ("gcc", "bpftrace", "auditctl", "ausearch"):
        if not shutil.which(b):
            die(f"{b} is required")
    work = secure_base()
    storm = work / "execstorm"
    if run("gcc", "-O2", "-o", str(storm), str(HERE / "execstorm.c")).returncode:
        die("cannot build execstorm")
    host = HostState(work)

    # A signal restores the host first and ends the run after that.
    def on_signal(signum, _frame):
        host.restore()
        sys.exit(128 + signum)
    signal.signal(signal.SIGTERM, on_signal)
    signal.signal(signal.SIGINT, on_signal)

    # The observers, in the order of the result table. --only keeps those whose name contains one
    # of the given words. The baseline always runs: every other row is relative to it.
    observers = [obs_none(), obs_audit(64), obs_audit(8192),
                 obs_bpftrace("bpf_printf.bt", "eBPF printf per exec (bpftrace, perf buffer)"),
                 obs_bpftrace("bpf_count.bt", "eBPF in-kernel count only (bpftrace map)"), obs_snoopy(), obs_fixture()]
    if a.only:
        keep = [x.strip().lower() for x in a.only.split(",")]
        observers = [o for o in observers if any(k in o["name"].lower() for k in keep) or o["name"] == "no observer"]
    results = []
    try:
        for o in observers:
            runs = []
            # Every run gets a tag, and a copy of /usr/bin/true under that name. The events of one run can
            # then be told from everything else on the host by the file name alone.
            for i in range(a.runs):
                tag = f"bench-{os.getpid()}-{len(results)}-{i}"
                target = work / tag
                shutil.copy2("/usr/bin/true", target)
                ctx = {"work": work, "tag": tag, "host": host}
                try:
                    pids, h = o["start"](ctx)
                except RuntimeError as e:
                    runs = [{"skipped": str(e)}]
                    break
                # The storm, between two readings of the observer's CPU time and of the system's busy time.
                cpu0, busy0 = proc_cpu(pids), sys_busy()
                r = json.loads(run(str(storm), str(target), str(a.n), str(a.workers)).stdout)
                r["observer_cpu"], r["busy"] = proc_cpu(pids) - cpu0, sys_busy() - busy0
                r["captured"], r["lost"] = o["finish"](ctx, h)
                runs.append(r)
                target.unlink()
                print(f"{o['name']:<48} run {i + 1}: {a.n / r['elapsed']:7.0f}/s captured={r['captured']} lost={r['lost']}", flush=True)
            results.append({"observer": o["name"], "runs": runs})
    finally:
        host.restore()

    # base: the children's system time per exec without an observer. What a row has above that is
    # the time its hook adds to every exec, inside the kernel.
    base = next((statistics.median(x["child_sys"] / a.n for x in r["runs"]) for r in results
                 if r["observer"] == "no observer" and "skipped" not in r["runs"][0]), 0)
    base_rate = next((statistics.median(a.n / x["elapsed"] for x in r["runs"]) for r in results if r["observer"] == "no observer"), None)
    lines = [(f"Exec storm: fork + execv of /usr/bin/true, {a.n} execs per run in {a.workers} parallel loop(s), {a.runs} runs per row "
              f"(median rate; mean CPU). {os.cpu_count()} CPUs, kernel {os.uname().release}."), "",
             ("Extra in-kernel time is the children's sys time per exec minus the no-observer row: the cost every "
              "process pays on the exec path. Observer CPU is the observer's own processes. System busy includes both."), "",
             "| Observer | Execs/s | vs none | Extra in-kernel time per exec | Observer CPU per 1k execs | System busy per 1k execs | Captured of N | Lost (reported) |",
             "|---|---|---|---|---|---|---|---|"]
    for r in results:
        rs = r["runs"]
        if "skipped" in rs[0]:
            lines.append(f"| {r['observer']} | skipped: {rs[0]['skipped']} | | | | | | |")
            continue
        rate = statistics.median(a.n / x["elapsed"] for x in rs)
        extra = statistics.median(x["child_sys"] / a.n for x in rs) - base
        obs = statistics.mean(x["observer_cpu"] for x in rs) / a.n * 1000
        busy = statistics.mean(x["busy"] for x in rs) / a.n * 1000
        cap = [x["captured"] for x in rs]
        lost = [x["lost"] for x in rs]
        lines.append(f"| {r['observer']} | {rate:,.0f} | {rate / base_rate:.2f}x | "
                     f"{'' if r['observer'] == 'no observer' else f'{extra * 1e6:+.0f} us'} | {obs * 1000:.0f} ms | {busy * 1000:.0f} ms | "
                     f"{'n/a' if cap[0] is None else ', '.join(str(x) for x in cap)} | "
                     f"{'n/a' if lost[0] is None else ', '.join(str(x) for x in lost)} |")
    text = "\n".join(lines)
    (work / "results.md").write_text(text + "\n")
    (work / "results.json").write_text(json.dumps({"n": a.n, "runs": a.runs, "workers": a.workers, "results": results}, indent=2))
    print("\n" + text)
    print(f"\n(results in {work})")


if __name__ == "__main__":
    main()
