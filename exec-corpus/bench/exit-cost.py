#!/usr/bin/env python3
"""bench/exit-cost.py: how long does the system call program of the sensor run for one call?

syscall-tax.py measures from outside and sees a few nanoseconds only on a quiet machine. This asks
the kernel instead: with kernel.bpf_stats_enabled it adds up the run time of every BPF program. The
difference before and after 40,000 calls, divided by the number of runs, is the time for one call.
Three loads: null (a call the sensor has no interest in), open (a file opened for reading) and
opencreat (a file created and deleted). Several builds of the sensor are measured in turns, so that
a slow phase of the machine hits all of them. The lowest value of a build is the least disturbed one.

The measurement itself (reading the clock twice) is in every figure, so compare builds with each
other and take no figure by itself for the cost.

Usage: sudo python3 -I bench/exit-cost.py [LABEL=DIR]...      DIR holds yelloweyed and ye-kern;
                                                              default: this kit's sensor/bin
"""
import json
import os
import pathlib
import signal
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
STATS = pathlib.Path("/proc/sys/kernel/bpf_stats_enabled")
CALLS, PASSES, ROUNDS = 40000, 10, 3


# runtime: how often the sensor's sys_exit program ran, and for how long in total. On Linux 7 there
# are two copies; the first one does the work.
def runtime(progstat):
    all_ = json.loads(subprocess.run([progstat], capture_output=True, text=True, check=True).stdout)
    p = next(v for n, v in sorted(all_.items()) if n.startswith("ye_sys_exit"))
    return p["run_cnt"], p["run_time_ns"]


def main():
    if os.geteuid() != 0:
        sys.exit("run as root on a lab VM")
    builds = dict(a.split("=", 1) for a in sys.argv[1:]) or {"this kit": str(HERE.parent.parent / "sensor" / "bin")}
    old = STATS.read_text()
    res = {}
    with tempfile.TemporaryDirectory(dir="/var/tmp") as t:
        w = pathlib.Path(t)
        subprocess.run(["gcc", "-O2", "-o", w / "sysbench", HERE / "sysbench.c"], check=True)
        subprocess.run(["gcc", "-O2", "-o", w / "progstat", HERE / "progstat.c", "-lbpf", "-lelf", "-lz"], check=True)
        STATS.write_text("1")
        try:
            for r in range(ROUNDS):
                for label, d in builds.items():
                    p = subprocess.Popen([pathlib.Path(d) / "yelloweyed", "--out-dir", w / f"ev{r}-{len(res)}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                    try:
                        time.sleep(1.5)
                        for load in ("null", "open", "opencreat"):
                            (w / "file").touch()
                            for _ in range(PASSES):
                                n0, t0 = runtime(w / "progstat")
                                subprocess.run([w / "sysbench", load, str(CALLS), w / "file"], stdout=subprocess.DEVNULL, check=True)
                                n1, t1 = runtime(w / "progstat")
                                res.setdefault((load, label), []).append((t1 - t0) / (n1 - n0))
                    finally:
                        p.send_signal(signal.SIGTERM)
                        p.wait()
        finally:
            STATS.write_text(old)
    print("| Load | Build | Lowest, ns | Median, ns |\n|---|---|---|---|")
    for load in ("null", "open", "opencreat"):
        for label in builds:
            v = sorted(res[(load, label)])
            print(f"| {load} | {label} | {v[0]:.0f} | {v[len(v) // 2]:.0f} |")


if __name__ == "__main__":
    main()
