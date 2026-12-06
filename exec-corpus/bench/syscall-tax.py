#!/usr/bin/env python3
"""bench/syscall-tax.py: what does the sensor add to a syscall it has no interest in?

The file, network and kernel modules hook the raw sys_exit tracepoint, which runs after every
syscall on the host. This measures that tax directly: getpid() and a 1-byte read in a tight
loop, pinned to one CPU, with sensor configurations interleaved (A B C A B C ...) so slow
drift of the machine hits every configuration equally. Two figures are reported: the minimum
over the passes (for a fixed-cost loop, the least disturbed run), and the median of the
per-pass differences against "no sensor" (each pass compares neighbours in time, so noise
that lasts longer than a pass cancels).

Usage: sudo python3 -I bench/syscall-tax.py --bin ../sensor/bin [--passes 9] [--n 3000000] [--out DIR]
       extra configurations: --config "label=--modules process,file --verify-entry"
"""
import argparse
import json
import os
import pathlib
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
# The configurations measured by default. More can be added with --config.
DEFAULT = [("no sensor", None), ("process only", ["--modules", "process"]), ("all modules", []),
           ("all modules + --verify-entry", ["--verify-entry"])]


# start: a sensor with the given arguments. Returns once its first heartbeat is written, and
# gives up after 15 s.
def start(bindir, args, work):
    d = pathlib.Path(tempfile.mkdtemp(prefix="ev-", dir=work))
    p = subprocess.Popen([str(bindir / "yelloweyed"), "--out-dir", str(d / "events"), "--heartbeat", "1h", *args],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(300):
        if p.poll() is not None:
            sys.exit(f"syscall-tax: sensor exited at start with {args}")
        if any(b'"SensorHeartbeat"' in f.read_bytes() for f in (d / "events").glob("events-*.json")):
            return p, d
        time.sleep(0.05)
    sys.exit("syscall-tax: sensor did not start")


# stop: an orderly end for the sensor; its directory is removed.
def stop(p, d):
    p.send_signal(signal.SIGTERM)
    try:
        p.wait(timeout=30)
    except subprocess.TimeoutExpired:
        p.kill()
    shutil.rmtree(d, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--passes", type=int, default=9)
    ap.add_argument("--n", type=int, default=3_000_000)
    ap.add_argument("--config", action="append", default=[])
    ap.add_argument("--out", default="")
    ap.add_argument("--label", default="syscall-tax")
    a = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("syscall-tax: run as root on a lab VM")
    bindir = pathlib.Path(a.bin).resolve()
    # --config "label=arguments": the arguments are split the way a shell would split them.
    configs = list(DEFAULT)
    for c in a.config:
        label, _, rest = c.partition("=")
        configs.append((label, shlex.split(rest)))
    work = pathlib.Path(tempfile.mkdtemp(prefix="yetax-"))
    r = subprocess.run(["gcc", "-O2", "-o", str(work / "sysbench"), str(HERE / "sysbench.c")], capture_output=True, text=True, check=False)
    if r.returncode:
        sys.exit(f"syscall-tax: cannot build sysbench: {r.stderr}")
    # The workload is pinned to the last CPU, if there is more than one, so that it does not
    # migrate in the middle of a measurement.
    pin = ["taskset", "-c", str(os.cpu_count() - 1)] if shutil.which("taskset") and (os.cpu_count() or 1) > 1 else []
    samples = {(c, w): [] for c, _ in configs for w in ("null", "read")}
    try:
        # The passes. In each one every configuration is measured once, one after the other, each
        # with a sensor of its own.
        for i in range(a.passes):
            for cname, cargs in configs:
                sensor = start(bindir, cargs, work) if cargs is not None else None
                for w in ("null", "read"):
                    out = subprocess.run([*pin, str(work / "sysbench"), w, str(a.n)], capture_output=True, text=True, check=False).stdout
                    samples[(cname, w)].append(json.loads(out)["ns_per_op"])
                if sensor:
                    stop(*sensor)
            print(f"pass {i + 1}/{a.passes}: " + "  ".join(f"{c}={samples[(c, 'null')][-1]:.1f}" for c, _ in configs), flush=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    rows = []
    # Two figures per configuration. min: the fastest pass, against the fastest pass without a
    # sensor. paired: the difference to "no sensor" in the same pass, for every pass, sorted; the
    # median and the quartiles of those are reported.
    for w in ("null", "read"):
        base = min(samples[("no sensor", w)])
        for cname, _ in configs:
            s = sorted(samples[(cname, w)])
            paired = sorted(x - y for x, y in zip(samples[(cname, w)], samples[("no sensor", w)]))
            rows.append({"workload": w, "config": cname, "min_ns": s[0], "median_ns": s[len(s) // 2], "max_ns": s[-1],
                         "added_ns": s[0] - base, "ratio": s[0] / base, "paired_median_ns": paired[len(paired) // 2],
                         "paired_lo": paired[len(paired) // 4], "paired_hi": paired[(3 * len(paired)) // 4]})
    md = [f"# Syscall tax ({a.label})", "", f"Kernel {os.uname().release}, {os.cpu_count()} CPUs, {a.passes} interleaved passes of {a.n:,} calls, "
          "pinned to one CPU. `null` is getpid(); `read` is a 1-byte read of /dev/zero.", "",
          "| Workload | Configuration | min ns/call | median | max | added (min vs min) | added (median of per-pass differences, with quartiles) |",
          "|---|---|---|---|---|---|---|"]
    for r in rows:
        md.append(f"| {r['workload']} | {r['config']} | {r['min_ns']:.1f} | {r['median_ns']:.1f} | {r['max_ns']:.1f} | {r['added_ns']:+.1f} ns | "
                  f"{r['paired_median_ns']:+.1f} ns ({r['paired_lo']:+.1f} to {r['paired_hi']:+.1f}) |")
    print("\n".join(md))
    if a.out:
        out = pathlib.Path(a.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / f"{a.label}.md").write_text("\n".join(md) + "\n")
        (out / f"{a.label}.json").write_text(json.dumps({"uname": os.uname().release, "rows": rows}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
