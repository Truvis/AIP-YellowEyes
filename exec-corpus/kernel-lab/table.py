#!/usr/bin/env python3
"""table.py: the result of a lab run (run.py --out DIR) as a Markdown table on stdout.

  python3 -I table.py DIR [--kernels KERNELS] > ../results/v10/kernel-lab.md

One row per kernel: what the loader decided, how many expectations of the telemetry acceptance test
held, how many failed, and what the sensor said about losses. --kernels adds which package the
kernel came from (the INFO file fetch.py writes).
Exit code: 0 no kernel failed, 1 one did or has no result.
"""
import argparse, json, os, sys


def load(path):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def main():
    p = argparse.ArgumentParser()
    p.add_argument("dir")
    p.add_argument("--kernels")
    o = p.parse_args()
    summary, bad, rows, notes = load(f"{o.dir}/summary.json"), 0, [], []
    if not summary:
        sys.exit(f"table: no summary.json in {o.dir}")
    for name, r in sorted(summary.items(), key=lambda x: (x[1]["arch"] != "x86_64", x[0])):
        t = load(f"{o.dir}/{name}/telemetry-results.json")
        tally = t["tally"] if t else {}
        failed = [c for c in (t["checks"] if t else []) if c[1] == "FAIL"]
        ok = bool(t) and not tally.get("FAIL") and not failed and r.get("scorer") == 0 and (r["check"] == "proc_only" or r.get("btf", "ready") == "ready")
        bad += not ok
        mode = "fallback" if r["check"] == "proc_only" else "all programs, " + ("older variant" if r["variant"] == "older" else "current variant") if r["check"] == "ready" else r["check"]
        misses = {-1: "not told", None: "not told"}.get(r["misses"], r["misses"])
        rows.append(f"| {name} | {r['kernel']} | {r['arch']} | {mode} | {r.get('btf', '')} | {r['snapshot'] if mode != 'fallback' else 'from /proc'} | {tally.get('PASS', 0):,} | {tally.get('FAIL', 0) + len(failed)} "
                    f"| {r['selfcheck']} | {r['dropped']} | {misses} |")
        notes += [f"- {name}: {c[0]}: {c[2]}" for c in failed]
        info = f"{o.kernels}/{name}/INFO" if o.kernels else ""
        if info and os.path.exists(info):
            i = load(info) or {}
            rows[-1] += f" `{i.get('package')}` {i.get('version')} ({i.get('url', '').split('/')[2] if '//' in i.get('url', '') else '?'}) |"
    more = " Package |" if o.kernels else ""
    print(f"| Kernel | Release | Architecture | What runs | `--check-btf` | Startup snapshot | Expectations met | Failed | Self-check | Records dropped | Recursion misses |{more}")
    print("|---|---|---|---|---|---|---|---|---|---|---|" + ("---|" if o.kernels else ""))
    print("\n".join(rows))
    print(f"\n{len(rows)} kernels, {len(rows) - bad} without a failure.")
    if notes:
        print("\nFailures:\n\n" + "\n".join(notes))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
