#!/usr/bin/env python3
"""fetch.py: get the cloud images of images.py and compare each with its publisher's checksum.

  python3 -I fetch.py --out IMAGES [--only a,b] [--jobs N] [--verify]     --verify: only look at what is there

Result: IMAGES/<name>.qcow2, IMAGES/<name>.json (URL, checksum, date). About 14 GB for all. Needs curl."""
import argparse, concurrent.futures as cf, datetime, hashlib, json, os, re, subprocess, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from images import IMAGES


def curl(url, *more):
    return subprocess.run(["curl", "-fsSL", "--retry", "3", *more, "--", url], capture_output=True, check=True).stdout


def wanted(url, how):
    """(algorithm, checksums that stand for this image in the publisher's list)"""
    if how[0] == "json":
        v = json.loads(curl(how[1]))
        for k in how[2]:
            v = v[k]
        return "sha256", {v}
    text, name = curl(how[1]).decode(), url.rsplit("/", 1)[1]
    length = {"sha256": 64, "sha512": 128}[how[2]]
    lines = [l for l in text.splitlines() if name in l] or text.splitlines()     # a list of one names no file, or another
    return how[2], {h.lower() for l in lines for h in re.findall(r"\b[0-9a-fA-F]{%d}\b" % length, l)}


def get(name, o):
    arch, url, how = IMAGES[name]
    p = os.path.join(o.out, name + ".qcow2")
    if not os.path.exists(p):
        if o.verify:
            return name, "not there"
        subprocess.run(["curl", "-fsSL", "--retry", "3", "-o", p + ".part", "--", url], check=True)
        os.rename(p + ".part", p)
    algo, want = wanted(url, how)
    h = hashlib.new(algo)
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 22), b""):
            h.update(b)
    if h.hexdigest() not in want:
        return name, "DIFFERS from the publisher's checksum (a newer image may be out: delete it and fetch again)"
    json.dump({"arch": arch, "url": url, algo: h.hexdigest(), "date": datetime.date.today().isoformat()}, open(os.path.join(o.out, name + ".json"), "w"))
    return name, "ok"


a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
a.add_argument("--out", required=True); a.add_argument("--only", default=""); a.add_argument("--jobs", type=int, default=4); a.add_argument("--verify", action="store_true")
o = a.parse_args()
os.makedirs(o.out, exist_ok=True)
bad = 0
with cf.ThreadPoolExecutor(o.jobs) as ex:
    fs = {ex.submit(get, n, o): n for n in IMAGES if not o.only or n in o.only.split(",")}
    for f in cf.as_completed(fs):
        try:
            n, r = f.result()
        except (subprocess.CalledProcessError, KeyError, ValueError) as e:
            n, r = fs[f], f"FAILED: {e}"
        bad += r != "ok"
        print(f"{n:16} {r}", flush=True)
sys.exit(bool(bad))
