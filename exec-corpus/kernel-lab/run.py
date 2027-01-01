#!/usr/bin/env python3
"""run.py: run the sensor on the kernels of real distributions, in an emulator, without root.

  python3 -I fetch.py --out KERNELS                 get the kernels (once)
  python3 -I run.py --kernels KERNELS --out DIR     boot each, run the telemetry acceptance test in it

Each guest is the distribution's own kernel with an initramfs that holds busybox, the sensor and
ye-acts (../telemetry/acts.c). No distribution user space runs, and no network device exists. What
this proves: this kernel's verifier takes the programs, and the events that arrive are right.
What it does not prove: anything about that distribution's systemd, SELinux policy or log agent.

  --only a,b      these kernels           --sensor DIR    directory with yelloweyed and ye-kern
  --jobs N        guests at a time        --sensor-args   more options for yelloweyed
  --acts a,b      these acts              --guest-script  run this shell script instead of the acts
  --timeout S     per guest               --check-only    only ask which programs load
Needs qemu-system-x86_64 / qemu-system-aarch64 and a static busybox for each architecture.
Emulated (TCG): a guest takes one to three minutes. Never read performance numbers off it.
"""
import argparse, base64, concurrent.futures as cf, glob, gzip, io, json, os, re, shutil, subprocess, sys, tarfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(os.path.dirname(HERE))
CC = {"x86_64": "gcc", "aarch64": "aarch64-linux-gnu-gcc"}


def cpio(files):
    """A newc archive. files: (name, mode, data)."""
    out = io.BytesIO()
    for ino, (name, mode, data) in enumerate(list(files) + [("TRAILER!!!", 0, b"")], 1):
        n = name.encode() + b"\0"
        out.write(b"070701" + b"".join(b"%08x" % v for v in (ino, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(n), 0)) + n)
        out.write(b"\0" * (-out.tell() % 4))
        out.write(data)
        out.write(b"\0" * (-out.tell() % 4))
    return out.getvalue()


def build_acts(arch, out):
    exe = os.path.join(out, f"ye-acts-{arch}")
    src = os.path.join(KIT, "exec-corpus/telemetry/acts.c")
    if not os.path.exists(exe) or os.path.getmtime(exe) < os.path.getmtime(src):
        base = [CC[arch], "-O2", "-Wall", "-pthread", "-static", "-o", exe, src]
        # liburing of the other architecture: unpacked into the directory sensor/build.sh takes its libraries from
        root = os.environ.get("YE_SYSROOT", "") if arch != "x86_64" else ""
        where = ["-idirafter", f"{root}/usr/include", f"-L{root}/usr/lib/{arch}-linux-gnu"] if root else []
        if (arch != "x86_64" and not root) or subprocess.run(base + where + ["-luring"], capture_output=True).returncode:
            print(f"{arch}: no liburing, the acts about io_uring are left out", file=sys.stderr)
            subprocess.run(base + ["-DNO_URING"], check=True)
    return exe


def initramfs(arch, o):
    old = {"LAB_CONFIG": ""} if o.no_config else {}      # a sensor from before the configuration file
    env = {**old, "MODE": "check" if o.check_only else "script" if o.guest_script else "acts", "SENSOR_ARGS": o.sensor_args, "ACTS": o.acts.replace(",", " ")}
    rd = lambda p: open(p, "rb").read()
    sensor = o.sensor if arch == "x86_64" else o.sensor_arm
    f = [(d, 0o040755, b"") for d in ("bin", "dev", "etc", "home", "lab", "lib", "mnt", "opt", "sensor", "out", "proc", "sys", "tmp", "run", "usr", "var", "root")]
    f += [("dev/console", 0o020600, b"")]
    f += [("init", 0o100755, rd(f"{HERE}/init.sh")), ("bin/busybox", 0o100755, rd(o.busybox if arch == "x86_64" else o.busybox_arm)),
          ("bin/sh", 0o120777, b"busybox"),
          ("sensor/yelloweyed", 0o100755, rd(f"{sensor}/yelloweyed")), ("sensor/ye-kern", 0o100755, rd(f"{sensor}/ye-kern")),
          ("lab/ye-acts", 0o100755, rd(build_acts(arch, o.out))),
          ("lab.env", 0o100644, "".join(f"{k}='{v}'\n" for k, v in env.items()).encode())]
    if o.guest_script:
        f.append(("lab/guest.sh", 0o100644, rd(o.guest_script)))
    for x in o.extra:
        f.append((f"lab/{os.path.basename(x)}", 0o100755, rd(x)))
    return gzip.compress(cpio(f), 1)


def boot(name, o):
    kd, d = os.path.join(o.kernels, name), os.path.join(o.out, name)
    info = json.load(open(f"{kd}/INFO"))
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    arch = info["arch"]
    if arch == "x86_64":
        cmd = ["qemu-system-x86_64", "-machine", "pc,accel=" + o.accel, "-cpu", o.cpu]
        con = "console=ttyS0,115200"
    else:
        cmd = ["qemu-system-aarch64", "-machine", "virt,gic-version=max", "-cpu", "max,pauth-impdef=on"]
        con = "console=ttyAMA0"
    cmd += ["-smp", str(o.smp), "-m", str(o.mem), "-display", "none", "-serial", "stdio", "-monitor", "none", "-no-reboot", "-net", "none",
            "-kernel", f"{kd}/vmlinuz", "-initrd", o.irfs[arch], "-append", f"{con} panic=-1 quiet loglevel=3 {o.append}"]
    t0 = time.time()
    with open(f"{d}/console.txt", "wb") as f:
        try:
            subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=f, stderr=subprocess.STDOUT, timeout=o.timeout)
        except subprocess.TimeoutExpired:
            pass
    took = time.time() - t0
    con = open(f"{d}/console.txt", "rb").read().replace(b"\r", b"")
    m = re.search(rb"LAB-DATA-BEGIN\n(.*?)LAB-DATA-END", con, re.S)
    if not m:
        return name, info, {"state": "no result (guest did not finish)", "sec": took}
    body = b"".join(l for l in m.group(1).split(b"\n") if re.fullmatch(rb"[A-Za-z0-9+/=]+", l))
    tarfile.open(fileobj=io.BytesIO(base64.b64decode(body))).extractall(d, filter="data")
    return name, info, dict(score(f"{d}/out", d, o), sec=took)


def score(g, d, o):
    chk = {}
    try:
        chk = json.load(open(f"{g}/check.json"))
    except (OSError, ValueError):
        pass
    gone = [f"{k}: {v['reason']}" for k, v in chk.get("programs", {}).items() if k in chk.get("missing", [])]
    r = {"check": chk.get("result", "?"), "rc": open(f"{g}/check.rc").read().strip(), "variant": chk.get("syscall_variant", "?")}
    if gone:
        r["lacks"] = gone
    try:        # ye-kern --check-btf against the kernel's own type information
        b = json.load(open(f"{g}/checkbtf.json"))
        r["btf"] = b["result"] + (f" ({len(b['relocations_unresolved'])} lookups missing)" if b["relocations_unresolved"] else "")
    except (OSError, ValueError, KeyError):
        r["btf"] = "none"
    if o.check_only:
        return dict(r, state="checked")
    if o.guest_script:
        r["state"] = "script exit " + open(f"{g}/script.rc").read().strip()
        return r
    if not os.path.exists(f"{g}/events.json") or not os.path.getsize(f"{g}/events.json"):
        err = open(f"{g}/sensor.err").read().strip().splitlines()
        return dict(r, state="sensor did not run", why=(err or ["?"])[0][:200])
    os.makedirs(f"{d}/ev", exist_ok=True)
    shutil.copyfile(f"{g}/events.json", f"{d}/ev/events-2026010100.json")
    p = subprocess.run([sys.executable, "-I", f"{KIT}/exec-corpus/telemetry/score_telemetry.py", "--expect", f"{g}/expect.jsonl", "--events", f"{d}/ev/events-*.json",
                        "--out", d, "--run-start", open(f"{g}/run_start").read().strip(), "--validator", f"{KIT}/sentinel/tools/validate_events.py",
                        "--secret", "TelemetrySecret123", "--secret", "TelemetrySecret456", "--log", f"{g}/sensor.err"], capture_output=True, text=True)
    open(f"{d}/score.txt", "w").write(p.stdout + p.stderr)
    beat = {}
    for l in open(f"{g}/events.json", encoding="utf-8", errors="replace"):
        if '"SensorHeartbeat"' in l:
            try:
                beat = json.loads(json.loads(l)["AdditionalFields"])
            except ValueError:
                pass
    return dict(r, state="ran", scorer=p.returncode, snapshot=beat.get("Snapshot"), missing=beat.get("ActionsMissing", "?"), progs=beat.get("ProgramsMissing", "?"),
                selfcheck=beat.get("SelfCheck"), dropped=beat.get("KernelDropped"), misses=beat.get("RecursionMisses", f"at most {beat.get('RecursionMissesAtMost')}"))


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--kernels", required=True); a.add_argument("--out", required=True)
    a.add_argument("--only", default=""); a.add_argument("--jobs", type=int, default=2)
    a.add_argument("--sensor", default=f"{KIT}/sensor/bin"); a.add_argument("--sensor-arm", default=f"{KIT}/sensor/bin/aarch64")
    a.add_argument("--sensor-args", default=""); a.add_argument("--acts", default=""); a.add_argument("--guest-script", default="")
    a.add_argument("--extra", action="append", default=[], help="a file to put into /lab of the guest (repeatable)")
    a.add_argument("--check-only", action="store_true", help="only ye-kern --check: which programs this kernel's verifier takes")
    a.add_argument("--no-config", action="store_true", help="the sensor under test has no --config (kit v9 and older)")
    a.add_argument("--timeout", type=int, default=300); a.add_argument("--smp", type=int, default=2); a.add_argument("--mem", type=int, default=1024)
    a.add_argument("--accel", default="tcg"); a.add_argument("--cpu", default="max"); a.add_argument("--append", default="audit=1", help="more kernel parameters (audit=1: programs' audit messages are passed on)")
    a.add_argument("--busybox", default="/bin/busybox"); a.add_argument("--busybox-arm", default="")
    o = a.parse_args()
    names = [n for n in sorted(os.listdir(o.kernels)) if os.path.exists(f"{o.kernels}/{n}/INFO") and (not o.only or n in o.only.split(","))]
    os.makedirs(o.out, exist_ok=True)
    o.irfs = {}
    for arch in {json.load(open(f"{o.kernels}/{n}/INFO"))["arch"] for n in names}:
        if arch == "aarch64" and not (os.path.exists(f"{o.sensor_arm}/ye-kern") and o.busybox_arm):
            print("no arm64 sensor or busybox: arm64 kernels are left out", file=sys.stderr)
            names = [n for n in names if json.load(open(f"{o.kernels}/{n}/INFO"))["arch"] != arch]
            continue
        o.irfs[arch] = f"{o.out}/initramfs-{arch}.gz"
        open(o.irfs[arch], "wb").write(initramfs(arch, o))
    res = {}
    with cf.ThreadPoolExecutor(o.jobs) as ex:
        for f in cf.as_completed([ex.submit(boot, n, o) for n in names]):
            n, info, r = f.result()
            res[n] = {"kernel": info["version"], "arch": info["arch"], **r}
            print(f"{n:18} {info['version'][:28]:28} " + " ".join(f"{k}={v}" for k, v in r.items() if k != "sec") + f" {r['sec']:.0f}s", flush=True)
    json.dump(res, open(f"{o.out}/summary.json", "w"), indent=1, sort_keys=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
