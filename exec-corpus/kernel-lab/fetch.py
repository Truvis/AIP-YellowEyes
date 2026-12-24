#!/usr/bin/env python3
"""fetch.py: get the kernels of real distributions for kernel-lab/run.py.

Reads each distribution's own package index, picks the newest kernel package that matches,
checks it against the checksum in that index and unpacks the kernel image (never installs it).

  python3 -I fetch.py --out DIR [--only NAME[,NAME...]] [--list] [--jobs N]

Result: DIR/<name>/vmlinuz and DIR/<name>/INFO (package, version, URL, SHA-256).
Needs: curl, dpkg-deb, rpm2cpio, cpio, zstd, tar. Nothing here needs root.
"""
import argparse, concurrent.futures as cf, glob, gzip, hashlib, json, lzma, os, re, shutil, subprocess, sys, tempfile
import xml.etree.ElementTree as ET

# name: (architecture, kind, base URL, index or None, regular expression for the package name)
# deb   index is the path of a Packages file below the base
# rpm   the base holds repodata/repomd.xml
# list  the base is a mirror.list that names the real rpm base (Amazon Linux)
# arch  the base is a pacman repository, index is its database
U, UP = "http://archive.ubuntu.com/ubuntu", "http://ports.ubuntu.com"
D, DA = "http://deb.debian.org/debian", "http://archive.debian.org/debian"
KERNELS = {
    # --- x86_64 ---
    "debian10-4.19":   ("x86_64", "deb", DA, "dists/buster/main/binary-amd64/Packages.xz", r"linux-image-4\.19\.0-\d+-amd64-unsigned"),
    "debian11-5.10":   ("x86_64", "deb", D, "dists/bullseye/main/binary-amd64/Packages.xz", r"linux-image-5\.10\.0-\d+-amd64-unsigned"),
    "debian12-6.1":    ("x86_64", "deb", D, "dists/bookworm/main/binary-amd64/Packages.xz", r"linux-image-6\.1\.0-\d+-amd64-unsigned"),
    "debian13-6.12":   ("x86_64", "deb", D, "dists/trixie/main/binary-amd64/Packages.xz", r"linux-image-6\.12\.\S+-amd64-unsigned"),
    "ubuntu2004-5.4":  ("x86_64", "deb", U, "dists/focal-updates/main/binary-amd64/Packages.xz", r"linux-image-unsigned-5\.4\.0-\d+-generic"),
    "ubuntu2004-5.8":  ("x86_64", "deb", U, "dists/focal-updates/main/binary-amd64/Packages.xz", r"linux-image-unsigned-5\.8\.0-\d+-generic"),
    "ubuntu2004-5.11": ("x86_64", "deb", U, "dists/focal-updates/main/binary-amd64/Packages.xz", r"linux-image-unsigned-5\.11\.0-\d+-generic"),
    "ubuntu2204-5.15": ("x86_64", "deb", U, "dists/jammy-updates/main/binary-amd64/Packages.xz", r"linux-image-unsigned-5\.15\.0-\d+-generic"),
    "ubuntu2204-azure":("x86_64", "deb", U, "dists/jammy-updates/main/binary-amd64/Packages.xz", r"linux-image-unsigned-6\.8\.0-\d+-azure"),
    "ubuntu2404-6.8":  ("x86_64", "deb", U, "dists/noble-updates/main/binary-amd64/Packages.xz", r"linux-image-unsigned-6\.8\.0-\d+-generic"),
    "ubuntu2404-hwe":  ("x86_64", "deb", U, "dists/noble-updates/main/binary-amd64/Packages.xz", r"linux-image-unsigned-6\.1[0-9]\.0-\d+-generic"),
    "ubuntu2604-7.0":  ("x86_64", "deb", U, "dists/resolute/main/binary-amd64/Packages.xz", r"linux-image-unsigned-7\.0\.0-\d+-generic"),
    "rhel8-4.18":      ("x86_64", "rpm", "https://repo.almalinux.org/almalinux/8/BaseOS/x86_64/os", None, r"kernel-core"),
    "rhel84-4.18":     ("x86_64", "rpm", "https://repo.almalinux.org/vault/8.4/BaseOS/x86_64/os", None, r"kernel-core"),
    "rhel86-4.18":     ("x86_64", "rpm", "https://repo.almalinux.org/vault/8.6/BaseOS/x86_64/os", None, r"kernel-core"),
    "rhel90-5.14":     ("x86_64", "rpm", "https://repo.almalinux.org/vault/9.0/BaseOS/x86_64/os", None, r"kernel-core"),
    "rhel9-5.14":      ("x86_64", "rpm", "https://dl.rockylinux.org/pub/rocky/9/BaseOS/x86_64/os", None, r"kernel-core"),
    "rhel10-6.12":     ("x86_64", "rpm", "https://dl.rockylinux.org/pub/rocky/10/BaseOS/x86_64/os", None, r"kernel-core"),
    "centos7-3.10":    ("x86_64", "rpm", "https://vault.centos.org/7.9.2009/updates/x86_64", None, r"kernel"),
    "oracle8-uek6":    ("x86_64", "rpm", "https://yum.oracle.com/repo/OracleLinux/OL8/UEKR6/x86_64", None, r"kernel-uek"),
    "oracle9-uek7":    ("x86_64", "rpm", "https://yum.oracle.com/repo/OracleLinux/OL9/UEKR7/x86_64", None, r"kernel-uek-core"),
    "amzn2-5.10":      ("x86_64", "list", "https://cdn.amazonlinux.com/2/extras/kernel-5.10/latest/x86_64/mirror.list", None, r"kernel"),
    "amzn2023-6.1":    ("x86_64", "list", "https://cdn.amazonlinux.com/al2023/core/mirrors/latest/x86_64/mirror.list", None, r"kernel"),
    "suse153-5.3":     ("x86_64", "rpm", "https://download.opensuse.org/distribution/leap/15.3/repo/oss", None, r"kernel-default"),
    "suse154-5.14":    ("x86_64", "rpm", "https://download.opensuse.org/distribution/leap/15.4/repo/oss", None, r"kernel-default"),
    "suse156-6.4":     ("x86_64", "rpm", "https://download.opensuse.org/distribution/leap/15.6/repo/oss", None, r"kernel-default"),
    "fedora-latest":   ("x86_64", "rpm", "https://dl.fedoraproject.org/pub/fedora/linux/releases/43/Everything/x86_64/os", None, r"kernel-core"),
    "fedora44":        ("x86_64", "rpm", "https://dl.fedoraproject.org/pub/fedora/linux/releases/44/Everything/x86_64/os", None, r"kernel-core"),
    "arch-latest":     ("x86_64", "arch", "https://geo.mirror.pkgbuild.com/core/os/x86_64", "core.db", r"linux"),
    # --- arm64 ---
    "arm-debian11":    ("aarch64", "deb", D, "dists/bullseye/main/binary-arm64/Packages.xz", r"linux-image-5\.10\.0-\d+-arm64-unsigned"),
    "arm-debian12":    ("aarch64", "deb", D, "dists/bookworm/main/binary-arm64/Packages.xz", r"linux-image-6\.1\.0-\d+-arm64-unsigned"),
    "arm-ubuntu2204":  ("aarch64", "deb", UP, "dists/jammy-updates/main/binary-arm64/Packages.xz", r"linux-image-unsigned-5\.15\.0-\d+-generic"),
    "arm-ubuntu2404":  ("aarch64", "deb", UP, "dists/noble-updates/main/binary-arm64/Packages.xz", r"linux-image-unsigned-6\.8\.0-\d+-generic"),
    "arm-ubuntu2604":  ("aarch64", "deb", UP, "dists/resolute/main/binary-arm64/Packages.xz", r"linux-image-unsigned-7\.0\.0-\d+-generic"),
    "arm-rhel9":       ("aarch64", "rpm", "https://dl.rockylinux.org/pub/rocky/9/BaseOS/aarch64/os", None, r"kernel-core"),
}


def curl(url, dest=None):
    cmd = ["curl", "-sS", "-f", "-L", "--retry", "3", "--max-time", "240", url]
    if dest:
        subprocess.run(cmd + ["-o", dest], check=True)
        return None
    return subprocess.run(cmd, check=True, capture_output=True).stdout


def unpack(data):
    if data[:2] == b"\x1f\x8b":
        return gzip.decompress(data)
    if data[:6] == b"\xfd7zXZ\x00":
        return lzma.decompress(data)
    if data[:4] == b"\x28\xb5\x2f\xfd":
        return subprocess.run(["zstd", "-dc"], input=data, check=True, capture_output=True).stdout
    return data


def vkey(v):
    """Compare versions by their runs of digits. Enough for kernel packages of one series."""
    return [int(x) for x in re.findall(r"\d+", v)]


def pick_deb(base, index, want):
    best = None
    for para in unpack(curl(f"{base}/{index}")).decode("utf-8", "replace").split("\n\n"):
        f = dict(re.findall(r"^([A-Za-z0-9-]+): (.*)$", para, re.M))
        if re.fullmatch(want, f.get("Package", "")):
            k = (vkey(f["Package"]), vkey(f["Version"]))
            if best is None or k > best[0]:
                best = (k, f["Package"], f["Version"], f"{base}/{f['Filename']}", f["SHA256"])
    return best and best[1:]


def pick_rpm(base, want, arch):
    """The package list of a large repository is hundreds of megabytes of XML: it is read as a
    stream, one package at a time, and never held in memory."""
    ns = {"r": "http://linux.duke.edu/metadata/repo"}
    c = "{http://linux.duke.edu/metadata/common}"
    md = ET.fromstring(curl(f"{base}/repodata/repomd.xml"))
    href = md.find("r:data[@type='primary']/r:location", ns).get("href")
    tool = {"gz": ["gzip", "-dc"], "zst": ["zstd", "-dc"], "xz": ["xz", "-dc"]}[href.rsplit(".", 1)[1]]
    best = None
    with tempfile.NamedTemporaryFile() as f:
        curl(f"{base}/{href}", f.name)
        with subprocess.Popen(tool + [f.name], stdout=subprocess.PIPE) as z:
            root = None
            for ev, p in ET.iterparse(z.stdout, events=("start", "end")):
                if root is None:
                    root = p
                if ev != "end" or p.tag != c + "package":
                    continue
                if re.fullmatch(want, p.findtext(c + "name", "")) and p.findtext(c + "arch", "") == arch:
                    v, k = p.find(c + "version"), p.find(c + "checksum")
                    ver = f"{v.get('ver')}-{v.get('rel')}"
                    if best is None or vkey(ver) > best[0]:
                        best = (vkey(ver), p.findtext(c + "name", ""), ver, f"{base}/{p.find(c + 'location').get('href')}", k.text)
                root.clear()
    return best and best[1:]


def pick_arch(base, index, want):
    with tempfile.TemporaryDirectory() as t:
        open(f"{t}/db", "wb").write(unpack(curl(f"{base}/{index}")))
        subprocess.run(["tar", "-xf", f"{t}/db", "-C", t], check=True)
        for d in glob.glob(f"{t}/*/desc"):
            f = dict(re.findall(r"%(\w+)%\n(.*)", open(d, encoding="utf-8").read()))
            if re.fullmatch(want, f["NAME"]):
                return f["NAME"], f["VERSION"], f"{base}/{f['FILENAME']}", f["SHA256SUM"]
    return None


def fetch(name, out):
    arch, kind, base, index, want = KERNELS[name]
    d = os.path.join(out, name)
    if os.path.exists(f"{d}/vmlinuz") and os.path.exists(f"{d}/INFO"):
        return name, json.load(open(f"{d}/INFO"))["version"] + " (already here)"
    if kind == "list":
        base = curl(base).decode().split()[0].rstrip("/").replace("$basearch", arch)
        kind = "rpm"
    hit = {"deb": lambda: pick_deb(base, index, want), "rpm": lambda: pick_rpm(base, want, arch), "arch": lambda: pick_arch(base, index, want)}[kind]()
    if not hit:
        raise RuntimeError(f"no package matches {want} in {base}")
    pkg, ver, url, digest = hit
    with tempfile.TemporaryDirectory(dir=out) as t:
        curl(url, f"{t}/pkg")
        got = hashlib.sha256(open(f"{t}/pkg", "rb").read()).hexdigest()
        if len(digest) == 64 and got != digest:
            raise RuntimeError(f"checksum of {url} is {got}, the index says {digest}")
        os.mkdir(f"{t}/x")
        if kind == "deb":
            subprocess.run(["dpkg-deb", "-x", f"{t}/pkg", f"{t}/x"], check=True)
        elif kind == "arch":
            subprocess.run(["tar", "--zstd", "-xf", f"{t}/pkg", "-C", f"{t}/x"], check=True, stderr=subprocess.DEVNULL)
        else:
            with subprocess.Popen(["rpm2cpio", f"{t}/pkg"], stdout=subprocess.PIPE) as r:
                subprocess.run(["cpio", "-idm", "--quiet", "--no-absolute-filenames", "*vmlinuz*", "*Image*", "*config*"], cwd=f"{t}/x", stdin=r.stdout, check=False, stderr=subprocess.DEVNULL)
        imgs = [p for p in glob.glob(f"{t}/x/**/*", recursive=True) if os.path.isfile(p) and not os.path.islink(p)
                and re.match(r"(vmlinuz|Image)", os.path.basename(p)) and os.path.getsize(p) > 1 << 20]
        if not imgs:
            raise RuntimeError(f"no kernel image in {url}")
        os.makedirs(d, exist_ok=True)
        image = open(max(imgs, key=os.path.getsize), "rb").read()
        if image[4:8] == b"zimg":       # an EFI program that unpacks the kernel itself (CONFIG_EFI_ZBOOT, arm64): the emulator wants what is inside
            at, size = int.from_bytes(image[8:12], "little"), int.from_bytes(image[12:16], "little")
            image = unpack(image[at:at + size])
        open(f"{d}/vmlinuz", "wb").write(image)
        json.dump({"arch": arch, "package": pkg, "version": ver, "url": url, "sha256": got}, open(f"{d}/INFO", "w"), indent=1)
    return name, f"{pkg} {ver}"


def main():
    a = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    a.add_argument("--out", required=True)
    a.add_argument("--only", default="")
    a.add_argument("--jobs", type=int, default=6)
    a.add_argument("--list", action="store_true")
    o = a.parse_args()
    names = [n for n in KERNELS if not o.only or n in o.only.split(",")]
    if o.list:
        print("\n".join(names))
        return 0
    os.makedirs(o.out, exist_ok=True)
    bad = 0
    with cf.ThreadPoolExecutor(o.jobs) as ex:
        fs = {ex.submit(fetch, n, o.out): n for n in names}
        for f in cf.as_completed(fs):
            try:
                print("ok   %-18s %s" % f.result(), flush=True)
            except Exception as e:  # one distribution that moved its files must not stop the others
                bad += 1
                print("FAIL %-18s %s" % (fs[f], str(e)[:160]), flush=True)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
