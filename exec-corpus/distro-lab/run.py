#!/usr/bin/env python3
"""run.py: install Yelloweye with the one-line installer on real distributions, and see what it reports.

  python3 -I fetch.py --out IMAGES                 get the cloud images (once, about 14 GB)
  python3 -I run.py --images IMAGES --out DIR      boot each and test it

Each guest is the publisher's own cloud image with its own kernel, systemd, sshd, PAM and SELinux or
AppArmor policy, started in an emulator on a throw-away copy. This directory's web server stands in for
GitHub: the guest runs "curl .../get.sh | sudo bash" with the kit packed from this working tree. Then:

  the service        runs, as whom, with which capabilities; the doctor's word; denials of the security module
  the acts           acts.sh does ordinary administration with the distribution's own tools; each has to be there
  logons             this script logs in over ssh with a key, and tries a wrong password
  syslog             syslog.sh switches the sensor's own syslog output on, over TCP and through rsyslog
  a restart          of the whole guest: the service is back and reports
  the installer      a second time (nothing changes), then --uninstall (nothing is left but what it says)

  --only a,b   these images     --jobs N    guests at a time     --keep     leave the guest's disk and log
  --ship DIR   the one line also sets up the shipper, with Vector's archives from DIR, and this script is
               the collector: everything the sensor wrote has to arrive here, across the restart too
  --args "..." more options for get.sh
  --hook FILE  a script run in the guest as root before the installer (to change the host's set-up)
  --auditd     instead of everything after the installer: auditd.sh gives auditd some rules, puts the sensor
               in its place, restarts the guest, and gives the place back. For images that come with auditd
  --then "..." instead of everything after the installer: this command in the guest, as root, in the kit's
               directory. What it says is in DIR/IMAGE/then.txt, and its exit status is the result
Needs qemu-system-x86_64 (and -aarch64 with its firmware), qemu-img, genisoimage, ssh, sshpass. No root.
Emulated (TCG): five to ten minutes for a guest. Never read performance off it.
"""
import argparse, collections, concurrent.futures as cf, functools, gzip, hashlib, http.server, io, json, os, re, shlex, shutil, socket, subprocess, sys, tarfile, threading, time
HERE = os.path.dirname(os.path.abspath(__file__))
KIT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
from images import IMAGES  # noqa: E402

HOST = "10.0.2.2"        # this machine, as qemu's user network shows it to the guest
PASSWORD = "Lab-pass-1"  # of the account "lab" in guests nobody but this script can reach


def pack():
    """The kit as GitHub would pack it: the files git knows or would take, below one directory."""
    names = subprocess.run(["git", "-C", KIT, "ls-files", "-co", "--exclude-standard", "-z"], capture_output=True, check=True).stdout.decode().split("\0")
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as t:
        for n in sorted(x for x in names if x and os.path.lexists(os.path.join(KIT, x)) and not x.startswith("exec-corpus/results/")):
            t.add(os.path.join(KIT, n), "AIP-YellowEyes-lab/" + n, recursive=False)
    return gzip.compress(raw.getvalue(), 1)


class Web(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


def serve(directory):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), functools.partial(Web, directory=directory))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv.server_address[1]


class Collector(http.server.BaseHTTPRequestHandler):
    """Takes the events of --ship, by the name of the guest: POST /NAME with the right token."""
    got = collections.defaultdict(set)

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.headers.get("Transfer-Encoding") == "chunked":
            body = b""
            while n := int(self.rfile.readline().split(b";")[0], 16):
                body += self.rfile.read(n); self.rfile.readline()
            self.rfile.readline()
        if self.headers.get("Content-Encoding") == "gzip":
            body = gzip.decompress(body)
        ok = self.headers.get("Authorization") == "Bearer lab-token"
        if ok:
            self.got[self.path.strip("/")].update(l for l in body.decode().splitlines() if l)
        self.send_response(200 if ok else 401); self.send_header("Content-Length", "0"); self.end_headers()


class Guest:
    def __init__(self, name, o, key):
        self.name, self.o, self.key = name, o, key
        self.arch = IMAGES[name][0]
        self.d = os.path.join(o.out, name)
        shutil.rmtree(self.d, ignore_errors=True)
        os.makedirs(self.d)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.log = open(f"{self.d}/steps.log", "w")

    def boot(self):
        disk, seed = f"{self.d}/disk.qcow2", f"{self.d}/seed"
        image = os.path.abspath(f"{self.o.images}/{self.name}.qcow2")
        size = json.loads(subprocess.run(["qemu-img", "info", "--output=json", image], check=True, capture_output=True).stdout)["virtual-size"]
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", image, disk, str(max(size, 20 << 30))], check=True)
        os.makedirs(seed)
        pub = open(self.key + ".pub").read().strip()
        with open(f"{seed}/meta-data", "w") as f:
            f.write(f"instance-id: yelab-{self.name}\nlocal-hostname: {self.name}\n")
        with open(f"{seed}/user-data", "w") as f:
            f.write("#cloud-config\n" + json.dumps({
                # Arch starts sshd only once the clock is set from the network, and the lab has none. And an emulator
                # under load can need more than systemd's 90 seconds to find the disks at a restart.
                "bootcmd": ["mkdir -p /run/systemd/timesync && touch /run/systemd/timesync/synchronized",
                            "mkdir -p /etc/systemd/system.conf.d && printf '[Manager]\\nDefaultDeviceTimeoutSec=900\\n' > /etc/systemd/system.conf.d/lab.conf"],
                "users": [{"name": "lab", "sudo": "ALL=(ALL) NOPASSWD:ALL", "shell": "/bin/bash", "lock_passwd": False, "ssh_authorized_keys": [pub]}],
                "chpasswd": {"list": f"lab:{PASSWORD}\n", "expire": False}, "ssh_pwauth": True, "package_update": False, "package_upgrade": False}) + "\n")
        subprocess.run(["genisoimage", "-quiet", "-output", f"{self.d}/seed.iso", "-volid", "cidata", "-joliet", "-rock", f"{seed}/user-data", f"{seed}/meta-data"], check=True, capture_output=True)
        net = f"user,id=n,hostfwd=tcp:127.0.0.1:{self.port}-:22"
        if self.arch == "x86_64":
            cmd = ["qemu-system-x86_64", "-machine", "q35", "-accel", "tcg,thread=multi,tb-size=512", "-cpu", "max"]
        else:
            cmd = ["qemu-system-aarch64", "-machine", "virt,gic-version=max", "-accel", "tcg,thread=multi,tb-size=512", "-cpu", "max,pauth-impdef=on", "-bios", "/usr/share/qemu-efi-aarch64/QEMU_EFI.fd"]
        cmd += ["-smp", str(self.o.smp), "-m", "1536", "-display", "none", "-serial", f"file:{self.d}/console.log", "-monitor", "none",
                "-drive", f"file={disk},if=virtio,cache=unsafe", "-drive", f"file={self.d}/seed.iso,if=virtio,media=cdrom,readonly=on,format=raw",
                "-netdev", net, "-device", "virtio-net-pci,netdev=n", "-device", "virtio-rng-pci"]
        self.qemu = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=open(f"{self.d}/qemu.err", "w"))

    def base(self, *more):
        return ["-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=20", *more, "-p", str(self.port), "lab@127.0.0.1"]

    def ssh(self, command, stdin=None, timeout=600, once=False):
        """Run a command in the guest. (exit code, stdout + stderr)"""
        t = time.time()
        for again in range(6):
            try:
                r = subprocess.run(["ssh", "-i", self.key, "-o", "BatchMode=yes", *self.base(), command], input=stdin, capture_output=True, timeout=timeout)
                rc, out = r.returncode, re.sub(r"(?m)^.*setlocale: .*\n?", "", (r.stdout + r.stderr).decode("utf-8", "replace"))
            except subprocess.TimeoutExpired:
                rc, out = 124, "timed out"
            # A connection that never came about ran nothing, so it can be tried again (sshd restarting).
            if once or rc != 255 or not re.search(r"kex_exchange_identification|Connection (refused|timed out)|banner exchange", out):
                break
            time.sleep(5)
        self.log.write(f"--- {time.strftime('%H:%M:%S')} rc={rc} {time.time() - t:.0f}s: {command[:300]}\n{out[-20000:]}\n")
        self.log.flush()
        return rc, out

    def script(self, name, *args):
        return self.ssh(("sudo $(command -v python3 || command -v python) - " if name.endswith(".py") else "sudo bash -s -- ") + " ".join(map(shlex.quote, args)), stdin=open(f"{HERE}/{name}", "rb").read())

    def wait(self, seconds, other_than=""):
        """Until ssh answers and, after a restart, with another boot id."""
        end = time.time() + seconds
        while time.time() < end and self.qemu.poll() is None:
            rc, out = self.ssh("cat /proc/sys/kernel/random/boot_id", timeout=60, once=True)
            if rc == 0 and out.strip() and out.strip() != other_than:
                if not other_than:      # the first start: cloud-init still sets up the host, and restarts sshd
                    self.ssh("sudo timeout 400 cloud-init status --wait")
                return out.strip()
            time.sleep(3)
        return ""

    def wrong_password(self):
        subprocess.run(["sshpass", "-p", "not-the-password", "ssh", "-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password", "-o", "NumberOfPasswordPrompts=1", *self.base(), "true"],
                       capture_output=True, timeout=120)

    def state(self):
        return dict(l.split("=", 1) for l in self.script("state.sh")[1].splitlines() if "=" in l)

    def events(self):
        rc, out = self.ssh("sudo sh -c 'cat /var/log/yelloweye/events-*.json'")
        ev = []
        for l in out.splitlines():
            try:
                e = json.loads(l)
                e["_a"] = json.loads(e.get("AdditionalFields") or "{}")
                ev.append(e)
            except ValueError:
                pass
        with open(f"{self.d}/events.json", "w") as f:
            f.write(out)
        return ev

    def end(self):
        if self.qemu.poll() is None:
            self.qemu.terminate()
            try:
                self.qemu.wait(20)
            except subprocess.TimeoutExpired:
                self.qemu.kill()
        if not self.o.keep:
            for f in ("disk.qcow2", "seed.iso"):
                if os.path.exists(f"{self.d}/{f}"):
                    os.remove(f"{self.d}/{f}")


def has(ev, action, **want):
    """An event of this type in which every named column (or member of AdditionalFields) contains the text."""
    for e in ev:
        if e.get("ActionType") in action.split("|") and all(str(v) in str(e.get(k, e["_a"].get(k, ""))) for k, v in want.items()):
            return e
    return None


# act (as acts.sh names it) -> what has to be there, and whether the fallback can see it
ACTS = {
    "exec": (lambda ev: has(ev, "ProcessCreated", ProcessCommandLine="yelab-exec"), True),
    "secret": (lambda ev: has(ev, "ProcessCreated", ProcessCommandLine="[REDACTED]", FileName="curl") and not has(ev, "ProcessCreated", ProcessCommandLine="s3cret-yelab"), True),
    "create": (lambda ev: has(ev, "FileCreated", FileName="yelab-new"), False),
    "modify": (lambda ev: has(ev, "FileModified", FileName="yelab-append"), False),
    "rename": (lambda ev: has(ev, "FileRenamed", FileName="yelab-renamed"), False),
    "chmod": (lambda ev: has(ev, "FileModeChanged", FileMode="4755"), False),
    "delete": (lambda ev: has(ev, "FileDeleted", FileName="yelab-renamed"), False),
    "secretfile": (lambda ev: has(ev, "SensitiveFileRead", FolderPath="/etc/shadow", InitiatingProcessFileName="cat"), False),
    "connect": (lambda ev: has(ev, "ConnectionSuccess", RemoteIP=HOST, InitiatingProcessFileName="bash"), False),
    "dns": (lambda ev: has(ev, "DnsQuery", RemoteUrl="yelab-name.example.com"), False),
    "groupadd": (lambda ev: has(ev, "SecurityGroupCreated", GroupName="yelabgrp"), True),
    "useradd": (lambda ev: has(ev, "UserAccountCreated", AccountName="yelabusr"), True),
    "passwd": (lambda ev: has(ev, "PasswordChangeAttempt", AccountName="yelabusr"), True),
    "addgroup": (lambda ev: has(ev, "UserAccountAddedToLocalGroup", AccountName="yelabusr"), True),
    "sudo": (lambda ev: has(ev, "LogonSuccess", LogonType="Elevation", AccountName="nobody"), True),
    "su": (lambda ev: has(ev, "LogonSuccess", LogonType="Elevation", AccountName="yelabusr"), True),
    "unit": (lambda ev: has(ev, "ProcessCreated", ProcessCommandLine="yelab-unit-arg", UnitName="yelab-unit.service"), True),
    "mount": (lambda ev: has(ev, "FileSystemMounted", MountSource="yelab"), False),
    "module": (lambda ev: has(ev, "KernelModuleLoaded", ModuleName="dummy"), False),
    "namespace": (lambda ev: has(ev, "NamespaceChanged", InitiatingProcessFileName="unshare"), False),
    "userdel": (lambda ev: has(ev, "UserAccountDeleted", AccountName="yelabusr"), True),
    "groupdel": (lambda ev: has(ev, "SecurityGroupDeleted", GroupName="yelabgrp"), True),
    "service": (lambda ev: has(ev, "ServiceStarted", ServiceName="yelab-unit"), True),
    "denied": (lambda ev: has(ev, "FileAccessDenied", FolderPath="/etc/shadow", InitiatingProcessAccountName="nobody"), False),
    "mkdir": (lambda ev: has(ev, "DirectoryCreated", FileName="yelab-dir"), False),
    "touch": (lambda ev: has(ev, "FileTimesChanged", FileName="yelab-suid"), False),
    "signal": (lambda ev: has(ev, "ProcessSignaled", SignalName="SIGKILL", TargetFileName="sleep"), False),
    "selinux": (lambda ev: has(ev, "SecurityPolicyChanged", Source="selinux", Operation="set_enforcing", Value="0"), True),
    "auditrule": (lambda ev: has(ev, "AuditConfigChanged", RuleKey="yelab-rule"), True),
    "promisc": (lambda ev: has(ev, "PromiscuousModeChanged", Interface="lo"), True),
    "firewall": (lambda ev: has(ev, "FirewallRulesChanged", Table="yelab_fw"), True),
}


AUDITED = ["groupadd", "useradd", "passwd", "addgroup", "sudo", "su", "userdel", "groupdel", "service", "selinux", "auditrule", "promisc", "firewall"]


def test(name, o, key, port, sha):
    g = Guest(name, o, key)
    rows, info = [], {"name": name}
    row = lambda check, ok, detail="": rows.append((check, bool(ok), re.sub(r"\s+", " ", str(detail))[:700]))
    t0 = time.time()
    try:
        g.boot()
        boot = g.wait(o.boot_timeout)
        if not boot and g.qemu.poll() is not None:      # the emulator ended, not the guest: once more
            info["emulator"] = f"ended by itself, exit {g.qemu.returncode}"
            shutil.rmtree(f"{g.d}/seed"); g.boot(); boot = g.wait(o.boot_timeout)
        if not boot:
            row("the guest starts and lets us in", False, f"no ssh after {time.time() - t0:.0f} s, emulator {g.qemu.poll()}: see console.log")
            return name, info, rows
        info["boot_seconds"] = round(time.time() - t0)
        if o.hook:
            row("the hook ran", *(lambda r: (r[0] == 0, r[1][-300:]))(g.ssh("sudo bash -s", stdin=open(o.hook, "rb").read())))
        # 1 the one line, as the documentation has it
        ship = f"--ship http --set HTTP_URL=http://{HOST}:{o.collector}/{name} --set 'HTTP_AUTH_VALUE=Bearer lab-token' --set VECTOR_URL=http://{HOST}:{port}/vector-{g.arch}.tgz" if o.ship else ""
        line = f"curl -fsSL http://{HOST}:{port}/get.sh | sudo bash -s -- --source http://{HOST}:{port}/kit.tar.gz --sha256 {sha} {ship} {o.args}".strip()

        def arrived(when):
            """Everything in the event files so far has to get here."""
            if not o.ship:
                return
            want = {l for l in g.ssh("sudo sh -c 'cat /var/log/yelloweye/events-*.json'")[1].splitlines() if l.startswith("{") and l.endswith("}")}
            for _ in range(60):
                if want <= Collector.got[name]:
                    break
                time.sleep(1)
            rc, said = g.ssh("sudo bash /opt/yelloweye/shipping/setup.sh --status")
            row(f"the shipper, {when}: everything written has arrived", want and want <= Collector.got[name] and rc == 0, f"{len(want & Collector.got[name])} of {len(want)}; exit {rc}; {' / '.join(said.strip().splitlines()[-3:])}")
        def auditd(phase):
            out = g.script("auditd.sh", phase)[1]
            open(f"{g.d}/auditd.txt", "a").write(f"---- {phase}\n{out}")
            said = re.findall(r"(?m)^(ok|NO) (.*)$", out)
            for ok, what in said or [("NO", f"{phase}: nothing was said")]:
                row(*[what, True] if ok == "ok" else [what.split(": ", 1)[0], False, what])
            return bool(said)
        if o.auditd:
            auditd("rules")
        rc, out = g.ssh(line, timeout=900)
        with open(f"{g.d}/install.txt", "w") as f:
            f.write(out)
        row("the one line installs it", rc == 0 and "yelloweyed is running" in out, f"exit {rc}; " + " / ".join(out.strip().splitlines()[-4:]))
        if rc:
            return name, info, rows
        if o.auditd:
            auditd("replace")
            g.ssh("sudo systemctl reboot")
            if not g.wait(o.boot_timeout, boot):
                row("it starts again", False, "no ssh")
                return name, info, rows
            g.ssh("for i in $(seq 90); do [ \"$(systemctl is-active yelloweyed)\" = activating ] || break; sleep 1; done; sleep 3")
            auditd("after"); auditd("undo")
            # And the other way in: the one line does it all, and takes it back.
            rc, out = g.ssh(line + " --check --replace-auditd", timeout=600)
            row("the one line with --check --replace-auditd says what becomes of the rules, and changes nothing",
                rc == 0 and "nothing was changed." in out and ("covered: " in out or "no audit rules" in out) and g.ssh("systemctl is-active auditd")[1].strip() == "active", f"exit {rc}")
            rc, out = g.ssh(line + " --replace-auditd --replace-config", timeout=900)
            fallback = "20-fallback.conf" in g.state().get("dropins", "")
            row("the one line with --replace-auditd", rc == (5 if fallback else 0), f"exit {rc}; " + " / ".join(out.strip().splitlines()[-4:]))
            auditd("line")
            rc, out = g.ssh(line.replace("bash -s --", "bash -s -- --uninstall"), timeout=300)
            row("the one line with --uninstall", rc == 0, f"exit {rc}; " + " / ".join(out.strip().splitlines()[-4:]))
            auditd("gone")
            return name, info, rows
        if o.then:
            rc, out = g.ssh(f"sudo sh -c {shlex.quote('cd /opt/yelloweye && ' + o.then)}", timeout=3600)
            open(f"{o.out}/{name}/then.txt", "w").write(out)
            row(o.then, rc == 0, f"exit {rc}; " + " / ".join(out.strip().splitlines()[-3:]))
            return name, info, rows
        s = g.state()
        info["state"] = s
        fallback = "20-fallback.conf" in s.get("dropins", "")
        info["fallback"] = fallback
        row("the service runs, starts with the host, and has not been restarted", s.get("active") == "active" and s.get("enabled") == "enabled" and s.get("restarts", "") in ("0", ""), f"{s.get('active')}, {s.get('enabled')}, restarts {s.get('restarts')}")
        aslong = "10-as-root.conf" in s.get("dropins", "")
        row("its account and what is left of its capabilities", s.get("user") == ("root root" if aslong else "yelloweye yelloweye") and s.get("caps", "x x").split()[0].strip("0") == "" and (fallback or s.get("caps", "x x").split()[-1].strip("0") == ""),
            f"{s.get('user')}; effective: {s.get('caps')}; drop-ins: {s.get('dropins') or 'none'}")
        # As root only where there is no other way: a systemd that does not know the capabilities, or
        # kprobes (arm64 before 6.4) on Debian and Ubuntu, which leave those to root.
        k = tuple(map(int, re.findall(r"\d+", s.get("kernel", "0.0"))[:2]))
        must = int(re.sub(r"\D.*", "", s.get("systemd", "0")) or 0) < 246 or (g.arch == "aarch64" and k < (6, 4) and name.startswith(("debian", "ubuntu")))
        if not fallback:
            row("as root only where it has to be", aslong == must, f"systemd {s.get('systemd')}, Linux {s.get('kernel')}: {'root' if aslong else 'its own account'}")
        row("the files belong to it and to the readers' group", s.get("logfile", "").startswith("640 ") and s.get("logfile", "").endswith("yelloweye-logreaders") and s.get("logdir", "").startswith("750 "), f"{s.get('logdir')}; {s.get('logfile')}; configuration {s.get('conf')}")
        rc, out = g.ssh("sudo /usr/local/libexec/yelloweye/yelloweyed --doctor", timeout=300)
        with open(f"{g.d}/doctor.txt", "w") as f:
            f.write(out)
        warn = [re.sub(r"\s+", " ", l.strip()) for l in out.splitlines() if re.match(r"\s+(WARN|FAIL)", l)]
        row("the doctor, against the running service", rc in (0, 3) and "FAIL" not in out, f"exit {rc}; " + (" / ".join(warn) or out.strip().splitlines()[-1]))
        # 2 what is reported
        def act_and_look():
            did = {l[4:].strip() for l in g.script("acts.sh", HOST, str(port))[1].splitlines() if l.startswith("did ")}
            g.wrong_password()
            g.ssh("true")
            time.sleep(4)
            return did, g.events()
        did, ev = act_and_look()
        info["events"], info["did"], info["mix"] = len(ev), sorted(did), collections.Counter(e["ActionType"] for e in ev).most_common()
        # Before Linux 3.16 the kernel passes audit messages to nobody but auditd: the heartbeat has to say so.
        beat = next((e["_a"] for e in reversed(ev) if e["ActionType"] == "SensorHeartbeat"), {})
        mute = fallback and "audit" in beat.get("ProgramsMissing", "").split(",") and "LogonFailed" in beat.get("ActionsMissing", "")
        # Without BPF the account messages depend on the host's auditing. Where it is off, the doctor has
        # to say so; then it is switched on, as the doctor advises, and they have to come.
        deaf = fallback and not mute and re.search(r"WARN +auditing", out)
        info["auditing"] = "off, and said so" if deaf else "passed to auditd only, and said so" if mute else ""
        for act, (check, inf) in ACTS.items():
            if act in did and (inf or not fallback) and not ((deaf or mute) and act in AUDITED):
                row(f"act: {act}", check(ev))
        info["skipped"] = sorted(set(ACTS) - did)
        if deaf:
            rc, said = g.script("audit-on.py")
            did, ev = act_and_look()
            for act in AUDITED:
                if act in did:
                    row(f"act, after switching auditing on: {act}", ACTS[act][0](ev), said)
        if mute:
            e = has(ev, "LogonSuccess", LogonType="RemoteInteractive", AccountName="lab")
            row("logon over ssh, from the session number: the account, without an address", e and not e.get("RemoteIP"), e and f"{e['AccountName']}, {e['_a']}")
        else:
            # An sshd with "UseDNS yes" (Amazon Linux 2) reports the name, and with it the address this name
            # resolves to: here the gateway's IPv6 one. The sensor's own event about the connection has the real one.
            named = has(ev, "InboundConnectionAccepted", RemoteIP=HOST) and next((x for x in ev if x["ActionType"] == "LogonSuccess" and x["_a"].get("RemoteDeviceName") in ("_gateway", "gateway")), None)
            info["sshd_names"] = bool(named)
            real = {} if named else {"RemoteIP": HOST}
            e = has(ev, "LogonSuccess", LogonType="RemoteInteractive", AccountName="lab", **real)
            row("logon over ssh, with the account and the address", e, e and f"{e['AccountName']} from {e['RemoteIP']}, {e['_a']}")
            e = has(ev, "LogonFailed", AccountName="lab", **real)
            row("a wrong password over ssh", e, e and f"{e['AccountName']} from {e['RemoteIP']}, {e['_a']}")
        beats = [e for e in ev if e["ActionType"] == "SensorHeartbeat"]
        last = beats[-1]["_a"] if beats else {}
        info["heartbeat"] = last
        row("nothing lost", beats and not last.get("KernelDropped") and not last.get("OutputErrors") and not last.get("Unaccounted"), f"{len(ev)} events; missing: {last.get('ActionsMissing') or 'nothing'}; config: {last.get('Config')}")
        arrived("after the acts")
        # The sensor's own syslog output, by the ways the documentation has; SELinux has a say in it.
        said = g.script("syslog.sh")[1].splitlines()
        info["syslog"] = "; ".join(said)
        row("its own syslog output: over TCP, and through rsyslog where the host has it", "tcp 3 of 3" in said and ("rsyslog 3 of 3" in said or "rsyslog absent" in said), info["syslog"])
        # 3 a restart of the guest
        g.ssh("sudo systemctl reboot")
        boot2 = g.wait(o.boot_timeout, boot)
        if boot2:                           # ssh can be up before the sensor is: these guests are slow
            g.ssh("for i in $(seq 90); do [ \"$(systemctl is-active yelloweyed)\" = activating ] || break; sleep 1; done; sleep 3")
            g.ssh("true"); time.sleep(5)
        s2, ev2 = (g.state(), g.events()) if boot2 else ({}, [])
        new = [e for e in ev2 if boot2 and e.get("SensorBootId", "").replace("-", "")[:8] == boot2.replace("-", "")[:8]]
        row("after a restart of the host: running again, and logons are reported", s2.get("active") == "active" and has(new, "LogonSuccess", LogonType="RemoteInteractive", AccountName="lab"), f"{s2.get('active')}, restarts {s2.get('restarts')}; {len(new)} events since")
        row("no denial by the security module", s.get("denials", "0") == "0" and s2.get("denials", "0") == "0", f"SELinux {s.get('selinux')} ({s.get('context') or 'no label'}), AppArmor {s.get('apparmor') or 'N'}; {s.get('denial') or s2.get('denial') or 'none'}")
        arrived("after the restart")
        # 4 the installer again, and the way out
        rc, out = g.ssh(line, timeout=900)
        s3 = g.state()
        row("the one line a second time: updates and keeps the configuration", rc == 0 and s3.get("active") == "active" and s3.get("kit") == "/opt/yelloweye" and "is now" not in out, f"exit {rc}; {s3.get('kit')}")
        rc, out = g.ssh(f"curl -fsSL http://{HOST}:{port}/get.sh | sudo bash -s -- --uninstall", timeout=300)
        left = g.ssh("sudo sh -c 'ls -d /usr/local/libexec/yelloweye* /usr/local/lib/yelloweye* /etc/systemd/system/yelloweye* /etc/yelloweye/ship /var/lib/yelloweye* /opt/yelloweye /etc/yelloweye /var/log/yelloweye 2>/dev/null; pgrep -x yelloweyed; pgrep -x ye-kern; systemctl is-active yelloweyed'")[1].split()
        row("--uninstall leaves the configuration and the logs, and nothing else", rc == 0 and set(left) - {"inactive", "unknown", "failed"} == {"/etc/yelloweye", "/var/log/yelloweye"}, f"exit {rc}; left: {' '.join(left)}")
    except Exception as x:  # noqa: BLE001  a guest that breaks the test is a finding about that guest
        row("the test itself", False, f"{type(x).__name__}: {x}")
    finally:
        info["seconds"] = round(time.time() - t0)
        g.end()
        json.dump({"info": info, "rows": rows}, open(f"{g.d}/result.json", "w"), indent=1)
    return name, info, rows


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("--images", required=True); a.add_argument("--out", required=True); a.add_argument("--only", default="")
    a.add_argument("--jobs", type=int, default=2); a.add_argument("--smp", type=int, default=2); a.add_argument("--boot-timeout", type=int, default=600)
    a.add_argument("--args", default=""); a.add_argument("--ship", default=""); a.add_argument("--hook", default=""); a.add_argument("--extra", action="append", default=[], help="a file to serve to the guests beside the kit")
    a.add_argument("--keep", action="store_true"); a.add_argument("--then", default=""); a.add_argument("--auditd", action="store_true")
    o = a.parse_args()
    o.out = os.path.abspath(o.out)
    os.makedirs(f"{o.out}/www", exist_ok=True)
    key = f"{o.out}/key"
    if not os.path.exists(key):
        subprocess.run(["ssh-keygen", "-q", "-t", "rsa", "-b", "3072", "-N", "", "-C", "yelab", "-f", key], check=True)
    kit = pack()
    open(f"{o.out}/www/kit.tar.gz", "wb").write(kit)
    shutil.copy(f"{KIT}/get.sh", f"{o.out}/www/get.sh")
    for x in o.extra:
        shutil.copy(x, f"{o.out}/www/")
    port = serve(f"{o.out}/www")
    if o.ship:
        for arch in ("x86_64", "aarch64"):
            f = next((f for f in (f"{o.ship}/{arch}.tgz", f"{o.ship}/vector-0.60.0-{arch}-unknown-linux-musl.tar.gz") if os.path.exists(f)), None)
            if f:
                shutil.copy(f, f"{o.out}/www/vector-{arch}.tgz")
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Collector)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        o.collector = srv.server_address[1]
    o.args, o.then = (x.replace("@WWW@", f"http://{HOST}:{port}").replace("@HOST@", HOST) for x in (o.args, o.then))
    names = [n for n in IMAGES if (not o.only or n in o.only.split(",")) and os.path.exists(f"{o.images}/{n}.qcow2")]
    bad = 0
    with cf.ThreadPoolExecutor(o.jobs) as ex:
        for f in cf.as_completed([ex.submit(test, n, o, key, port, hashlib.sha256(kit).hexdigest()) for n in names]):
            n, info, rows = f.result()
            fails = [r for r in rows if not r[1]]
            bad += len(fails)
            print(f"{n:16} {len(rows) - len(fails)} of {len(rows)} ok, {info.get('seconds')} s" + "".join(f"\n    FAIL {c}: {d}" for c, _, d in fails), flush=True)
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main())
