#!/usr/bin/env python3
"""auditd/compare.py: does this sensor see what auditd sees?

For each set of audit rules given, it starts auditd with those rules and the sensor with the
configuration that yelloweyed --from-audit makes from them, both at the same time, and does the
things the rules are about: every one in a process of its own, as a user who has logged in. Then it
compares, process by process: which keys did auditd write, which tags did the sensor. A key that is
missing on the sensor's side is a failure unless KNOWN below says why.

  sudo python3 -I exec-corpus/auditd/compare.py --out /root/cmp /usr/share/doc/auditd/examples/rules/30-stig.rules
  options: --audit-root DIR   a package of auditd that was unpacked and not installed
           --lib DIR          where its libraries are
           --sensor DIR       where yelloweyed and ye-kern are (sensor/bin)

LAB HOST ONLY. It loads and removes audit rules, so it does not start where rules are loaded or an
auditd is running. Nothing on the host is changed by the activity: files are opened for writing and
not written, a mode is set to what it was, a host name is set in a namespace of its own.
"""
import argparse
import collections
import ctypes
import glob
import json
import os
import re
import signal
import socket
import stat
import subprocess
import sys
import time

libc = ctypes.CDLL(None, use_errno=True)
NOBODY = 65534

# What auditd writes and the sensor does not, with the reason: by (act, key), (act, None) or (None, key).
KNOWN = {
    ("adjtimex_read", None): "adjtimex that only asks: SystemTimeChanged is for a clock that is moved",
    ("ptrace_poke", "code-injection"): "the POKE request: the sensor reports the attaching before it",
    ("ptrace_attach", "successful-access"): "Python reads /proc/self/stat before it forks: FileRead leaves /proc and /sys out",
    ("ptrace_poke", "successful-access"): "the same",
    (None, "external-access"): "a connection to a unix socket that is not one of watch.sockets",
    ("module_garbage", None): "a call that fails for another reason than a refusal changes nothing",
}


# ---- the activity ------------------------------------------------------------------------

def quiet(f, *a):
    """Calls f and swallows a refusal: being refused is the point of half of these."""
    try:
        return f(*a)
    except OSError:
        return None


def as_nobody():
    os.setgroups([])
    os.setresgid(NOBODY, NOBODY, NOBODY)
    os.setresuid(NOBODY, NOBODY, NOBODY)


def sysc(name, *a):
    nr = {"x86_64": {"adjtimex": 159, "ptrace": 101, "setns": 308, "sethostname": 170, "finit_module": 313, "clock_settime": 227, "clone": 56, "truncate": 76},
          "aarch64": {"adjtimex": 171, "ptrace": 117, "setns": 268, "sethostname": 161, "finit_module": 273, "clock_settime": 112, "clone": 220, "truncate": 45}}[os.uname().machine][name]
    return libc.syscall(nr, *a)


def child():
    pid = os.fork()
    if not pid:
        time.sleep(5)
        os._exit(0)
    return pid


def poke():
    pid = child()
    sysc("ptrace", 16, pid, None, None)
    os.waitpid(pid, 0)
    sysc("ptrace", 4, pid, None, None)  # to address 0: fails, and is a request all the same
    sysc("ptrace", 17, pid, None, None)
    os.kill(pid, 9)
    os.waitpid(pid, 0)


def tcp():
    s = socket.create_server(("127.0.0.1", 0))
    c = socket.create_connection(s.getsockname())
    s.accept()[0].close()
    c.close()


def write_open(p):
    return lambda: quiet(lambda: os.close(os.open(p, os.O_WRONLY | os.O_APPEND)))


def run(*a):
    return lambda: os.execv(a[0], list(a))


def refused(f, *a):
    def act():
        as_nobody()
        quiet(f, *a)
    return act


def unshared(flag, f, *a):
    def act():
        os.unshare(flag)
        f(*a)
    return act


def acts(d):
    """name: (what to do, what has to exist for it)"""
    f, e = d + "/file", d + "/etc.test"
    for p in (f, e):
        with open(p, "w") as h:
            h.write("x\n")
    os.mkdir(d + "/dir")
    os.mkdir(d + "/mnt")
    out = {
        "create": (lambda: os.close(os.open(d + "/new", os.O_CREAT | os.O_WRONLY, 0o600)), None),
        "create_open": (lambda: os.close(sysc_open(d + "/new2")), None),
        "read": (lambda: os.close(os.open(f, os.O_RDONLY)), None),
        "modify": (write_open(f), None),
        "truncate": (lambda: os.truncate(f, 1), None),
        "chmod": (lambda: os.chmod(f, 0o600), None),
        "fchmod": (lambda: os.fchmod(os.open(f, os.O_RDONLY), 0o640), None),
        "chown": (lambda: os.chown(f, 1, 1), None),
        "lchown": (lambda: os.lchown(f, 0, 0), None),
        "setxattr": (lambda: os.setxattr(f, "user.ye", b"1"), None),
        "removexattr": (lambda: os.removexattr(f, "user.ye"), None),
        "link": (lambda: os.link(f, d + "/hard"), None),
        "symlink": (lambda: os.symlink(f, d + "/soft"), None),
        "rename": (lambda: os.rename(d + "/hard", d + "/hard2"), None),
        "unlink": (lambda: os.unlink(d + "/hard2"), None),
        "mkdir": (lambda: os.mkdir(d + "/dir2"), None),
        "rmdir": (lambda: os.rmdir(d + "/dir"), None),
        "denied_read": (refused(os.open, "/etc/shadow", os.O_RDONLY), "/etc/shadow"),
        "denied_write": (refused(os.open, "/etc/passwd", os.O_WRONLY | os.O_APPEND), None),
        "denied_create": (refused(os.open, "/etc/ye.test", os.O_CREAT | os.O_WRONLY, 0o600), None),
        "denied_truncate": (refused(os.truncate, "/etc/passwd", 0), None),
        "denied_chmod": (refused(os.chmod, "/etc/passwd", 0o644), None),
        "denied_chown": (refused(os.chown, "/etc/passwd", 0, 0), None),
        "denied_unlink": (refused(os.unlink, "/etc/passwd"), None),
        "denied_rename": (refused(os.rename, "/etc/passwd", "/etc/ye.test"), None),
        "denied_clock": (refused(sysc, "clock_settime", 0, b"\0" * 16), None),
        "denied_module": (refused(sysc, "finit_module", 0, b"", 0), "/proc/modules"),
        "module_garbage": (lambda: sysc("finit_module", os.open(f, os.O_RDONLY), b"", 0), "/proc/modules"),
        "adjtimex_read": (lambda: sysc("adjtimex", ctypes.create_string_buffer(512)), None),
        "sethostname": (unshared(0x04000000, lambda: sysc("sethostname", b"ye", 2)), None),
        "unshare": (lambda: os.unshare(0x20000), None),
        "setns": (lambda: sysc("setns", os.open("/proc/self/ns/net", os.O_RDONLY), 0), None),
        "clone_ns": (clone_ns, None),
        "mount": (unshared(0x20000, lambda: libc.mount(b"none", (d + "/mnt").encode(), b"tmpfs", 0, None)), None),
        "ptrace_attach": (lambda: (lambda p: (sysc("ptrace", 16, p, None, None), os.waitpid(p, 0), os.kill(p, 9)))(child()), None),
        "ptrace_poke": (poke, None),
        "tcp": (tcp, None),
        "sudoers_d": (lambda: (os.close(os.open("/etc/sudoers.d/ye.test", os.O_CREAT | os.O_WRONLY, 0o440)), os.unlink("/etc/sudoers.d/ye.test")), "/etc/sudoers.d"),
    }
    for p in ("/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow", "/etc/security/opasswd", "/etc/hosts", "/etc/hostname", "/etc/issue", "/etc/issue.net",
              "/etc/sudoers", "/etc/localtime", "/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog", "/var/run/utmp", "/var/log/faillog"):
        out["write " + p] = (write_open(p), p)
    out["chmod /etc/passwd"] = (lambda: os.chmod("/etc/passwd", stat.S_IMODE(os.stat("/etc/passwd").st_mode)), None)
    for p in ("/usr/bin/su", "/usr/bin/sudo", "/usr/bin/passwd", "/usr/bin/mount", "/usr/bin/newgrp", "/usr/bin/gpasswd", "/usr/bin/umount", "/usr/bin/crontab",
              "/usr/bin/pkexec", "/usr/bin/systemd-run", "/usr/bin/pip", "/usr/bin/npm"):
        out["run " + p] = (run(p, "--version"), p)
        out["run as a user " + p] = (lambda p=p: (as_nobody(), run(p, "--version")()), p)
    return out


def sysc_open(p):
    """open(2) where the architecture has it."""
    if os.uname().machine != "x86_64":
        return os.open(p, os.O_CREAT | os.O_WRONLY, 0o600)
    return libc.syscall(2, p.encode(), os.O_CREAT | os.O_WRONLY, 0o600)


def clone_ns():
    pid = sysc("clone", 0x10000000 | 17, None, None, None, None)
    if pid == 0:
        os._exit(0)
    os.waitpid(pid, 0)


def act_all(d):
    """Runs every act in a process of its own and prints its number and name."""
    todo = acts(d)
    null = os.open("/dev/null", os.O_RDWR)  # here and not in each act: auditd has a record of every open
    for name, (f, needs) in todo.items():
        if needs and not os.path.exists(needs):
            continue
        pid = os.fork()
        if not pid:
            for i in (0, 1, 2):
                os.dup2(null, i)
            try:
                f()
            except BaseException:
                os._exit(3)
            os._exit(0)
        _, st = os.waitpid(pid, 0)
        print(json.dumps([pid, name, os.waitstatus_to_exitcode(st)]), flush=True)


# ---- both sides --------------------------------------------------------------------------

def audit_keys(path):
    """pid to the keys auditd wrote for it, and how many bytes it wrote."""
    keys = collections.defaultdict(set)
    size = 0
    for name in glob.glob(path + "/audit.log*"):
        size += os.path.getsize(name)
        for line in open(name, errors="replace"):
            m = re.search(r"^type=SYSCALL .* pid=(\d+) .* key=(\S+)", line)
            if not m or m[2] == "(null)":
                continue
            k = m[2]
            k = k.strip('"') if k[0] == '"' else bytes.fromhex(k).decode(errors="replace")
            keys[int(m[1])].update(k.split("\x01"))
    return keys, size


def sensor_tags(path):
    tags, types, size = collections.defaultdict(set), collections.defaultdict(set), 0
    for name in glob.glob(path + "/events-*.json"):
        size += os.path.getsize(name)
        for line in open(name):
            e = json.loads(line)
            a = json.loads(e.get("AdditionalFields", "{}"))
            pid = e.get("ProcessId") if e["ActionType"] == "ProcessCreated" else e.get("InitiatingProcessId")
            types[pid].add(e["ActionType"])
            tags[pid].update(x for x in a.get("Tags", "").split(",") if x)
    return tags, types, size


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    here = os.path.dirname(os.path.abspath(__file__))
    ap.add_argument("rules", nargs="*")
    ap.add_argument("--out")
    ap.add_argument("--audit-root", default="")
    ap.add_argument("--lib")
    ap.add_argument("--sensor", default=here + "/../../sensor/bin")
    ap.add_argument("--act", help=argparse.SUPPRESS)
    o = ap.parse_args()
    if o.act:
        return act_all(o.act)
    if os.geteuid() or not o.rules or not o.out:
        ap.error("run as root, with rules and --out")
    env = dict(os.environ, LD_LIBRARY_PATH=o.lib) if o.lib else dict(os.environ)
    ctl = lambda *a: subprocess.run([o.audit_root + "/usr/sbin/auditctl", *a], env=env, capture_output=True, text=True)
    if "No rules" not in ctl("-l").stdout or subprocess.run(["pgrep", "-x", "auditd"], capture_output=True).returncode == 0:
        sys.exit("compare: audit rules are loaded here, or auditd is running: use a host where they are not")
    was = re.search(r"enabled (\d)", ctl("-s").stdout)[1]
    out = os.path.abspath(o.out)
    os.makedirs(out, mode=0o700)
    bad = 0
    for rules in o.rules:
        name = os.path.basename(rules).removesuffix(".rules")
        d = f"{out}/{name}"
        for sub in ("audit", "conf/plugins.d", "sensor", "work"):
            os.makedirs(f"{d}/{sub}", mode=0o700)
        os.chmod(out, 0o711), os.chmod(d, 0o711), os.chmod(d + "/work", 0o755)
        with open(d + "/conf/auditd.conf", "w") as f:
            f.write(f"local_events = yes\nwrite_logs = yes\nlog_file = {d}/audit/audit.log\nlog_format = RAW\nflush = NONE\nmax_log_file = 500\nmax_log_file_action = IGNORE\n"
                    f"space_left = 75\nspace_left_action = IGNORE\nadmin_space_left = 50\nadmin_space_left_action = IGNORE\ndisk_full_action = IGNORE\ndisk_error_action = IGNORE\n"
                    f"plugin_dir = {d}/conf/plugins.d\nq_depth = 2000\noverflow_action = IGNORE\n")
        os.chmod(d + "/conf/auditd.conf", 0o600)
        with open(d + "/config.json", "w") as f:
            r = subprocess.run([o.sensor + "/yelloweyed", "--from-audit", rules], stdout=f, stderr=subprocess.PIPE, text=True)
        if r.returncode:
            sys.exit(f"compare: {rules}: {r.stderr}")
        procs = []
        try:
            procs.append(subprocess.Popen([o.audit_root + "/usr/sbin/auditd", "-n", "-c", d + "/conf"], env=env, stdout=open(d + "/auditd.log", "w"), stderr=subprocess.STDOUT))
            procs.append(subprocess.Popen([o.sensor + "/yelloweyed", "--config", d + "/config.json", "--out-dir", d + "/sensor", "--rate", "0"], stderr=open(d + "/sensor.log", "w")))
            for _ in range(100):
                if "started:" in open(d + "/sensor.log").read():
                    break
                time.sleep(0.1)
            else:
                sys.exit("compare: the sensor did not start: " + open(d + "/sensor.log").read())
            ctl("-D"), ctl("-b", "65536"), ctl("-e", "1")
            loaded = refused = 0
            for line in open(rules):  # one by one: a rule about a file that is not here must not stop the others
                if line.startswith("-a") or line.startswith("-w"):
                    if ctl(*line.split()).returncode:
                        refused += 1
                    else:
                        loaded += 1
            time.sleep(1)
            # As somebody who has logged in: the login id is set once and stays.
            a = subprocess.run([sys.executable, "-I", os.path.abspath(__file__), "--act", d + "/work"], capture_output=True, text=True,
                               preexec_fn=lambda: open("/proc/self/loginuid", "w").write("1000"))
            time.sleep(2)
            lost = re.search(r"lost (\d+)", ctl("-s").stdout)[1]
        finally:
            ctl("-D"), ctl("-e", was)
            for p in procs[::-1]:
                p.send_signal(signal.SIGTERM)
                p.wait(20)
        done = [json.loads(x) for x in a.stdout.splitlines()]
        if a.returncode or not done:
            sys.exit("compare: the activity failed: " + a.stderr)
        keys, asize = audit_keys(d + "/audit")
        tags, types, ssize = sensor_tags(d + "/sensor")
        same = more = known = 0
        for pid, act, _ in done:
            for k in sorted(keys[pid]):
                if k in tags[pid]:
                    same += 1
                    continue
                why = KNOWN.get((act, k)) or KNOWN.get((act, None)) or (KNOWN.get((None, k)) if act != "tcp" else None)
                if why:
                    known += 1
                    print(f"  known    {act}: key {k}: {why}")
                else:
                    bad += 1
                    print(f"  MISSING  {act}: key {k}, the sensor has {sorted(types[pid])} with {sorted(tags[pid])}")
            more += len(tags[pid] - keys[pid])
        n = sum(1 for p, _, _ in done if keys[p])
        seen = sum(1 for p, _, _ in done if types[p])
        print(f"{name}: {loaded} rules ({refused} that auditctl does not take here), {len(done)} acts: auditd has keys on {n} (lost {lost}), the sensor events on {seen}; keys on both {same}, "
              f"only auditd {known} known, only the sensor {more}; written {asize} and {ssize} bytes", flush=True)
    print("compare: " + ("nothing missing" if not bad else f"{bad} missing"))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
