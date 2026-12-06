#!/usr/bin/env python3
"""dev/fixture_sensor.py: a throwaway stand-in for the real sensor's process module.
NOT the sensor. It exists to test the plumbing end to end before yelloweye's Defender
profile does: one eBPF hook (sched_process_exec, read through bpftrace) -> Defender-profile
JSON Lines -> validate_events.py, harness.sh SENSOR_GLOB scoring, and AMA if you like.

Run as root:  python3 dev/fixture_sensor.py [--dir /var/log/yelloweye] [--group yelloweye-logreaders]
Stop with Ctrl-C or SIGTERM.
"""
import argparse
import grp
import json
import os
import pathlib
import pwd
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

# The bpftrace program: one line per exec, the fields separated by a vertical bar, the
# argument block last and printed with its non-printable bytes escaped. It is written for
# bpftrace 0.19 and later; main() adapts it for older versions.
BT = r"""
tracepoint:sched:sched_process_exec
{
  $mm = curtask->mm;
  printf("E|%d|%d|%d|%u|%u|%s|%s|%r\n", pid, curtask->real_parent->tgid, uid,
         curtask->loginuid.val, curtask->sessionid, comm, str(args.filename),
         buf(uptr($mm->arg_start), $mm->arg_end - $mm->arg_start));
}
"""
# UNSET: what the kernel has for "no login uid" and "no session": all 32 bits set.
# LOADER: a file name that is the dynamic loader's.
UNSET = 4294967295
LOADER = re.compile(r"(^|/)ld-[^/]*\.so[^/]*$|(^|/)ld64\.so\.\d$")


# iso: UTC with milliseconds and Z, the time format of the sensor.
def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def unescape_argv(raw):
    # bpftrace %r renders non-printables as \xNN; argv entries are NUL separated
    parts = re.split(r"\\x00", raw)
    return [re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), p) for p in parts if p]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default="/var/log/yelloweye")
    ap.add_argument("--group", default="")
    a = ap.parse_args()
    bpftrace = shutil.which("bpftrace")
    if os.geteuid() != 0 or not bpftrace:
        sys.exit("needs root and bpftrace")
    ver = subprocess.run([bpftrace, "--version"], capture_output=True, text=True, check=False).stdout
    m = re.search(r"(\d+)\.(\d+)", ver)
    script = BT if m and (int(m.group(1)) > 0 or int(m.group(2)) >= 19) else BT.replace("args.", "args->")
    with tempfile.NamedTemporaryFile("w", suffix=".bt", delete=False) as fh:
        fh.write(script)
        bt_path = fh.name

    # The identity columns: the host name, the machine id (the host name where there is none),
    # and the boot id as the id of the session.
    host = socket.gethostname()
    device = pathlib.Path("/etc/machine-id").read_text().strip() if os.path.exists("/etc/machine-id") else host
    boot = pathlib.Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    gid = grp.getgrnam(a.group).gr_gid if a.group else 0
    out_dir = pathlib.Path(a.dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    os.chown(out_dir, 0, gid)
    os.chmod(out_dir, 0o750)
    seq = 0
    if not os.path.isdir("/sys/kernel/tracing/events") and not os.path.isdir("/sys/kernel/debug/tracing/events"):
        subprocess.run(["mount", "-t", "tracefs", "nodev", "/sys/kernel/tracing"], check=False)
    # bpftrace's default 64-byte string limit keeps the program under the 512-byte BPF stack;
    # longer argv is truncated here. The real sensor reads argv into a per-CPU buffer instead.
    # -B none: bpftrace does not buffer its output, so a line arrives when it is printed.
    proc = subprocess.Popen([bpftrace, "-B", "none", bt_path], stdout=subprocess.PIPE, text=True, errors="replace")
    signal.signal(signal.SIGTERM, lambda *_: proc.terminate())
    names = {}
    try:
        # One event per line of bpftrace's output. ReportId counts up from 1. The name of a user is
        # looked up once per uid. The file of the current hour is created with the group and the mode
        # (0640) that the agent's reader group needs.
        for line in proc.stdout:
            if not line.startswith("E|"):
                continue
            _, pid, ppid, uid, login, ses, comm, filename, argv_raw = line.rstrip("\n").split("|", 8)
            argv = unescape_argv(argv_raw)
            now = datetime.now(timezone.utc)
            uid_i = int(uid)
            if uid_i not in names:
                try:
                    names[uid_i] = pwd.getpwuid(uid_i).pw_name
                except KeyError:
                    names[uid_i] = str(uid_i)
            seq += 1
            rec = {
                "TimeGenerated": iso(now), "DeviceName": host, "DeviceId": device, "SensorBootId": boot,
                "SensorVersion": "fixture-0", "ActionType": "ProcessCreated", "ReportId": seq,
                "FileName": os.path.basename(filename), "FolderPath": filename, "ProcessId": int(pid),
                "ProcessCommandLine": " ".join(argv), "ProcessCreationTime": iso(now),
                "ProcessUniqueId": f"{boot}:{pid}:{int(now.timestamp() * 1e6)}", "ProcessComm": comm,
                "ExecPath": filename, "IsMemfdExec": comm.startswith("memfd:") or filename.startswith("/dev/fd/"),
                "IsLoaderExec": bool(LOADER.search(filename)), "AccountName": names[uid_i], "AccountUid": uid_i,
                "InitiatingProcessId": int(ppid),
            }
            if int(login) != UNSET:
                rec["LoginUid"] = int(login)
            if int(ses) != UNSET:
                rec["LoginSessionId"] = int(ses)
            path = out_dir / f"events-{now.strftime('%Y%m%d%H')}.json"
            new = not path.exists()
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, separators=(",", ":")) + "\n")
            if new:
                os.chown(path, 0, gid)
                os.chmod(path, 0o640)
    except KeyboardInterrupt:
        pass
    finally:
        proc.terminate()
        proc.wait()
        os.unlink(bt_path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
