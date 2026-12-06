#!/usr/bin/env python3
"""score.py: turn the observers' logs into an exec-visibility matrix.

Usage: score.py <out-dir>     (harness.sh calls this)
Writes results.md and results.json to <out-dir> and prints the matrix.

A test counts as "seen" by an observer if it recorded an exec of the test's
target: argv[0] basename is mark-TNN and argv contains MARK-TNN (or the special
shapes for the sh -c and ld.so rows).

Ground truth is strace when it ran, otherwise auditd or eBPF seeing the test.
A test that ground truth never saw is "not run" (missing prerequisite, such as
no python3), not a miss. An observer that could not run is "n/a".
"""
import glob
import json
import os
import re
import sys
from dataclasses import dataclass
from datetime import datetime, timezone


# Rec is one exec as one observer recorded it. The parsers below turn each observer's log into
# a list of these, so that the matching rules are written once and not per observer.
@dataclass
class Rec:
    image: str  # executable as this observer recorded it
    argv: str   # argv joined with spaces
    ok: bool    # exec succeeded (snoopy logs before the call, so always True there)


# A double-quoted string in strace's output, with its backslash escapes.
STR = r'"((?:[^"\\]|\\.)*)"'


# read_lines reads a log as text. Bytes that are not UTF-8 are replaced instead of raising.
def read_lines(path):
    with open(path, errors="replace") as fh:
        return fh.read().splitlines()


# parse_strace reads strace's files, one per process: every execve and execveat with its
# path, its argv and its return value. This is the ground truth: what a process asked for and
# whether the kernel did it.
def parse_strace(out):
    recs = []
    for path in sorted(glob.glob(os.path.join(out, "strace.*"))):
        for line in read_lines(path):
            m = re.match(r"^(execve|execveat)\((.*)\)\s+=\s+(-?\d+)", line)
            if not m:
                continue
            call, body, rc = m.groups()
            lm = re.search(r"\[(.*?)\]", body)
            argv = " ".join(re.findall(STR, lm.group(1))) if lm else ""
            # strace prints a pointer instead of a string when the path is unreadable
            # (EFAULT), and fds as 3</path> with -y; neither may crash scoring
            if call == "execve":
                im = re.match(STR, body)
                image = im.group(1) if im else "<unparsed path>"
            else:
                mm = re.match(r"^(\w+)(?:<[^>]*>)?, " + STR, body)
                image = (mm.group(2) or f"<fd {mm.group(1)}>") if mm else "<unparsed path>"
            recs.append(Rec(image, argv, rc == "0"))
    return recs


# parse_snoopy reads snoopy's log. snoopy logs from inside the process and before the call, so
# every one of its records counts as succeeded.
def parse_snoopy(out):
    recs, path = [], os.path.join(out, "snoopy.log")
    if os.path.exists(path):
        for line in read_lines(path):
            # Default 2.5.x format: "[login:.. ssh:.. sid:.. tty:.. uid:.. cwd:..]: <cmdline>"
            # (no filename field), so argv[0] is the only image hint snoopy gives.
            m = re.match(r"^\[.*?\]: (.*)$", line)
            if m:
                cmd = m.group(1)
                words = cmd.split()
                recs.append(Rec(words[0] if words else "", cmd, True))
    return recs


# parse_audit reads the output of ausearch -i, one event per block. The SYSCALL record has the
# call, the result and the executable; the EXECVE record has the arguments.
def parse_audit(out):
    recs, path = [], os.path.join(out, "audit.log")
    if not os.path.exists(path):
        return recs
    with open(path, errors="replace") as fh:
        blocks = fh.read().split("----")
    for block in blocks:
        sm = re.search(r"type=SYSCALL .*?syscall=(execve|execveat) success=(yes|no).*? exe=(.+?)(?: subj=| key=|$)", block, re.MULTILINE)
        if not sm:
            continue
        em = re.search(r"type=EXECVE msg=audit\(.*?\) : argc=\d+ (.*)", block)
        argv = ""
        if em:
            argv = " ".join(x.strip('"') for x in re.findall(r'a\d+=(".*?"|\S+)', em.group(1)))
        recs.append(Rec(sm.group(3).strip(), argv, sm.group(2) == "yes"))
    return recs


# parse_bpftrace reads the output of xc.bt and returns two lists: the execs that happened
# (sched_process_exec, with the argv of the attempt the same process made) and the attempts
# (syscall entry, whether they succeeded or not).
def parse_bpftrace(out):
    done, attempts, last = [], [], {}
    path = os.path.join(out, "bpftrace.log")
    if not os.path.exists(path):
        return done, attempts
    for line in read_lines(path):
        m = re.match(r"^ENTER (\w+) pid=(\d+) comm=(\S*) .*?file=(\S*) .*?argv=(.*)$", line)
        if m:
            _, pid, _, image, argv = m.groups()
            last[pid] = argv.strip()
            attempts.append(Rec(image or "<empty path>", argv.strip(), True))
            continue
        m = re.match(r"^EXEC pid=(\d+) old_pid=(\d+) comm=(\S*) file=(.*)$", line)
        if m:
            pid, old, _, image = m.groups()
            done.append(Rec(image, last.get(old, last.get(pid, "")), True))
    return done, attempts


NAIVE_TIMES = 0   # sensor events whose TimeGenerated had no time zone


def to_utc(value):
    """ISO 8601 (with Z or an offset) -> aware datetime; None if it doesn't parse.
    Compare datetimes, never strings: '...:28.512Z' sorts before '...:28Z' as text.
    A value without a zone is assumed UTC and counted (validate_events.py rejects those):
    comparing a naive datetime with an aware one raises TypeError."""
    global NAIVE_TIMES
    if not isinstance(value, str):
        return None
    try:
        t = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if t.tzinfo is None:
        NAIVE_TIMES += 1
        t = t.replace(tzinfo=timezone.utc)
    return t


def parse_sensor(out, pattern, run_start):
    """The sensor's own Defender-profile JSON Lines: ProcessCreated events since run_start.
    Corpus lines are copied to <out>/sensor.jsonl as evidence; nothing else is kept."""
    recs, keep = [], []
    if not pattern:
        return recs
    start = to_utc(run_start) or datetime.min.replace(tzinfo=timezone.utc)
    for path in sorted(glob.glob(pattern)):
        for line in read_lines(path):
            try:
                e = json.loads(line)
            except (ValueError, RecursionError):   # RecursionError: absurdly deep nesting
                continue
            t = to_utc(e.get("TimeGenerated")) if isinstance(e, dict) else None
            if not isinstance(e, dict) or e.get("ActionType") != "ProcessCreated" or t is None or t < start:
                continue
            argv = str(e.get("ProcessCommandLine") or "")
            recs.append(Rec(str(e.get("ExecPath") or e.get("FolderPath") or ""), argv, True))
            if "mark-T" in argv or "MARK-T" in argv:
                keep.append(line)
    with open(os.path.join(out, "sensor.jsonl"), "w", errors="backslashreplace") as fh:
        fh.write("\n".join(keep) + ("\n" if keep else ""))
    return recs


XC_BIN = "/var/lib/exec-corpus/bin"   # replaced from observers.json (xc_base) in main()


# mk is the path of a test's target.
def mk(n):
    return f"{XC_BIN}/mark-T{n:02d}"


# target(n) is the matching rule of the ordinary tests: an exec that succeeded, whose argv[0]
# is the target's name and whose arguments include the marker. The rules after it are for the
# rows where the kernel or a shell changes what an observer gets to see.
def target(n):
    want0, mark = f"mark-T{n:02d}", f"MARK-T{n:02d}"

    def f(r):
        t = r.argv.split()
        return r.ok and bool(t) and os.path.basename(t[0]) == want0 and mark in t
    return f


# sh_c(n) matches the shell that system() and popen() start: sh -c, with the target's path in
# the command.
def sh_c(n):
    return lambda r: r.ok and r.argv.split()[:2] == ["sh", "-c"] and mk(n) in r.argv


def script(n):
    """#! script: the kernel rewrites argv to {interpreter, script path, args}, so kernel-side
    observers record the interpreter as argv[0]; the script is any later argv entry."""
    want, mark = f"mark-T{n:02d}", f"MARK-T{n:02d}"

    def f(r):
        t = r.argv.split()
        return r.ok and mark in t and any(os.path.basename(x) == want for x in t)
    return f


LOADER = re.compile(r"(^|/)ld-[^/ ]*\.so[^/ ]*$|(^|/)ld64\.so\.\d$")


# ldso(n) matches a program that was started through the dynamic loader: the image is the
# loader and the target is one of its arguments.
def ldso(n):
    return lambda r: r.ok and bool(r.argv) and bool(LOADER.search(r.argv.split()[0])) and mk(n) in r.argv


# The rows of the matrix: the id, how the program is started, and the rule that recognizes it
# in an observer's records.
TESTS = [
    ("T01", "C: execv()", target(1)),
    ("T02", "C: execve()", target(2)),
    ("T03", "C: execvp()", target(3)),
    ("T04", "C: execl()", target(4)),
    ("T05", "C: execlp()", target(5)),
    ("T06", "C: execle()", target(6)),
    ("T07", "C: execvpe()", target(7)),
    ("T08", "C: fexecve()", target(8)),
    ("T09", "C: posix_spawn()", target(9)),
    ("T10", "C: posix_spawnp()", target(10)),
    ("T11", "C: system(), the target command", target(11)),
    ("T11s", "C: system(), the /bin/sh -c it starts", sh_c(11)),
    ("T12", "C: popen(), the target command", target(12)),
    ("T12s", "C: popen(), the /bin/sh -c it starts", sh_c(12)),
    ("T13", "C: syscall(SYS_execve) (raw)", target(13)),
    ("T14", "C: memfd_create + execveat(AT_EMPTY_PATH) (fileless)", target(14)),
    ("T15", "static binary calling execve()", target(15)),
    ("T16", "Go os/exec", target(16)),
    ("T17", "Python subprocess.run()", target(17)),
    ("T18", "Python os.posix_spawn()", target(18)),
    ("T19", "coreutils env CMD", target(19)),
    ("T20", "coreutils timeout CMD", target(20)),
    ("T21", "findutils xargs CMD", target(21)),
    ("T22", "bash -c CMD (control)", target(22)),
    ("T23", "ld.so invoked directly: ld-linux CMD", ldso(23)),
    ("T24", "#! script via execv() (kernel runs the interpreter)", script(24)),
    ("T25", "C: vfork() + execve()", target(25)),
    ("T26", "C: execveat(AT_FDCWD, relative path)", target(26)),
    ("T27", "unshare --pid --fork CMD (new PID namespace)", target(27)),
    ("T28", "musl static binary calling execve()", target(28)),
]


# main reads which observers ran, parses their logs, and asks every observer for a record that
# matches each test. A test the ground truth did not see was not run and stays out of the
# totals. An observer that did not run shows n/a. Below the matrix come the tests on which the
# observers disagree about the image: that is the difference between the path that was asked
# for and the file that was executed.
def main(out):
    global XC_BIN
    active = {"strace": 1, "auditd": 1, "ebpf": 1, "snoopy": 1, "sensor": 0, "sensor_glob": "", "run_start": ""}
    obs_file = os.path.join(out, "observers.json")
    if os.path.exists(obs_file):
        with open(obs_file) as fh:
            active.update(json.load(fh))
    if active.get("xc_base"):
        XC_BIN = str(active["xc_base"]).rstrip("/") + "/bin"

    bpf_done, bpf_try = parse_bpftrace(out)
    obs = {
        "strace (truth)": (parse_strace(out), active["strace"]),
        "auditd": (parse_audit(out), active["auditd"]),
        "eBPF sched_process_exec": (bpf_done, active["ebpf"]),
        "eBPF sys_enter_execve(at)": (bpf_try, active["ebpf"]),
        "snoopy": (parse_snoopy(out), active["snoopy"]),
    }
    if active["sensor"]:
        obs["your sensor"] = (parse_sensor(out, active["sensor_glob"], active["run_start"]), 1)
    names = list(obs)
    truth_names = ["strace (truth)"] if active["strace"] else [n for n in ("auditd", "eBPF sched_process_exec") if obs[n][1]]
    if not truth_names:
        print("warning: no ground-truth observer ran; results are unverified", file=sys.stderr)

    rows, seen_images = [], {}
    for tid, desc, match in TESTS:
        row = {"test": tid, "launch": desc}
        hits = {}
        for name in names:
            recs, on = obs[name]
            hit = next((r for r in recs if match(r)), None) if on else None
            hits[name] = hit
            if hit:
                seen_images.setdefault(tid, {})[name] = hit.image
        ran = any(hits[n] for n in truth_names) if truth_names else True
        for name in names:
            if not obs[name][1]:
                row[name] = "n/a"
            elif not ran:
                row[name] = "not run"
            else:
                row[name] = "seen" if hits[name] else "MISSED"
        rows.append(row)

    ran_rows = [r for r in rows if "not run" not in r.values()]
    totals = {n: (sum(r[n] == "seen" for r in ran_rows) if obs[n][1] else None) for n in names}
    lines = ["| Test | How it was started | " + " | ".join(names) + " |",
             "|---|---|" + "---|" * len(names)]
    for r in rows:
        cells = [("**MISSED**" if r[n] == "MISSED" else r[n]) for n in names]
        lines.append(f"| {r['test']} | {r['launch']} | " + " | ".join(cells) + " |")
    total_cells = ["n/a" if totals[n] is None else str(totals[n]) for n in names]
    lines.append(f"| | **Total seen of {len(ran_rows)} run** | " + " | ".join(total_cells) + " |")
    not_run = [r["test"] for r in rows if r not in ran_rows]
    if not_run:
        lines.append(f"\nNot run (prerequisite missing on this host): {', '.join(not_run)}")
    lines += ["", "Image path each observer recorded, where they differ:", ""]
    for tid, imgs in seen_images.items():
        if len(set(imgs.values())) > 1:
            lines.append(f"- {tid}: " + "; ".join(f"{k} = `{v}`" for k, v in imgs.items()))
    lines += ["", "Record counts: " + ", ".join(f"{k} {len(v[0])}" for k, v in obs.items())]
    if NAIVE_TIMES:
        lines.append(f"\nWarning: {NAIVE_TIMES} sensor event(s) had TimeGenerated without a time zone "
                     "(assumed UTC here; validate_events.py and the Defender profile require one).")
    text = "\n".join(lines)
    with open(os.path.join(out, "results.md"), "w", errors="backslashreplace") as fh:
        fh.write(text + "\n")
    with open(os.path.join(out, "results.json"), "w") as fh:
        json.dump({"rows": rows, "images": seen_images, "totals": totals, "observers": active}, fh, indent=2)
    sys.stdout.reconfigure(errors="backslashreplace")   # log text may hold lone surrogates
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "/var/lib/exec-corpus/out"))
