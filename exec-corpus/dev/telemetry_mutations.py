#!/usr/bin/env python3
"""dev/telemetry_mutations.py <telemetry-dir>: prove the telemetry scorer can fail.

Takes the files of a passing telemetry run without extra options (expect.jsonl, events/, syslog.log), damages a copy
in one specific way per case, and checks that score_telemetry.py reports it. A test that has
only ever passed proves nothing; each case here is a way a real sensor could be wrong.
"""
import concurrent.futures
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

# SCORER: the program whose judgement is tested.
HERE = pathlib.Path(__file__).resolve().parent
SCORER = HERE.parent / "telemetry" / "score_telemetry.py"


# run copies the files of the passing run into a temporary directory, lets one function damage
# the copy, runs the scorer over it and returns the scorer's exit code and its JSON result.
# The function gets the lines of the newest events file (a list it changes in place), the
# expectations, and the directory, in which the syslog capture is.
def run(src, mutate, validator):
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        shutil.copytree(src / "events", d / "events")
        shutil.copy(src / "expect.jsonl", d / "expect.jsonl")
        shutil.copy(src / "syslog.log", d / "syslog.log")
        f = max((d / "events").glob("events-*.json"))
        lines = f.read_bytes().split(b"\n")
        expect = [json.loads(x) for x in (d / "expect.jsonl").read_text().splitlines()]
        mutate(lines, expect, d)
        f.write_bytes(b"\n".join(lines))
        r = subprocess.run([sys.executable, "-I", str(SCORER), "--expect", str(d / "expect.jsonl"), "--events", str(d / "events/events-*.json"),
                            "--out", str(d / "out"), "--syslog", str(d / "syslog.log"), "--validator", validator,
                            "--secret", "TelemetrySecret123"], capture_output=True, text=True, check=False)
        res = json.loads((d / "out/telemetry-results.json").read_text())
        return r.returncode, res


# idx: the index of the first event the predicate accepts. If there is none, the run that was
# given does not contain what the case needs, and the tool stops instead of reporting on a
# damage it did not do.
def idx(lines, pred):
    for i, x in enumerate(lines):
        if x.strip() and pred(json.loads(x)):
            return i
    raise SystemExit("mutation precondition not met")


# The damages. Each is one way a real sensor could be wrong; its label is in CASES below.
def m_drop_deletes(lines, expect, d):
    lines[:] = [x for x in lines if b'"ActionType":"FileDeleted"' not in x]


def m_wrong_path(lines, expect, d):
    i = idx(lines, lambda e: e["ActionType"] == "FileRenamed")
    e = json.loads(lines[i]); e["PreviousFolderPath"] += ".wrong"; lines[i] = json.dumps(e).encode()


def m_duplicate(lines, expect, d):
    i = idx(lines, lambda e: e["ActionType"] == "FileModeChanged")
    lines.insert(i, lines[i])


def m_gap(lines, expect, d):
    del lines[idx(lines, lambda e: e["ActionType"] == "ProcessExited")]


def m_false_positive(lines, expect, d):
    x = next(x for x in expect if x["kind"] == "forbid" and x["ActionType"] == "FileDeleted" and x["act"] == "file_delete")
    i = idx(lines, lambda e: e["ActionType"] == "FileDeleted" and e.get("InitiatingProcessId") == x["by"])
    e = json.loads(lines[i]); e["FileName"] = e["FolderPath"] = e["FolderPath"].rsplit("-", 1)[0] + "-missing"
    e["FileName"] = e["FolderPath"].rsplit("/", 1)[1]; lines[i] = json.dumps(e).encode()


def m_secret(lines, expect, d):
    i = idx(lines, lambda e: "--password=[REDACTED]" in e.get("ProcessCommandLine", ""))
    lines[i] = lines[i].replace(b"--password=[REDACTED]", b"--password=TelemetrySecret123")


def m_no_actor(lines, expect, d):
    i = idx(lines, lambda e: e["ActionType"] == "MemfdCreated")
    e = json.loads(lines[i]); del e["InitiatingProcessFileName"]; lines[i] = json.dumps(e).encode()


def m_relative(lines, expect, d):
    i = idx(lines, lambda e: e["ActionType"] == "ProcessCreated" and e.get("FolderPath") == "/usr/bin/true")
    e = json.loads(lines[i]); e["FolderPath"] = "true"; lines[i] = json.dumps(e).encode()


def m_wrong_pid(lines, expect, d):
    i = idx(lines, lambda e: e["ActionType"] == "ConnectionSuccess")
    e = json.loads(lines[i]); e["InitiatingProcessId"] = 1; lines[i] = json.dumps(e).encode()


def m_wrong_port(lines, expect, d):
    i = idx(lines, lambda e: e["ActionType"] == "InboundConnectionAccepted")
    e = json.loads(lines[i]); e["RemotePort"] += 1; lines[i] = json.dumps(e).encode()


def m_syslog(lines, expect, d):
    p = d / "syslog.log"
    p.write_bytes(p.read_bytes().replace(b'"ActionType":"MemfdCreated"', b'"ActionType":"MemfdCreatex"', 1))


def m_syslog_missing(lines, expect, d):
    p = d / "syslog.log"
    rows = p.read_bytes().split(b"\n")
    del rows[len(rows) // 2]
    p.write_bytes(b"\n".join(rows))


def m_raw_newline(lines, expect, d):
    i = idx(lines, lambda e: "new\nline" in e.get("FileName", ""))
    lines[i] = lines[i].replace(b"new\\nline", b"new\nline")


def m_exit_code(lines, expect, d):
    i = idx(lines, lambda e: e["ActionType"] == "ProcessExited" and '"ExitCode":7' in e.get("AdditionalFields", ""))
    lines[i] = lines[i].replace(b'\\"ExitCode\\":7', b'\\"ExitCode\\":0')


def m_gap_closed(lines, expect, d):   # a sensor on the LSM rung would see the io_uring create
    x = next(x for x in expect if x["kind"] == "gap" and x["ActionType"] == "FileCreated")
    i = idx(lines, lambda e: e["ActionType"] == "FileCreated" and e.get("InitiatingProcessFileName") == "ye-acts")
    e = json.loads(lines[i]); e["FolderPath"] = x["match"]["FolderPath"]; e["FileName"] = e["FolderPath"].rsplit("/", 1)[1]
    e["InitiatingProcessId"] = x["by"]
    e["ReportId"] = max(json.loads(z)["ReportId"] for z in lines if z.strip()) + 1
    lines.append(json.dumps(e).encode())
    (d / "syslog.log").open("ab").write(b"<134>Nov 22 00:00:00 yelloweye[1]: " + json.dumps(e).encode() + b"\n")


def m_stray_notice(lines, expect, d):   # a notice about a process no act asked for
    i = idx(lines, lambda e: e["ActionType"] == "FileCreated" and e.get("InitiatingProcessFileName") == "ye-acts")
    e = json.loads(lines[i]); e["ActionType"] = "SensorDropped"; e["InitiatingProcessId"] = 1
    e["AdditionalFields"] = json.dumps({"Reason": "syscall_skipped", "Count": 1, "About": "unlink"})
    e["ReportId"] = max(json.loads(z)["ReportId"] for z in lines if z.strip()) + 1
    lines.append(json.dumps(e).encode())
    (d / "syslog.log").open("ab").write(b"<134>Nov 22 00:00:00 yelloweye[1]: " + json.dumps(e).encode() + b"\n")


def m_unmarked_fake(lines, expect, d):  # the seccomp-faked delete, logged as if it were ordinary
    i = idx(lines, lambda e: e["ActionType"] == "FileDeleted" and "SyscallFiltered" in e.get("AdditionalFields", ""))
    lines[i] = lines[i].replace(b',\\"SyscallFiltered\\":true', b"")
    p = d / "syslog.log"
    p.write_bytes(p.read_bytes().replace(b',\\"SyscallFiltered\\":true', b"", 1))


def m_counter(lines, expect, d):        # the last heartbeat admits to records that never arrived
    i = max(j for j, x in enumerate(lines) if b'"SensorHeartbeat"' in x)
    lines[i] = lines[i].replace(b'\\"Unaccounted\\":0', b'\\"Unaccounted\\":3')


# _last_beat: the index of the last heartbeat in the file.
def _last_beat(lines):
    return max(j for j, x in enumerate(lines) if b'"SensorHeartbeat"' in x)


# _change_beat: change the AdditionalFields of one heartbeat. A kernel on which a program cannot run
# has something in these fields already, so the damage is added to what is there.
def _change_beat(lines, i, change):
    e = json.loads(lines[i])
    af = json.loads(e["AdditionalFields"])
    change(af)
    e["AdditionalFields"] = json.dumps(af, separators=(",", ":"))
    lines[i] = json.dumps(e, separators=(",", ":")).encode()


def _add(field, name):
    def change(af):
        af[field] = ",".join(filter(None, [af[field], name]))
    return change


def m_claims_missing_action(lines, expect, d):   # the heartbeat says an event type cannot arrive although its program runs
    _change_beat(lines, _last_beat(lines), _add("ActionsMissing", "FileCreated"))


def m_claims_missing_module(lines, expect, d):   # the heartbeat says a module sends nothing although its events are in the file
    _change_beat(lines, _last_beat(lines), _add("ModulesMissing", "network"))


def m_hides_missing_program(lines, expect, d):   # the loader says a program is not running, the heartbeat fields say nothing
    n = 0
    for j, x in enumerate(lines):
        if b'"SensorHeartbeat"' in x:
            _change_beat(lines, j, lambda af: af["Kern"]["missing"].update(ye_tcp_state="left out"))
            n += 1
    assert n


def m_no_secret_read(lines, expect, d):  # somebody read a private key, and nothing says so
    lines[:] = [x for x in lines if b'"ActionType":"SensitiveFileRead"' not in x]


def m_modified_as_created(lines, expect, d):  # a file that was there before, reported as new
    i = idx(lines, lambda e: e["ActionType"] == "FileModified" and e.get("InitiatingProcessFileName") == "ye-acts")
    lines[i] = lines[i].replace(b'"FileModified"', b'"FileCreated"')


def m_forged_logon(lines, expect, d):  # a process gave itself a login id, and that is reported as a logon
    i = idx(lines, lambda e: e["ActionType"] == "LoginUidSet")
    lines[i] = lines[i].replace(b'"LoginUidSet"', b'"LogonSuccess"')


def m_mount_without_source(lines, expect, d):  # a mount that does not say what was mounted
    i = idx(lines, lambda e: e["ActionType"] == "FileSystemMounted" and "MountSource" in e.get("AdditionalFields", ""))
    e = json.loads(lines[i]); af = json.loads(e["AdditionalFields"]); del af["MountSource"]; e["AdditionalFields"] = json.dumps(af)
    lines[i] = json.dumps(e).encode()


def m_race_dup(lines, expect, d):       # a create the process raced for, logged twice
    x = next(x for x in expect if x["kind"] == "race" and x["ActionType"] == "FileCreated")
    i = idx(lines, lambda e: e["ActionType"] == "FileCreated" and e.get("FolderPath") == x["match"]["FolderPath"])
    lines.insert(i, lines[i])


def m_mismatch_named(lines, expect, d):  # the faked memfd named after whatever sat at descriptor 0
    i = idx(lines, lambda e: e["ActionType"] == "MemfdCreated" and "ObjectMismatch" in e.get("AdditionalFields", ""))
    e = json.loads(lines[i]); e["FileName"] = "null"; lines[i] = json.dumps(e).encode()


def m_link_as_plain(lines, expect, d):  # a hard link reported without what it links to
    i = idx(lines, lambda e: e["ActionType"] == "FileCreated" and "HardLinkOf" in e.get("AdditionalFields", ""))
    e = json.loads(lines[i]); af = json.loads(e["AdditionalFields"]); del af["HardLinkOf"]; e["AdditionalFields"] = json.dumps(af)
    lines[i] = json.dumps(e).encode()


# _change_af: in the first event the predicate accepts, change what is in AdditionalFields.
def _change_af(lines, pred, change):
    i = idx(lines, pred)
    e = json.loads(lines[i]); af = json.loads(e["AdditionalFields"]); change(af); e["AdditionalFields"] = json.dumps(af)
    lines[i] = json.dumps(e).encode()


# _acts: an event of this type by the program that does the acts.
def _acts(kind, word=""):
    return lambda e: e["ActionType"] == kind and e.get("InitiatingProcessFileName") == "ye-acts" and word in e.get("AdditionalFields", "")


def m_no_refusals(lines, expect, d):   # the kernel refused something, and nothing says so
    lines[:] = [x for x in lines if b'"ActionType":"OperationDenied"' not in x and b'"ActionType":"FileAccessDenied"' not in x]


def m_refusal_other_error(lines, expect, d):   # EPERM reported as EACCES
    _change_af(lines, _acts("OperationDenied", '"EPERM"'), lambda af: af.update(Error="EACCES"))


def m_signal_other_target(lines, expect, d):   # a signal reported as sent to another process
    _change_af(lines, _acts("ProcessSignaled"), lambda af: af.update(TargetPid=1))


def m_syscall_shifted(lines, expect, d):   # the arguments of a listed system call, one place off
    _change_af(lines, _acts("SystemCall", '"Arg0":"0xffffffff"'), lambda af: af.update(Arg0=af.get("Arg1", "0x0")))


def m_directory_as_file(lines, expect, d):   # mkdir reported as a new file
    i = idx(lines, _acts("DirectoryCreated"))
    lines[i] = lines[i].replace(b'"DirectoryCreated"', b'"FileCreated"')


# Label, damage, and whether the scorer has to fail on it. The last case is the control in the
# other direction: an event that closes a known gap is not a failure, and has to be counted as
# GAP CLOSED.
CASES = [
    ("every FileDeleted event missing", m_drop_deletes, True),
    ("a rename reports the wrong previous path", m_wrong_path, True),
    ("one event written twice", m_duplicate, True),
    ("one event lost after it was numbered", m_gap, True),
    ("a delete logged for a file that was not deleted", m_false_positive, True),
    ("a secret left in a command line", m_secret, True),
    ("an event without its acting process", m_no_actor, True),
    ("a relative FolderPath", m_relative, True),
    ("a connection attributed to the wrong pid", m_wrong_pid, True),
    ("an accepted connection with the wrong remote port", m_wrong_port, True),
    ("a wrong exit code", m_exit_code, True),
    ("a raw newline inside a file name", m_raw_newline, True),
    ("a syslog message that differs from the file", m_syslog, True),
    ("a syslog message missing", m_syslog_missing, True),
    ("a notice about a process that no act provoked", m_stray_notice, True),
    ("a seccomp-faked delete logged without its SyscallFiltered mark", m_unmarked_fake, True),
    ("a final heartbeat with a non-zero Unaccounted counter", m_counter, True),
    ("a raced create logged twice", m_race_dup, True),
    ("a mismatched memfd given a file name", m_mismatch_named, True),
    ("a hard link logged without HardLinkOf", m_link_as_plain, True),
    ("a heartbeat that calls an arriving event type missing", m_claims_missing_action, True),
    ("a heartbeat that calls a working module missing", m_claims_missing_module, True),
    ("a missing program that the heartbeat fields do not mention", m_hides_missing_program, True),
    ("a read of a watched file missing", m_no_secret_read, True),
    ("a modified file reported as a new one", m_modified_as_created, True),
    ("a login id a process gave itself, reported as a logon", m_forged_logon, True),
    ("a mount without its source", m_mount_without_source, True),
    ("nothing about what the kernel refused", m_no_refusals, True),
    ("a refusal with another error", m_refusal_other_error, True),
    ("a signal to another process", m_signal_other_target, True),
    ("the arguments of a system call one place off", m_syscall_shifted, True),
    ("a new directory reported as a file", m_directory_as_file, True),
    ("control: an event that closes a known gap is not a failure", m_gap_closed, False),
]


# main: the untouched copy has to pass first. Then every case: the scorer has to fail where it
# must, and pass on the control.
def main():
    src = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/var/lib/exec-corpus/telemetry")
    validator = sys.argv[2] if len(sys.argv) > 2 else str(HERE.parent.parent / "sentinel/tools/validate_events.py")
    rc, res = run(src, lambda *a: None, validator)
    ok = rc == 0
    print(("PASS" if ok else "FAIL") + "  baseline: the untouched run passes")
    bad = 0 if ok else 1
    with concurrent.futures.ThreadPoolExecutor(os.cpu_count()) as pool:
        results = list(pool.map(lambda c: run(src, c[1], validator), CASES))
    for (label, _, must_fail), (rc, res) in zip(CASES, results):
        failed = rc != 0
        good = failed == must_fail and (must_fail or res["tally"].get("GAP CLOSED", 0) >= 1)
        fails = res["tally"].get("FAIL", 0) + sum(1 for c in res["checks"] if c[1] == "FAIL")
        print(("PASS" if good else "FAIL") + f"  {label}: scorer reported {fails} failure(s)")
        bad += not good
    print(f"\n{len(CASES) + 1 - bad} passed, {bad} failed")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
