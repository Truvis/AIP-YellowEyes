#!/usr/bin/env python3
"""dev/diagnostics_mutations.py: prove the diagnostics test can fail.

Copies the sensor sources, plants one deliberate bug at a time in the loader (C) or in the
daemon (Go), rebuilds that binary and runs sensor-security/sensor-diagnostics.sh against it.
Every bug must turn at least one row to FAIL; one that survives means the test does not cover
what it claims to. The loader has no unit tests of its own: this and `ye-kern --self-test`
are what stands behind its fallback logic.

    sudo python3 -I dev/diagnostics_mutations.py [words of the cases to run ...]

LAB VM ONLY (it runs the diagnostics test, as root, about 40 seconds per case). Needs the
build tools of sensor/build.sh, and bin/ built once (for the embedded kernel programs).
"""
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

# HERE: dev/. KIT: the top of the kit. SENSOR: the sources that are copied. TEST: the test
# whose teeth are tried. C and GO: where a bug can be planted, as paths below sensor/.
HERE = pathlib.Path(__file__).resolve().parent
KIT = HERE.parent.parent
SENSOR = KIT / "sensor"
TEST = HERE.parent / "sensor-security" / "sensor-diagnostics.sh"
C, GO = "kern/ye-kern.c", "daemon/"

# Each entry replaces one piece of text by another. The text has to occur exactly as often as
# the last number says: when the sources have changed so that a bug no longer applies, that is
# reported and not passed over. The first string says what the planted bug makes go wrong.
MUTATIONS = [  # (what goes wrong, file, text to find, replacement, how often the text occurs)
    # the loader
    ("the daemon's diagnostic signals end ye-kern", C, "signal(SIGUSR1, SIG_IGN);", "signal(SIGUSR1, SIG_DFL);", 2),
    ("SIGHUP kills ye-kern instead of stopping it", C, "    sigaction(SIGHUP, &sa, NULL);\n", "", 1),
    ("a privilege failure exits like any other", C, 'fatal(EX_PRIV, "start it as root, or give it CAP_BPF', 'fatal(EX_FAIL, "start it as root, or give it CAP_BPF', 1),
    ("the privilege failure does not name the missing capability", C,
     '"not enough privilege to load BPF programs: this process has %s%s%s", bpf ? "" : "no CAP_BPF", !bpf && !perfmon ? " and " : "",\n              perfmon ? "" : "no CAP_PERFMON");',
     '"the kernel refused to load BPF programs%s%s%s", "", "", "");', 1),
    ("a kernel without BTF exits like one that lacks a feature", C, "fatal(f->btf ? EX_KERNEL : EX_NOBTF,", "fatal(EX_KERNEL,", 1),
    ("--strict is ignored for programs", C, "    if (nmissing && strict)\n", "    if (0)\n", 1),
    ("--strict is ignored for the snapshot", C, "            if (strict)\n                fatal(EX_KERNEL, \"without --strict the sensor starts without the snapshot",
     "            if (0)\n                fatal(EX_KERNEL, \"without --strict the sensor starts without the snapshot", 1),
    ("running out of descriptors gets no hint", C, "    case EMFILE:\n    case ENFILE:\n", "    case EXDEV:\n    case EISDIR:\n", 1),
    ("the network module is reported missing although accepted connections arrive", C, "(set & (P_TCP | P_UDP4 | P_UDP6 | P_SYS_EXIT))) act |= M_NETWORK;", "(set & P_TCP)) act |= M_NETWORK;", 1),
    ("the kernel module is reported missing although module loads arrive", C, "(set & (P_SYS_EXIT | P_KMOD))) act |= M_KERNEL;", "(set & P_SYS_EXIT)) act |= M_KERNEL;", 1),
    ("no module support is counted as a gap", C, "(bit == P_KMOD && !strcmp(pl->why[i], NO_KMOD)) || ", "", 1),
    ("entry marking stays loaded without its consumer", C, "        set &= ~(unsigned)P_SYS_ENTER;\n", "", 1),
    ("the current variant of the syscall programs is chosen without task storage", C, "!(f->task_btf && f->task_storage)", "0", 1),
    ("--check says ready when a program is missing", C, "    int all = core && !gone && (run & (P_SNAP | P_SNAP_LITE));", "    int all = core && (run & (P_SNAP | P_SNAP_LITE));", 1),
    ("--check-btf does not count what does not resolve", C, "    r->bad++;\n", "", 1),
    ("a snapshot that cannot run is reported like one not asked for", C, 'snap_mode = snap_fd < 0 ? "unavailable" :', 'snap_mode = snap_fd < 0 ? "none" :', 1),
    ("ye-kern's last word does not reach the daemon", C, "            out_frame(YE_FR_FATAL, j, (size_t)n);\n", "", 1),
    ("the hello does not list the missing programs", C, 'snprintf(missing + l, sizeof(missing) - l, "%s\\"%s\\":\\"%.150s\\"", l ? "," : "", PROGS[i].name, pl.why[i]);', "(void)l;", 1),
    ("a missing module's syscalls are still switched on", C, 'fill_table(obj, "ye_sys", NATIVE, sizeof(NATIVE) / sizeof(NATIVE[0]), mods);',
     'fill_table(obj, "ye_sys", NATIVE, sizeof(NATIVE) / sizeof(NATIVE[0]), M_PROCESS);', 1),
    # the loader's comparison of tracepoint arguments
    ("a tracepoint with other arguments counts as present", C, "#define TP_WHY(v, tp) ((v) > 0 ? NULL :", "#define TP_WHY(v, tp) ((v) != 0 ? NULL :", 1),
    ("a module-load tracepoint with other arguments is taken for a host without modules", C,
     'return f->tp_kmod > 0 ? NULL : f->tp_kmod < 0 ? "the kernel\'s module_load tracepoint " OTHER_ARGS : NO_KMOD;', "return f->tp_kmod > 0 ? NULL : NO_KMOD;", 1),
    ("the argument check does not compare the names of structs", C, "        if (!sn || strcmp(sn, want[i]))\n", "        if (!sn)\n", 1),
    ("the argument check does not look at the size of a number", C, "if (!btf_is_int(a) || a->size != (__u32)(want[i][0] - '0'))", "if (!btf_is_int(a))", 1),
    ("the argument check counts the kernel's own first parameter as an argument", C, "bare(b, p[i + 1].type)", "bare(b, p[i].type)", 1),
    ("a tracepoint with fewer arguments than the programs read is accepted", C,
     "        if (i + 1 >= n) /* the first parameter is the kernel's own */\n            return -1;\n", "        if (i + 1 >= n)\n            break;\n", 1),
    ("a number where the programs read a pointer is accepted", C, "        if (!btf_is_ptr(a))\n            return -1;\n        a = bare(b, a->type);",
     "        if (!btf_is_ptr(a))\n            continue;\n        a = bare(b, a->type);", 1),
    ("a typedef that is not a tracepoint's counts as one", C, "    if (!t || !btf_is_func_proto(t))\n        return -1;\n    const struct btf_param *p", "    if (!t || !btf_is_func_proto(t))\n        return 1;\n    const struct btf_param *p", 1),
    ("a tracepoint the kernel does not offer is reported as one with other arguments", C, "    if (id <= 0)\n        return 0;\n    const struct btf_type *t = bare(b, (__u32)id);",
     "    if (id <= 0)\n        return -1;\n    const struct btf_type *t = bare(b, (__u32)id);", 1),
    ("the loader does not compare the third argument of process start", C, 'TP("sched_process_exec", "task_struct", "4", "linux_binprm")', 'TP("sched_process_exec", "task_struct", "4")', 1),
    ("the loader compares the socket-state arguments as numbers of 8 bytes", C, 'TP("inet_sock_set_state", "sock", "4", "4")', 'TP("inet_sock_set_state", "sock", "8", "8")', 1),
    ("ye-kern takes EPERM for faccessat2 as the answer, as the C library does", C, "if (r == 0 || (errno != ENOSYS && errno != EPERM))", "if (r == 0 || errno != ENOSYS)", 1),
    # the daemon, where only a running sensor shows the bug
    ("a closed stderr kills the daemon (SIGPIPE)", GO + "main.go", "\tsignal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)\n", "", 1),
    ("a mistake in the arguments exits like a failure worth retrying", GO + "main.go", "\tlg.Errorf(format, a...)\n\tlg.close(2 * time.Second)\n\tos.Exit(exitUsage)", "\tlg.Errorf(format, a...)\n\tlg.close(2 * time.Second)\n\tos.Exit(1)", 1),
    ("a mistake in the arguments exits with 2, like a crash", GO + "main.go", "const exitUsage = 64", "const exitUsage = 2", 1),
    ("an unknown option exits with 2, as Go's flag package does by itself", GO + "main.go", "\t\tos.Exit(exitUsage) // the flag package has said what is wrong", "\t\tos.Exit(2)", 1),
    ("the watcher of an answered state request speaks for the next request", GO + "diag.go", "\t\tif !s.dumpReq.CompareAndSwap(req, 0) {", "\t\tif s.dumpReq.Swap(0) == 0 {", 1),
    # the PID namespace
    ("the doctor looks for its own connection under its number in the namespace", GO + "doctor.go", "(me == 0 || int(pid) == me)", "(me >= 0 && int(pid) == os.Getpid())", 1),
    ("the self-check wants the daemon's number in the namespace", GO + "health.go", '\tif s.kpid == 0 || (pid != s.kpid && s.kpidFrom != "event") {', "\tif false {", 1),
    ("in a PID namespace of its own the daemon looks process ids up in /proc all the same", GO + "main.go", '\tcase s.pidNs == "host":\n\t\ts.cache.proc, s.kpid, s.kpidFrom = procView{root: "/proc"}', '\tcase s.pidNs != "":\n\t\ts.cache.proc, s.kpid, s.kpidFrom = procView{root: "/proc"}', 1),
    ("a --procfs that is not the host's keeps being used", GO + "health.go", '\tcase from == "procfs" && pid != was:', '\tcase from == "procfs" && pid != was && false:', 1),
    ("--procfs is accepted and ignored", GO + "main.go", '\t\ts.cache.proc, s.kpid, s.kpidFrom = procView{root: strings.TrimRight(*procfs, "/")}, n, "procfs"', '\t\ts.kpid, s.kpidFrom = n, "procfs"', 1),
    ("the doctor does not say that it is in a PID namespace of its own", GO + "doctor.go", '\tcase d.pidNs == "own":\n\t\td.add("warn", "pid namespace"', '\tcase d.pidNs == "own" && false:\n\t\td.add("warn", "pid namespace"', 1),
    ("the heartbeat does not say which PID namespace the sensor is in", GO + "health.go", '\ta.S("PidNamespace", s.pidNs)\n', "", 1),
    ("the log is written by whoever logs, so a full stderr stops the sensor", GO + "log.go",
     "\tselect {\n\tcase l.q <- l.format(level, msg):\n\tdefault:\n\t\tl.dropped.Add(1)\n\t\tl.lost.Add(1)\n\t}", "\tio.WriteString(l.w, l.format(level, msg))", 1),
    ("ye-kern's exit code is not passed on", GO + "main.go", "\t\t\t\tcode = ee.ExitCode() // ye-kern's exit codes name the cause: pass them on", "\t\t\t\tcode = 1", 1),
    ("an unknown module name is accepted", GO + "config.go", '\treturn fmt.Errorf("unknown module %q (the modules are %s)", m, strings.Join(moduleOrder, ", "))', "\treturn nil", 1),
    ("ye-kern starts with the diagnostic signals at their default", GO + "main.go", "\t\tsignal.Ignore(syscall.SIGUSR1, syscall.SIGUSR2)\n", "", 1),
    # whose ye-kern may be started
    ("a kit unpacked by a user is refused when started with sudo", GO + "main.go", "\tif beside && uid == self {", "\tif false {", 1),
    ("anyone's ye-kern next to yelloweyed is started", GO + "main.go", "\tif beside && uid == self {", "\tif beside {", 1),
    ("the kit owner's ye-kern is started from any directory", GO + "main.go", "!os.SameFile(mine, its)", "(!os.SameFile(mine, its) && false)", 1),
    ("the sensor does not say that it runs a user's kit", GO + "main.go", "\t\tif kit {\n\t\t\tlg.Warnf(\"ye-kern and yelloweyed belong", "\t\tif kit && false {\n\t\t\tlg.Warnf(\"ye-kern and yelloweyed belong", 1),
    ("the doctor does not say whose files it ran", GO + "doctor.go", "\tif kit {\n\t\td.add(\"info\", \"loader owner\"", "\tif kit && false {\n\t\td.add(\"info\", \"loader owner\"", 1),
    ("the doctor's advice for a refused ye-kern is to run the installer, which asks the doctor", GO + "doctor.go",
     'fix := "someone else could have replaced this file. If it is the one you built or unpacked: chown root:root and chmod 0755 on it and on yelloweyed, then run this again"',
     'fix := "ye-kern belongs next to yelloweyed, owned by root and not writable by anyone else (install.sh puts both in /usr/local/libexec/yelloweye)"', 1),
    ("the doctor starts a second sensor next to a running one", GO + "doctor.go", "\tcase d.otherPid != 0:\n\t\td.liveRunning()\n\t\treturn\n", "", 1),
    ("SIGUSR1 does nothing", GO + "diag.go", "\t\t\ts.requestDump(3 * time.Second)\n", "\t\t\t_ = s\n", 1),
    ("SIGUSR2 does not change the level", GO + "diag.go", "\t\t\t\tlg.level.Store(next)", "\t\t\t\t_ = next", 1),
    ("the doctor tests a module whose program cannot run, and calls it a failure", GO + "doctor.go", "\t\tcase gone(t.prog):\n", "\t\tcase false:\n", 1),
    ("the doctor leaves its directory behind", GO + "doctor.go", "\tdefer os.RemoveAll(tmp)\n", "\t_ = tmp\n", 2),
    ("the daemon's own descriptor failure gets no hint", GO + "main.go", '\t\t\treturn " (out of file descriptors: raise the limit', '\t\t\treturn "" + " (too many open files; raise the limit', 1),
    ("the heartbeat does not name the event types that cannot arrive", GO + "health.go", '\ta.S("ActionsMissing", s.missingActions)', '\ta.S("ActionsMissing", "")', 1),
    ("the loader's reason is dropped on the way to the heartbeat", GO + "diag.go", "\t\ts.kernErr = &f\n", "\t\t_ = f\n", 1),
    ("a debug line prints what a process ran", GO + "sensor.go", "\tfilename := r.str(YE_F_FILENAME)\n", '\tfilename := r.str(YE_F_FILENAME)\n\tlg.Debugf("exec: %s", p.CmdLine)\n', 1),
    ("an info line prints the file a process ran", GO + "sensor.go", "\tfilename := r.str(YE_F_FILENAME)\n", '\tfilename := r.str(YE_F_FILENAME)\n\tlg.Infof("exec of %s by %s", filename, p.CmdLine)\n', 1),
    # the programs about io_uring
    ("a new map is not frozen", C, '"ye_did", "ye_ur_ops", "ye_ur_zero", "ye_ur_lock" };', '"ye_did", "ye_ur_ops", "ye_ur_zero" };', 1),
    ("no second copies of the programs about io_uring", C, "cfg.flags & YE_CFG_TWICE_UDP ? P_URING | (udp_kprobe", "cfg.flags & YE_CFG_TWICE_UDP ? (udp_kprobe", 1),
    ("a kernel without io_uring's functions counts as one with a fault", C, "(bit == P_URING && !strncmp(pl->why[i], NO_URING, sizeof(NO_URING) - 1))", "0", 1),
]


# sh: run a command in a directory. Returns the exit code and everything it printed.
def sh(cmd, cwd, env=None):
    r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, check=False)
    return r.returncode, r.stdout + r.stderr


# The same three attempts as build.sh: static PIE, static, and dynamic for a host that has no
# static libbpf.
def build_kern(src, out):
    """ye-kern as build.sh links it, from the copy."""
    base = ["gcc", "-O2", "-Wall", "-Wextra", "-fstack-protector-strong", "-D_FORTIFY_SOURCE=2", "-o", str(out / "ye-kern"),
            "kern/ye-kern.c", "kern/audit.c", "kern/procrung.c"]
    for mode, libs in (("-static-pie", ["-lbpf", "-lelf", "-lz", "-lzstd"]), ("-static", ["-lbpf", "-lelf", "-lz", "-lzstd"]), ("", ["-lbpf", "-lelf", "-lz"])):
        rc, out_text = sh(base + ([mode] if mode else []) + libs, src)
        if rc == 0:
            return 0, out_text
    return rc, out_text


# The daemon as build.sh builds it: without cgo, with the local toolchain, and without looking
# for a vendor directory.
def build_daemon(src, out):
    env = dict(os.environ, GOFLAGS="-mod=mod", GOTOOLCHAIN="local", CGO_ENABLED="0", GOCACHE=os.environ.get("GOCACHE", "/root/.cache/go-build"))
    return sh(["go", "build", "-trimpath", "-o", str(out / "yelloweyed"), "."], src / "daemon", env)


# diagnose runs the diagnostics test against the binaries built from the copy. Returns its
# exit code, the names of the rows that failed, and all of its output.
def diagnose(binary, tmp):  # the test compares the sources too: point it at the copy being changed
    env = dict(os.environ, SENSOR_BIN=str(binary), SENSOR_SRC=str(binary.parent.parent / "sensor"), TMPDIR=str(tmp))
    r = subprocess.run(["bash", str(TEST)], env=env, capture_output=True, text=True, check=False)
    failed = [line.split("|")[1].strip() for line in r.stdout.splitlines() if "| FAIL |" in line]
    return r.returncode, failed, r.stdout + r.stderr


def main():
    if os.geteuid() != 0:
        print("run as root on a lab VM")
        return 2
    words = [w.lower() for w in sys.argv[1:]]
    cases = [m for m in MUTATIONS if not words or any(w in m[0].lower() for w in words)]
    # Under /var/tmp and open to reading, so that the test's runs without privilege can
    # execute the binaries; nothing in it is writable by anyone but root.
    with tempfile.TemporaryDirectory(prefix="ye-diagmut.", dir="/var/tmp") as t:
        t = pathlib.Path(t)
        os.chmod(t, 0o755)
        src, out, tmp = t / "sensor", t / "bin", t / "tmp"
        shutil.copytree(SENSOR, src, ignore=shutil.ignore_patterns("bin"))
        out.mkdir(mode=0o755)
        tmp.mkdir(mode=0o700)
        # The baseline: both programs have to build from the copy, and the test has to pass on them.
        # Without that, a failing row later on would prove nothing.
        for name, build in (("ye-kern", build_kern), ("yelloweyed", build_daemon)):
            rc, text = build(src, out)
            if rc:
                print(f"FAIL  baseline: {name} does not build from the copy\n{text[-600:]}")
                return 1
        rc, failed, text = diagnose(out / "yelloweyed", tmp)
        if rc:
            print("FAIL  baseline: the diagnostics test does not pass on the unmodified code: " + "; ".join(failed) + "\n" + text[-400:])
            return 1
        print("PASS  baseline: the unmodified code passes", flush=True)
        bad = 0
        # One bug at a time: plant it, rebuild the program it is in, run the test, put the source back
        # and rebuild. A bug that does not build is a failure of this tool, not a bug that was caught.
        # A bug counts as caught only if the test exits with an error and names a FAIL row.
        for what, fname, find, repl, count in cases:
            f = src / fname
            orig = f.read_text()
            if orig.count(find) != count:
                print(f"FAIL  {what}: the mutation no longer applies to {fname} (found {orig.count(find)} times, expected {count})")
                bad += 1
                continue
            f.write_text(orig.replace(find, repl))
            build = build_kern if fname == C else build_daemon
            rc, text = build(src, out)
            if rc:
                f.write_text(orig)
                build(src, out)
                why = next((line.strip() for line in text.splitlines() if "error" in line or line.startswith("./")), text.strip()[:80])
                print(f"FAIL  {what}: the mutation does not build ({why[:90]})")  # proves nothing about the test
                bad += 1
                continue
            rc, failed, text = diagnose(out / "yelloweyed", tmp)
            f.write_text(orig)
            rc2, text2 = build(src, out)
            if rc2:
                print(f"FAIL  cannot restore the build after '{what}'\n{text2[-300:]}")
                return 1
            if rc and not failed:  # it refused to start, for example because of another sensor: that says nothing about the bug
                print(f"FAIL  {what}: the diagnostics test did not run: {(text.strip().splitlines() or ['no output'])[-1][:200]}", flush=True)
                bad += 1
                continue
            caught = rc != 0 and failed
            print(("PASS" if caught else "FAIL") + f"  {what}: " + (f"caught by {len(failed)} row(s), first: {failed[0][:80]}" if caught else "SURVIVED"), flush=True)
            bad += not caught
        print(f"\n{len(cases) - bad} of {len(cases)} planted bugs caught")
        return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
