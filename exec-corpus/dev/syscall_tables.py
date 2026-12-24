#!/usr/bin/env python3
"""dev/syscall_tables.py: are the numbers in the loader's system call tables the kernel's?

ye-kern.c has a table of the native calls, in which most numbers come from the C library's headers,
and two tables of 32-bit calls (x86 and ARM) with plain numbers, because a 64-bit program has no
header for them. A wrong number there is silent: the call is never looked at. This compares all
three with the files the kernel itself is built from, in both directions: every number has to be the
call it stands for, and every call of a kind the sensor reports has to be there.

  dev/syscall_tables.py KERNEL_SOURCE      a source tree, or a directory with the three files under
                                           their paths with _ for / (arch_x86_entry_syscalls_syscall_32.tbl)
  dev/syscall_tables.py --self-test KERNEL_SOURCE   changes one number, drops one row and swaps one
                                           class in a copy, and requires each to be reported

The files: arch/x86/entry/syscalls/syscall_64.tbl, syscall_32.tbl and arch/arm/tools/syscall.tbl, for
example from https://raw.githubusercontent.com/torvalds/linux/v7.0/ and the path. Exit status 1: a
difference."""
import pathlib
import re
import sys

LOADER = pathlib.Path(__file__).resolve().parent.parent.parent / "sensor" / "kern" / "ye-kern.c"
# Which calls belong to which class. The names are the kernel's; a name an architecture does not
# have is skipped for it.
CLASSES = {
    "OPEN": "open", "CREAT": "creat", "OPENAT": "openat", "OPENAT2": "openat2", "UNLINK": "unlink", "UNLINKAT": "unlinkat",
    "RENAME": "rename", "RENAMEAT": "renameat renameat2", "CHMOD": "chmod", "FCHMOD": "fchmod", "FCHMODAT": "fchmodat fchmodat2",
    "CHOWN": "chown lchown chown32 lchown32", "FCHOWN": "fchown fchown32", "FCHOWNAT": "fchownat", "SETXATTR": "setxattr lsetxattr",
    "FSETXATTR": "fsetxattr", "SETXATTRAT": "setxattrat", "LINK": "link", "LINKAT": "linkat", "SYMLINK": "symlink", "SYMLINKAT": "symlinkat",
    "MEMFD": "memfd_create", "PTRACE": "ptrace", "BPF": "bpf",
    "SETID": "setuid setgid setreuid setregid setresuid setresgid setuid32 setgid32 setreuid32 setregid32 setresuid32 setresgid32",
    "SETFSID": "setfsuid setfsgid setfsuid32 setfsgid32", "ACCEPT": "accept accept4", "BIND": "bind", "SOCKETCALL": "socketcall",
    "RAWSOCK": "socket", "MOUNT": "mount", "MOVE_MOUNT": "move_mount", "UMOUNT": "umount umount2", "SETNS": "setns", "UNSHARE": "unshare",
    "SETTIME": "stime settimeofday clock_settime clock_settime64", "SETHOSTNAME": "sethostname", "KEXEC": "kexec_load kexec_file_load",
    "URING": "io_uring_setup", "DELMOD": "delete_module", "VMWRITE": "process_vm_writev", "CHROOT": "chroot", "PIVOT": "pivot_root",
}
CLASS_OF = {n: c for c, names in CLASSES.items() for n in names.split()}
# On x86 umount2 is number 52 and umount, 22, the older call without flags; on ARM only umount2 has a
# number. socketcall exists on ARM too, but only for programs of the old ABI, which arm64 cannot run.


# kernel reads a .tbl file: number, ABI, name. x32 numbers (512 and up) are kept apart: only the
# calls that differ from the native ones have them.
def kernel(root, path, abis):
    f = root / path
    if not f.is_file():
        f = root / path.replace("/", "_")
    out = {}
    for line in f.read_text().splitlines():
        m = re.match(r"(\d+)\s+(\S+)\s+(\S+)", line)
        if m and m.group(2) in abis:
            out[int(m.group(1))] = m.group(3)
    return out


# table reads one table of the loader: number or SYS_ name -> class.
def table(text, name, after=""):
    start = text.index(f"static const struct sc {name}[]", text.index(after) if after else 0)
    body = text[start:text.index("\n};", start)]
    return [(n, c) for n, c in re.findall(r"\{\s*(\w+)(?:\s*/\*[^*]*\*/)?,\s*YE_SC_(\w+),\s*M_\w+\s*\}", body)]


# compare returns the differences between one table of the loader and the kernel's.
def compare(rows, calls, what):
    bad, have = [], set()
    number = {n: i for i, n in calls.items()}
    for n, cls in rows:
        nr = int(n) if n.isdigit() else number.get(n.removeprefix("SYS_"))
        if nr is None:
            if not n.startswith("SYS_"):
                bad.append(f"{what}: {n} is no number")
            continue        # a call this architecture does not have: the source has it inside #ifdef
        name = calls.get(nr)
        if name is None:
            bad.append(f"{what}: the kernel has no call {nr} (class {cls})")
        elif CLASS_OF.get(name) != cls:
            bad.append(f"{what}: {nr} is {name}, and the loader takes it for {cls}")
        elif nr in have:
            bad.append(f"{what}: {nr} ({name}) is there twice")
        have.add(nr)
    for nr, name in sorted(calls.items()):
        if name in CLASS_OF and nr not in have:
            bad.append(f"{what}: {name} ({nr}) is not in the table")
    return bad


def check(text, root):
    n64 = kernel(root, "arch/x86/entry/syscalls/syscall_64.tbl", {"common", "64", "x32"})
    n32 = kernel(root, "arch/x86/entry/syscalls/syscall_32.tbl", {"i386"})
    arm = kernel(root, "arch/arm/tools/syscall.tbl", {"common", "eabi"})
    # The name stands for two numbers where x32 has one of its own: look names up without those.
    own = {i: n for i, n in n64.items() if i < 512}
    rows = table(text, "NATIVE")
    x32 = [(n, c) for n, c in rows if n.isdigit() and int(n) >= 512]
    native = [r for r in rows if r not in x32]
    return (compare(native, own, "x86_64") + compare(x32, {i: n for i, n in n64.items() if i >= 512}, "x32")
            + compare(table(text, "COMPAT"), n32, "32-bit x86") + compare(table(text, "COMPAT", "#elif defined(__aarch64__)\n/* 32-bit ARM"), arm, "32-bit ARM"),
            len(rows) + len(table(text, "COMPAT")) + len(table(text, "COMPAT", "#elif defined(__aarch64__)\n/* 32-bit ARM")))


def main():
    args = sys.argv[1:]
    selftest = args[:1] == ["--self-test"]
    if len(args) != 1 + selftest:
        print(__doc__)
        return 2
    root, text = pathlib.Path(args[-1]), LOADER.read_text()
    if selftest:
        fails = 0
        for what, find, repl in (("a wrong number", "{ 356, YE_SC_MEMFD", "{ 355, YE_SC_MEMFD"), ("a missing row", "{ 386, YE_SC_BPF, M_KERNEL }, ", ""),
                                 ("a wrong class", "{ SYS_setns, YE_SC_SETNS", "{ SYS_setns, YE_SC_UNSHARE"), ("a missing x32 number", "    { 521 /* x32 ptrace */, YE_SC_PTRACE, M_KERNEL },\n", "")):
            assert text.count(find) == 1, find
            bad, _ = check(text.replace(find, repl), root)
            print("PASS" if bad else "FAIL", what, "->", bad[0] if bad else "not noticed")
            fails += not bad
        return 1 if fails else 0
    bad, n = check(text, root)
    for b in bad:
        print("DIFF ", b)
    print(f"{n} rows in three tables, {len(bad)} differences")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
