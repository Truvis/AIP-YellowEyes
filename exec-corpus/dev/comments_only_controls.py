#!/usr/bin/env python3
"""comments_only_controls.py KIT: does comments_only.py tell a comment from a change?

For one file of each language it makes two kinds of copies of the kit's file: copies with a
comment added or reworded, which have to pass, and copies with something else changed (a string,
a number, a directive, a docstring, a here document, an indentation), which have to be flagged.
A checker that passes everything proves nothing; this is the test of the checker.

  python3 comments_only_controls.py /path/to/yelloweye
"""
import os
import shutil
import sys
import tempfile

sys.dont_write_bytecode = True      # importing the neighbour must not leave a cache directory in the kit
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import comments_only as co

# KIT: the copy of the kit whose files serve as the material. The kit is only read.
KIT = sys.argv[1]

# sub(a, b) makes a change function that replaces the first occurrence of text a by b. It insists
# that a is there: a control whose text has gone from the kit would otherwise change nothing and
# be taken for a comment change that passed. (main checks the same again for every case.)
def sub(a, b, count=1):
    def f(t):
        assert t.count(a) >= 1, f"control text not found: {a!r}"
        return t.replace(a, b, count)
    return f


# The controls. Each is (file, what is changed, the status comments_only has to give, a function
# that takes the file's text and returns the changed text). The changes are picked for what a
# careless comparison would get wrong, in both directions:
#   - comments that must pass although they sit in an awkward place: between a Go directive and
#     its variable, directly behind a shell command, between two patterns of a case, after a
#     here string (<<<), which looks like the start of a here document and is not one;
#   - changes that must be flagged although they look like comments: text inside a string
#     literal, a line inside a here document, a Go directive turned into a comment by one blank,
#     the "// params:" line of a KQL function, a #! line, a docstring;
#   - changes that are no comment at all: a number, a statement, an indentation, a setting,
#     a regular expression, and files that have no comments (JSON, a result of an earlier run).
# The files named are real kit files, so that the controls run against the same constructs the
# real comparison meets. A control stops working when its text leaves the kit; it then fails
# loudly (see sub).
CASES = [
    # ---- Go
    ("sensor/daemon/proc.go", "a comment line and a trailing comment added", "comments only",
     lambda t: t.replace("package main\n", "// a new header line\npackage main // trailing\n", 1)),
    ("sensor/daemon/proc.go", "a block comment added inside a function", "comments only",
     lambda t: t.replace("\treturn ", "\t/* why this returns */\n\treturn ", 1)),
    ("sensor/daemon/redact.go", "a comment between //go:embed and its variable", "comments only",
     sub("//go:embed redact_rules.json\n", "//go:embed redact_rules.json\n// the rules, as generated\n")),
    ("sensor/daemon/redact.go", "the //go:embed directive removed", "CHANGED",
     sub("//go:embed redact_rules.json\n", "// go:embed redact_rules.json\n")),
    ("sensor/daemon/redact.go", "the //go:embed directive moved away from its variable", "CHANGED",
     lambda t: t.replace("//go:embed redact_rules.json\n", "", 1).replace("package main\n", "package main\n\n//go:embed redact_rules.json\nvar unused string\n", 1)),
    ("sensor/daemon/race_on.go", "the build constraint changed", "CHANGED", sub("//go:build race", "//go:build !race")),
    ("sensor/daemon/main.go", "a number changed", "CHANGED", sub("os.Exit(1)", "os.Exit(2)")),
    ("sensor/daemon/doctor.go", "text inside a string literal changed", "CHANGED", sub('"yelloweye-doctor-"', '"yelloweye-doctor//"')),
    ("sensor/daemon/main.go", "a statement removed", "CHANGED", sub("\tos.Exit(exitUsage)\n", "")),
    # ---- C
    ("sensor/bpf/yelloweye.bpf.c", "comments added and one reworded", "comments only",
     lambda t: t.replace("char LICENSE[]", "/* the license the verifier asks for\n * to allow GPL-only helpers */\nchar LICENSE[]", 1)
                .replace("/* x86 thread_info.status */", "/* x86: thread_info.status says a 32-bit call is in progress */", 1)),
    ("sensor/bpf/yelloweye.bpf.c", "a constant changed", "CHANGED", sub("#define YE_O_CREAT 0x40", "#define YE_O_CREAT 0x41")),
    ("sensor/bpf/yelloweye.bpf.c", "a section name changed", "CHANGED", sub('SEC("license")', 'SEC("licens")')),
    ("sensor/bpf/yelloweye.bpf.c", "a comment line put into the middle of a multi-line macro, which ends the macro there", "CHANGED",
     lambda t: (lambda i: t[:i] + "    /* what the macro body does */\n" + t[i:])(t.index("\n", t.index("#define YE_DEF_PUT_STR")) + 1)),
    # Strictness by design: this one is a comment and nothing else, and is flagged all the same,
    # because spacing inside a (joined) line counts. A macro is explained above it instead.
    ("sensor/bpf/yelloweye.bpf.c", "a comment inside a multi-line macro that keeps the continuation (flagged: the check is strict)", "CHANGED",
     lambda t: (lambda i: t[:i] + "    /* what the macro body does */ \\\n" + t[i:])(t.index("\n", t.index("#define YE_DEF_PUT_STR")) + 1)),
    ("sensor/bpf/ye_abi.h", "a comment on a constant reworded", "comments only",
     lambda t: t.replace("*/", "(reworded) */", 1)),
    ("sensor/kern/ye-kern.c", "a comment line added, a // comment added at a line end", "comments only",
     lambda t: t.replace("#include", "/* headers */\n#include", 1).replace(";\n", "; // note\n", 1)),
    ("sensor/kern/ye-kern.c", "text inside a string literal that looks like a comment", "CHANGED",
     lambda t: t.replace('"', '"/* not a comment */', 1)),
    ("sensor/kern/ye-kern.c", "spacing inside a line changed", "CHANGED", sub("static int framing;", "static  int framing;")),
    # ---- Python
    ("sentinel/tools/query_model.py", "comment lines and a trailing comment added", "comments only",
     lambda t: t.replace("\ndef ", "\n# what the next function is for\ndef ", 1).replace("import json\n", "import json  # for the events\n", 1)),
    ("sentinel/tools/query_model.py", "a docstring changed", "CHANGED", sub('"""', '"""Changed. ')),
    ("sentinel/tools/query_model.py", "a # inside a string changed", "CHANGED",
     lambda t: t.replace("return ", "return '#x' or ", 1)),
    ("sentinel/tools/query_model.py", "the #! line changed", "CHANGED", sub("#!/usr/bin/env python3", "#!/usr/bin/python3")),
    ("sentinel/tools/redaction.py", "an indentation changed", "CHANGED",
     lambda t: t.replace("\n    return ", "\n     return ", 1)),
    # ---- shell
    ("sensor/install.sh", "comment lines and a trailing comment added", "comments only",
     lambda t: t.replace("set -euo pipefail\n", "# stop at the first error\nset -euo pipefail   # and on unset variables\n", 1)),
    ("sensor/install.sh", "a command changed", "CHANGED", sub("set -euo pipefail", "set -eo pipefail")),
    ("sensor/install.sh", "the #! line changed", "CHANGED", sub("#!/usr/bin/env bash", "#!/bin/bash")),
    ("exec-corpus/sensor-security/sensor-systemd.sh", "a line inside a here document changed", "CHANGED",
     lambda t: (lambda i: t[:i] + "# a comment inside the here document\n" + t[i:])(t.index("\n", t.index("<<'INSIDE'")) + 1)),
    ("exec-corpus/sensor-security/sensor-systemd.sh", "a comment line added after a here string (<<<), which is not a here document", "comments only",
     lambda t: (lambda i: t[:i] + "# a comment after a line with a here string\n" + t[i:])(t.index("\n", t.index("<<<")) + 1)),
    ("exec-corpus/sensor-security/sensor-systemd.sh", "a comment line added outside any here document", "comments only",
     lambda t: t.replace("\n", "\n# what this test is for\n", 1)),
    ("sensor/install.sh", "a comment line put directly behind a command, where no comment or blank line was", "comments only",
     sub("MODE=install; ENABLE=\"\"; FORCE=\"\"; ASROOT=\"\"\nfor a in", "MODE=install; ENABLE=\"\"; FORCE=\"\"; ASROOT=\"\"\n# every argument in turn\nfor a in")),
    ("sensor/install.sh", "a comment line put between two patterns of a case", "comments only",
     sub("    --enable) ENABLE=1 ;;\n", "    --enable) ENABLE=1 ;;\n    # check only\n")),
    ("exec-corpus/sensor-security/sensor-systemd.sh", "an empty line added inside a here document", "CHANGED",
     lambda t: (lambda i: t[:i] + "\n" + t[i:])(t.index("\n", t.index("<<'INSIDE'")) + 1)),
    ("sensor/install.sh", "an empty line added inside a string that spans lines", "CHANGED",
     sub('die() { echo "install: $*" >&2; exit 1; }', 'die() { echo "install:\n\n $*" >&2; exit 1; }')),
    ("sensor/install.sh", "a word of a command quoted differently", "CHANGED", sub("[[ $MODE == uninstall ]]", '[[ "$MODE" == uninstall ]]')),
    # ---- KQL
    ("sentinel/functions/LinuxSensorEventsSyslog.kql", "comment lines added", "comments only",
     lambda t: t + "\n// a closing remark\n"),
    ("sentinel/functions/LinuxSensorEventsSyslog.kql", "the // params: line changed", "CHANGED",
     lambda t: t.replace("// params:", "// params: x:string,", 1)),
    ("sentinel/functions/LinuxSensorEventsSyslog.kql", "text inside a string changed", "CHANGED", sub('"yelloweye"', '"yelloweye//x"')),
    ("sentinel/queries/sensor-health.kql", "a line of the query changed", "CHANGED", sub("| where TimeGenerated > ago(1h)", "| where TimeGenerated > ago(2h)")),
    ("sentinel/queries/sensor-health.kql", "a comment line reworded", "comments only", sub("//   | where ActionsMissing", "//   | where  ActionsMissing")),
    # ---- the rest
    ("sensor/yelloweyed.service", "a comment added", "comments only", lambda t: "# one more line\n" + t),
    ("sensor/yelloweyed.service", "a setting changed", "CHANGED", sub("\nRestart=always", "\nRestart=no\n#Restart=always")),
    ("exec-corpus/xc.bt", "a comment added", "comments only", lambda t: "// what this script traces\n" + t),
    ("exec-corpus/xc.bt", "a probe changed", "CHANGED", lambda t: (lambda i: t[:i] + "{ @x = 1;" + t[i + 1:])(t.index("{", t.index("\ntracepoint")))),
    ("sentinel/tools/kqlcheck/kqlcheck.js", "comments added", "comments only",
     lambda t: t.replace("'use strict';", "// strict mode\n'use strict'; /* as everywhere */", 1)),
    ("sentinel/tools/kqlcheck/kqlcheck.js", "a regular expression changed", "CHANGED", sub("/^\\$ctor", "/^\\$ctorx")),
    ("sentinel/table.json", "a file without comments changed", "CHANGED", sub('"string"', '"dynamic"')),
    ("sensor/daemon/redact_rules.json", "a generated data file changed", "CHANGED", lambda t: t.replace("[", "[ ", 1)),
    ("exec-corpus/results/v7/README.md", "a result of an earlier version changed", "CHANGED", lambda t: t + "\nedited\n"),
]


# Run every control: copy the one file into two small trees (old and new) under a temporary
# directory, change it in the new one, and let comments_only.compare judge the pair. The trees
# keep the file's path inside the kit, because some rules go by the path (a file under
# exec-corpus/results/, a file in EXPECTED). Each tree holds one file, so compare returns one
# row, and its status is compared with the one the control expects.
# Exit status 0 when all controls behave, 1 otherwise.
def main():
    top = tempfile.mkdtemp(prefix="comments-only-controls.")
    ok = True
    try:
        for n, (rel, what, want, change) in enumerate(CASES):
            old, new = os.path.join(top, f"{n}/old"), os.path.join(top, f"{n}/new")
            for d in (old, new):
                os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
                shutil.copy(os.path.join(KIT, rel), os.path.join(d, rel))
            text = open(os.path.join(new, rel), encoding="utf-8").read()
            changed = change(text)
            assert changed != text, f"the control does not change {rel}: {what}"
            open(os.path.join(new, rel), "w", encoding="utf-8").write(changed)
            rows = co.compare(old, new)
            got = rows[0][1]
            good = got == want
            ok &= good
            print(f"{'PASS' if good else 'FAIL'}  {rel}: {what}: {got}" + ("" if good else f" (wanted {want}; {rows[0][2]})"))
    finally:
        shutil.rmtree(top, ignore_errors=True)
    n_ok = sum(1 for c in CASES if c[2] == "comments only")
    print(f"{'all' if ok else 'NOT all'} of {len(CASES)} controls behave: {n_ok} comment changes accepted, {len(CASES) - n_ok} other changes flagged")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
