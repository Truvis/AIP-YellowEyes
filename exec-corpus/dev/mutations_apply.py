#!/usr/bin/env python3
"""mutations_apply.py KIT: does every planted-bug entry of the kit's suites still apply?

Four fault-injection tools (sensor/tools/mutation_check.py, dev/diagnostics_mutations.py,
dev/health_mutations.py, dev/query_mutations.py) plant a bug as "find this text in that file and replace it". A comment
added inside or next to such a text can make it occur more or less often than the tool
expects, and the tool then reports the entry as one that no longer applies. This checks all
entries in a second, without building or running anything.

  python3 -I dev/mutations_apply.py /path/to/yelloweye
"""
import importlib.util
import pathlib
import sys

sys.dont_write_bytecode = True      # loading the tools must not leave cache directories in the kit


# Load one of the tools as a module by its path, to read its MUTATIONS list. Each of them
# does its work in main() under "if __name__ == '__main__'", so loading runs nothing but the
# definitions. They sit in different directories, hence by path and not by import.
def load(path):
    spec = importlib.util.spec_from_file_location("m_" + path.stem, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


# Count, for every entry of the lists, how often its text occurs in its file, and compare that with
# what its tool expects. The lists have these shapes:
#   mutation_check          (what, file below sensor/daemon, text, replacement): the text once
#   diagnostics_mutations   (what, file below sensor, text, replacement, how often)
#   health_mutations        (what, text, replacement), always in sentinel/tools/query_model.py: once
#   query_mutations         (file below sentinel, what, text, replacement): once
# An entry that does not match is printed with the count found. Exit status 1 if there is one.
def main():
    kit = pathlib.Path(sys.argv[1]).resolve()
    bad = total = 0

    # One entry: f is the file, find the text, want the number of occurrences its tool expects.
    def check(suite, what, f, find, want):
        nonlocal bad, total
        total += 1
        n = f.read_text().count(find)
        if n != want:
            bad += 1
            print(f"NO   {suite}: {what}: {f.relative_to(kit)} has the text {n} times, expected {want}")

    m = load(kit / "sensor/tools/mutation_check.py")
    for what, fname, find, _ in m.MUTATIONS:
        check("mutation_check", what, kit / "sensor/daemon" / fname, find, 1)
    d = load(kit / "exec-corpus/dev/diagnostics_mutations.py")
    for what, fname, find, _, count in d.MUTATIONS:
        check("diagnostics_mutations", what, kit / "sensor" / fname, find, count)
    h = load(kit / "exec-corpus/dev/health_mutations.py")
    for what, find, _ in h.MUTATIONS:
        check("health_mutations", what, kit / "sentinel/tools/query_model.py", find, 1)
    k = load(kit / "exec-corpus/dev/query_mutations.py")
    for fname, what, find, _ in k.HEALTH + k.DIRECT:
        check("query_mutations", what, kit / "sentinel" / fname, find, 1)
    print(f"{total - bad} of {total} planted-bug entries apply")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
