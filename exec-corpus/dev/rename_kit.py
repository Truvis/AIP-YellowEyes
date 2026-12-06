#!/usr/bin/env python3
"""Renames the kit, and checks that a renamed copy is the rename and nothing else.

    python3 -I dev/rename_kit.py apply OLD NEW                       # writes NEW; OLD is only read
    python3 -I dev/rename_kit.py check OLD NEW [--expected FILE] [--markdown]
    python3 -I dev/rename_kit.py --self-test                          # proves that the check can fail

Kit v9 is kit v8 under another name: the working name cmdwatch became Yelloweye. A rename of this
size is easy to get almost right. One greedy pattern turns "cwd" into "yed"; one missed spot leaves
a script looking for a process that no longer exists under that name. So the rename is not a
series of edits by hand. It is the table in section 1, applied by "apply" to every file the same
way, and "check" holds any later state of the new tree against that table.

What "check" answers: is every file of NEW exactly what the table makes of the file of the same
place in OLD? It lists the files that are not, the files that are new, and every place where an
old name still stands. Its exit status is 0 only when each of those files is named, with a reason,
in the file given to --expected. Read the other way round: whatever is not on that list is proven
to differ from the old kit by the rename alone.

What it cannot answer: whether the renamed kit works. A table can be applied faithfully and still
break a name the kernel cuts at 15 characters. That is what the tests are for, run again on the
renamed build.

Exit status: 0 the copy is the rename (plus the expected files), 1 it is not, 2 wrong usage or a
folder that cannot be read. Needs: Python 3, standard library only.
"""
import argparse
import os
import re
import shutil
import sys
import tempfile

# ---------------------------------------------------------------------------------------------
# 1. The table. Everything the rename does is in this section.
# ---------------------------------------------------------------------------------------------

# The rules, applied to the text of every file and to every part of every path, in this order.
# Each is (name, pattern, replacement, why). The order matters twice: the path of the examples
# has to be handled before the folder name inside it, and "cw-kern" before the general prefix.
#
# Three things were looked for in kit v8 before these were written, and not found: the new names
# (no "yelloweye", no word beginning with ye_, YE_ or ye- existed, so nothing old can be confused
# with something renamed); other spellings of the old names (no capital or split form such as
# "Cmdwatch" or "[c]mdwatchd"); and old names built at run time from pieces.
RULES = [
    ('example path',
     r'/home/[a-z]+/linux-sensor-kit', '/home/user/yelloweye',
     'the folder the examples in TROUBLESHOOTING.md were recorded in, on the test machine'),
    ('folder',
     r'linux-sensor-kit(?!-v[0-9])', 'yelloweye',
     'the folder the kit unpacks to. The archives of earlier kits (linux-sensor-kit-v8.tar.gz) '
     'are files that exist under that name and keep it'),
    ('title',
     r'Linux Sensor Kit', 'Yelloweye',
     'the name of the kit in headings'),
    ('name',
     r'cmdwatch', 'yelloweye',
     'the name itself: the account, the paths, the files, the Go module, the syslog tag, and '
     'the daemon, which keeps its d (cmdwatchd becomes yelloweyed)'),
    ('loader',
     r'cw-kern', 'ye-kern',
     'the loader, wherever it stands: a test writes it straight after a line break, as '
     '"\\ncw-kern:", where the rule below would take the n for a letter of the word'),
    ('prefix',
     r'(?<![A-Za-z0-9_])cw(?=[_-])', 'ye',
     'cw_ and cw- at the start of a word: identifiers, maps, kernel programs, test programs. '
     'Not inside a word: AT_FDCWD and the cwd of a process keep their letters'),
    ('PREFIX',
     r'(?<![A-Za-z0-9_])CW(?=_)', 'YE',
     'CW_ at the start of a word: the constants of the record format. CWE, the catalogue of '
     'weaknesses, has no underscore and is not touched'),
    ('test names',
     r'(?<![A-Za-z0-9_])cw(?=(?:test|nsd|parsed|full|bench|tax|v7ex)(?![a-z]))', 'ye',
     'seven names the tests give to their own things: a mount, a host name, a template'),
    ('test marker',
     r'(?<![A-Za-z0-9_])CWHARD(?![A-Za-z0-9_])', 'YEHARD',
     'the marker the hardening test puts into the environment'),
]
COMPILED = [(name, re.compile(pattern), replacement) for name, pattern, replacement, _ in RULES]

# Kept byte for byte, by the start of their path. Nothing under these is rewritten, renamed or
# searched for old names.
KEPT = (
    # What the tests printed when earlier kits ran. It is evidence: a result file that was edited
    # afterwards proves nothing. The old names in it are the names the programs had on that day.
    'exec-corpus/results/',
    # Copies of Microsoft's published API descriptions, which the offline checks validate against.
    # They are not this kit's text.
    'sentinel/tools/specs/',
)

# Files a build writes. "apply" does not carry them over, because under the new names they have
# to come out of a build of the renamed source; "check" expects them to be there and to differ.
BUILT = (
    'sensor/bin/cmdwatchd',
    'sensor/bin/cw-kern',
    'sensor/bin/cmdwatch.bpf.o',
    'sensor/kern/cmdwatch_bpf.h',   # the kernel programs as a C array: generated from the object
)

# Any old name, for the search through the new tree. It is the patterns of the table joined.
OLD_NAME = re.compile('|'.join(f'(?:{pattern})' for _, pattern, _, _ in RULES))


def rename_text(text):
    """A text with every rule applied, and how often each rule matched (by its name)."""
    counts = {}
    for name, pattern, replacement in COMPILED:
        text, hits = pattern.subn(replacement, text)
        if hits:
            counts[name] = hits
    return text, counts


def rename_path(relative):
    """A path inside the kit under the new names: the rules, applied to each part of it. Parts are
    treated one by one so that a rule can never join two folders or reach across a slash."""
    return '/'.join(rename_text(part)[0] for part in relative.split('/'))


def is_kept(relative):
    return relative.startswith(KEPT)


# ---------------------------------------------------------------------------------------------
# 2. Reading a tree.
# ---------------------------------------------------------------------------------------------


def files_of(root):
    """Every file under root, as paths relative to it with forward slashes, sorted. The folders
    that tools leave behind and Git ignores are skipped: they are not part of the kit."""
    found = []
    for folder, subfolders, names in os.walk(root):
        subfolders[:] = sorted(d for d in subfolders
                               if d not in ('__pycache__', '.hypothesis', '.ruff_cache', 'node_modules', '.git'))
        for name in sorted(names):
            found.append(os.path.relpath(os.path.join(folder, name), root).replace(os.sep, '/'))
    return found


def read(root, relative):
    with open(os.path.join(root, relative), 'rb') as handle:
        return handle.read()


def as_text(data):
    """The bytes as text, or None for a file that is not text: one with a zero byte in it, or one
    that is not UTF-8. Such a file (a program, a picture) is never rewritten."""
    if b'\0' in data:
        return None
    try:
        return data.decode('utf-8')
    except UnicodeDecodeError:
        return None


def expected(relative, data):
    """What the table makes of one file of the old kit: its new path and its new bytes."""
    if is_kept(relative):
        return relative, data
    text = as_text(data)
    if text is None:
        return rename_path(relative), data
    return rename_path(relative), rename_text(text)[0].encode('utf-8')


# ---------------------------------------------------------------------------------------------
# 3. apply: write the renamed copy.
# ---------------------------------------------------------------------------------------------


def apply(old, new):
    """Writes the renamed copy of old to new, which must not exist yet: nothing is ever written
    over. Prints how often each rule matched, which is the first thing to read after a run: a
    rule with far more or far fewer matches than expected is a rule that says something else than
    was meant."""
    if os.path.lexists(new):
        print(f'apply: {new} exists already; choose a path that does not', file=sys.stderr)
        return 2
    totals, written, left_out = {}, 0, []
    for relative in files_of(old):
        if relative in BUILT:
            left_out.append(relative)
            continue
        source = os.path.join(old, relative)
        if os.path.islink(source):
            print(f'apply: {relative} is a symbolic link; the kit has none, so this is not the kit', file=sys.stderr)
            return 2
        data = read(old, relative)
        new_relative, new_data = expected(relative, data)
        if not is_kept(relative) and as_text(data) is not None:
            for name, hits in rename_text(data.decode('utf-8'))[1].items():
                totals[name] = totals.get(name, 0) + hits
        target = os.path.join(new, new_relative)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        with open(target, 'wb') as handle:
            handle.write(new_data)
        # The mode travels with the file: a script that lost its x bit would not run.
        os.chmod(target, os.stat(source).st_mode & 0o777)
        written += 1
    print(f'apply: {written} files written to {new}')
    for name, _, _, _ in RULES:
        print(f'  rule {name!r}: {totals.get(name, 0)} matches')
    print('  not carried over, a build makes them again: ' + ', '.join(left_out))
    return 0


# ---------------------------------------------------------------------------------------------
# 4. check: is the new tree the rename of the old one?
# ---------------------------------------------------------------------------------------------


def compare(old, new):
    """Holds new against what the table makes of old. Returns a dictionary of lists:
       same      files of new that are exactly the renamed file of old
       differ    files that exist in both and are not the rename
       missing   files the rename would produce and new does not have
       built     files a build writes, present in new (they are expected to differ)
       unbuilt   files a build writes that new does not have
       added     files of new that no file of old leads to
       leftover  (file, count, first place) for every file of new, outside the kept folders, in
                 which an old name still stands"""
    result = {key: [] for key in ('same', 'differ', 'missing', 'built', 'unbuilt', 'added', 'leftover')}
    new_files = set(files_of(new))
    accounted = set()
    for relative in files_of(old):
        new_relative, new_data = expected(relative, read(old, relative))
        accounted.add(new_relative)
        if relative in BUILT:
            result['built' if new_relative in new_files else 'unbuilt'].append(new_relative)
        elif new_relative not in new_files:
            result['missing'].append(new_relative)
        elif read(new, new_relative) == new_data:
            result['same'].append(new_relative)
        else:
            result['differ'].append(new_relative)
    result['added'] = sorted(new_files - accounted)
    for relative in sorted(new_files):
        if is_kept(relative):
            continue
        text = as_text(read(new, relative))
        if text is None:
            # A program: look for the old names among its bytes.
            hits = OLD_NAME.findall(read(new, relative).decode('latin-1'))
            place = 'in a file that is not text'
        else:
            hits = OLD_NAME.findall(text)
            line = next((n for n, row in enumerate(text.split('\n'), 1) if OLD_NAME.search(row)), 0)
            place = f'first in line {line}'
        if hits or OLD_NAME.search(relative):
            result['leftover'].append((relative, len(hits), place))
    return result


def read_expected(path):
    """The list for --expected: one file per line, then a tab or two spaces and the reason. A path
    that ends in a slash stands for every file under that folder. Lines that begin with # and
    empty lines are skipped. Returns a dictionary from path to reason."""
    listed = {}
    with open(path, encoding='utf-8') as handle:
        for row in handle:
            row = row.rstrip('\n')
            if not row.strip() or row.lstrip().startswith('#'):
                continue
            parts = re.split(r'\t+| {2,}', row.strip(), maxsplit=1)
            listed[parts[0]] = parts[1] if len(parts) > 1 else ''
    return listed


def check(old, new, expected_path=None, markdown=False, out=sys.stdout):
    """Prints the comparison and returns the exit status: 0 when every file that is not the plain
    rename, every added file and every file with an old name in it is on the expected list, and
    nothing the rename would produce is missing."""
    result = compare(old, new)
    listed = read_expected(expected_path) if expected_path else {}
    unexplained, used = [], set()

    def reason_for(path):
        """The reason the expected list gives for a file: its own line, or else the line of a
        folder it lies in (a path that ends in a slash stands for everything under it)."""
        if path in listed:
            used.add(path)
            return listed[path]
        for entry in sorted((e for e in listed if e.endswith('/') and path.startswith(e)), key=len, reverse=True):
            used.add(entry)
            return listed[entry]
        return None

    def rows(title, entries, explain):
        """One block of the report. An entry that needs a reason and has none is collected."""
        print(f'\n## {title}: {len(entries)}\n' if markdown else f'\n{title}: {len(entries)}', file=out)
        for entry in entries:
            path = entry[0] if isinstance(entry, tuple) else entry
            detail = f' ({entry[1]} place{"" if entry[1] == 1 else "s"}, {entry[2]})' if isinstance(entry, tuple) else ''
            reason = reason_for(path) if explain else None
            if explain and reason is None:
                unexplained.append(f'{title}: {path}')
            note = f': {reason}' if reason else ('' if not explain else ': NOT ON THE EXPECTED LIST')
            print(f'- `{path}`{detail}{note}' if markdown else f'  {path}{detail}{note}', file=out)

    head = (f'{len(result["same"])} files are the renamed file of the old kit, byte for byte '
            f'(kept folders included, where the rename changes nothing)')
    print(f'# Is {os.path.basename(os.path.abspath(new))} the rename of '
          f'{os.path.basename(os.path.abspath(old))}?\n\n{head}.' if markdown else head, file=out)
    rows('Differ from the plain rename', result['differ'], True)
    rows('New files', result['added'], True)
    rows('Built again', result['built'], False)
    rows('An old name still stands in', result['leftover'], True)
    rows('Missing: the rename would have produced them', result['missing'] + result['unbuilt'], False)
    stale = sorted(set(listed) - used)
    rows('On the expected list for no reason (they are the plain rename)', stale, False)
    bad = bool(unexplained or result['missing'] or result['unbuilt'] or stale)
    verdict = ('NOT the rename alone: ' + '; '.join(unexplained[:6] + ([f'{len(result["missing"]) + len(result["unbuilt"])} missing']
               if result['missing'] or result['unbuilt'] else []) + ([f'{len(stale)} listed without need'] if stale else []))
               if bad else 'the rename, plus the files listed above with their reasons')
    print(f'\nResult: {verdict}', file=out)
    return 1 if bad else 0


# ---------------------------------------------------------------------------------------------
# 5. The self-test: a small kit made up for the purpose, renamed, then damaged in known ways.
# ---------------------------------------------------------------------------------------------

SAMPLE = {
    'README.md': '# Linux Sensor Kit\n\ncd linux-sensor-kit/sensor\ntar -xzf linux-sensor-kit-v8.tar.gz\n',
    'sensor/cmdwatchd.service': 'ExecStart=/usr/local/lib/cmdwatch/cmdwatchd --kern /usr/local/lib/cmdwatch/cw-kern\nUser=cmdwatch\n',
    'sensor/bpf/cw_abi.h': '#define CW_F_CWD 7\n#define CW_AT_FDCWD -100\nstruct cw_hdr { int cwd; };\n/* CWE-362 */\n',
    'sensor/daemon/log_test.go': 'var s = "libbpf: chatter\\ncw-kern: DEGRADED: x\\n"\nvar t = "cwtest"\n',
    'sensor/TROUBLESHOOTING.md': 'ok loader /home/someone/linux-sensor-kit/sensor/bin/cw-kern\n',
    'exec-corpus/lib/x.sh': 'pgrep -x "cmdwatchd|cw-kern"; export CW_MARK=CWHARD-1; mktemp /var/tmp/cw-hard.XXXXXX\n',
    'exec-corpus/results/v8/run.txt': 'cmdwatchd ref-0.5.0 started, cw-kern 0.3.2\n',
    'sentinel/tools/specs/api.json': '{"note": "cmdwatch is not renamed here"}\n',
    'sensor/bin/cmdwatchd': b'\x7fELF\0cmdwatchd\0',
    'exec-corpus/prebuilt/helper': b'\x7fELF\0no names here\0',
}
# Words that have to come through the rename untouched, and where they stand in the sample.
SURVIVORS = [('sensor/bpf/ye_abi.h', 'YE_F_CWD'), ('sensor/bpf/ye_abi.h', 'YE_AT_FDCWD'), ('sensor/bpf/ye_abi.h', 'int cwd;'),
             ('sensor/bpf/ye_abi.h', 'CWE-362'), ('README.md', 'linux-sensor-kit-v8.tar.gz'),
             ('exec-corpus/results/v8/run.txt', 'cmdwatchd ref-0.5.0 started, cw-kern 0.3.2'),
             ('sentinel/tools/specs/api.json', 'cmdwatch is not renamed here')]
# Words that have to be there after the rename.
ARRIVALS = [('README.md', '# Yelloweye'), ('README.md', 'cd yelloweye/sensor'),
            ('sensor/yelloweyed.service', '/usr/local/lib/yelloweye/yelloweyed --kern /usr/local/lib/yelloweye/ye-kern'),
            ('sensor/yelloweyed.service', 'User=yelloweye'), ('sensor/daemon/log_test.go', '\\nye-kern: DEGRADED'),
            ('sensor/daemon/log_test.go', '"yetest"'), ('sensor/TROUBLESHOOTING.md', '/home/user/yelloweye/sensor/bin/ye-kern'),
            ('exec-corpus/lib/x.sh', 'pgrep -x "yelloweyed|ye-kern"'), ('exec-corpus/lib/x.sh', 'YE_MARK=YEHARD-1'),
            ('exec-corpus/lib/x.sh', '/var/tmp/ye-hard.XXXXXX')]


def write_tree(root, tree):
    for relative, content in tree.items():
        path = os.path.join(root, relative)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'wb') as handle:
            handle.write(content if isinstance(content, bytes) else content.encode('utf-8'))


def self_test():
    """Renames the sample, requires the result to be right, then damages copies of it one way at a
    time and requires the check to fail each time. A control that does not fail would mean that
    the check cannot see that kind of damage. Returns 0 when every control behaved as expected."""
    wrong = 0

    def control(description, ok, detail=''):
        nonlocal wrong
        wrong += not ok
        print(f'{"ok    " if ok else "WRONG "} {description}' + (f': {detail}' if detail and not ok else ''))

    def quiet_check(old, new, expected_path=None):
        with open(os.devnull, 'w') as sink:
            return check(old, new, expected_path, out=sink)

    with tempfile.TemporaryDirectory(prefix='rename-selftest-') as work:
        old, new = os.path.join(work, 'old'), os.path.join(work, 'new')
        write_tree(old, SAMPLE)
        # apply reports what it did, and the second call says why it refuses: neither belongs in
        # the list of controls, so both streams are turned aside for these two calls.
        with open(os.devnull, 'w') as sink:
            stdout, stderr, sys.stdout, sys.stderr = sys.stdout, sys.stderr, sink, sink
            try:
                status = apply(old, new)
                again = apply(old, new)
            finally:
                sys.stdout, sys.stderr = stdout, stderr
        control('apply writes the copy', status == 0)
        control('apply refuses a folder that exists', again == 2)
        for relative, word in SURVIVORS:
            control(f'kept as it was: {word!r}', word in read(new, relative).decode('utf-8'))
        for relative, word in ARRIVALS:
            control(f'renamed: {word!r}', word in read(new, relative).decode('utf-8'))
        control('the built file was not carried over', not os.path.exists(os.path.join(new, 'sensor/bin/yelloweyed')))
        # The build's file has to be there for the check; the sample puts a stand-in in its place.
        write_tree(new, {'sensor/bin/yelloweyed': b'\x7fELF\0yelloweyed\0'})
        control('the untouched copy passes the check', quiet_check(old, new) == 0)

        def damaged(description, change, expect_fail=True, expected_list=None):
            """One control: a fresh copy of the renamed sample, one change, one check."""
            copy = os.path.join(work, 'copy-' + str(len(os.listdir(work))))
            shutil.copytree(new, copy)
            change(copy)
            listing = None
            if expected_list is not None:
                listing = os.path.join(work, 'expected-' + str(len(os.listdir(work))) + '.txt')
                with open(listing, 'w', encoding='utf-8') as handle:
                    handle.write(expected_list)
            status = quiet_check(old, copy, listing)
            control(description, (status == 1) if expect_fail else (status == 0), f'exit status {status}')

        def edit(relative, before, after):
            def change(copy):
                path = os.path.join(copy, relative)
                text = read(copy, relative).decode('utf-8')
                assert before in text, (relative, before)
                with open(path, 'w', encoding='utf-8', newline='') as handle:
                    handle.write(text.replace(before, after, 1))
            return change

        damaged('a changed line of code is reported', edit('sensor/bpf/ye_abi.h', 'YE_F_CWD 7', 'YE_F_CWD 8'))
        damaged('an old name put back is reported', edit('sensor/yelloweyed.service', 'User=yelloweye', 'User=cmdwatch'))
        damaged('a rename that went too far (cwd to yed) is reported', edit('sensor/bpf/ye_abi.h', 'int cwd;', 'int yed;'))
        damaged('an edited result file is reported', edit('exec-corpus/results/v8/run.txt', 'ref-0.5.0', 'ref-0.6.0'))
        damaged('a renamed word inside a kept folder is reported',
                edit('sentinel/tools/specs/api.json', 'cmdwatch is', 'yelloweye is'))
        damaged('a missing file is reported', lambda copy: os.rename(os.path.join(copy, 'exec-corpus/lib/x.sh'),
                                                                     os.path.join(work, 'moved-away.sh')))
        damaged('a missing built file is reported', lambda copy: os.rename(os.path.join(copy, 'sensor/bin/yelloweyed'),
                                                                           os.path.join(work, 'moved-away.bin')))
        damaged('a new file is reported', lambda copy: write_tree(copy, {'NEW.md': 'new\n'}))
        damaged('a new file with a reason is accepted', lambda copy: write_tree(copy, {'NEW.md': 'new\n'}),
                expect_fail=False, expected_list='# reasons\nNEW.md\tthe report on the rename\n')
        damaged('a new file that names the old name needs its reason too',
                lambda copy: write_tree(copy, {'NEW.md': 'formerly cmdwatch\n'}), expect_fail=False,
                expected_list='NEW.md\tsays what the kit was called before\n')
        damaged('a reason for a file that is the plain rename is reported',
                lambda copy: None, expected_list='README.md\tno reason at all\n')
        damaged('an old name inside a program is reported',
                lambda copy: write_tree(copy, {'exec-corpus/prebuilt/helper': b'\x7fELF\0cmdwatchd\0'}))
    print(f'{"all controls behaved as expected" if not wrong else f"{wrong} control(s) WRONG"}')
    return 1 if wrong else 0


def main():
    parser = argparse.ArgumentParser(description='Rename the kit, or check that a copy is the rename and nothing else.')
    parser.add_argument('--self-test', action='store_true', help='rename a made-up kit, damage it, require the check to fail')
    parser.add_argument('command', nargs='?', choices=('apply', 'check'))
    parser.add_argument('old', nargs='?', help='the kit under the old names')
    parser.add_argument('new', nargs='?', help='the kit under the new names')
    parser.add_argument('--expected', help='for check: a list of files that may differ, be new or name an old name, each with its reason')
    parser.add_argument('--markdown', action='store_true', help='for check: print the report as Markdown')
    args = parser.parse_args()
    if args.self_test:
        return self_test()
    if not (args.command and args.old and args.new):
        parser.print_usage(sys.stderr)
        return 2
    if not os.path.isdir(args.old) or (args.command == 'check' and not os.path.isdir(args.new)):
        print('not a folder: ' + (args.old if not os.path.isdir(args.old) else args.new), file=sys.stderr)
        return 2
    if args.command == 'apply':
        return apply(args.old, args.new)
    return check(args.old, args.new, args.expected, args.markdown)


if __name__ == '__main__':
    sys.exit(main())
