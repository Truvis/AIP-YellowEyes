# Comments in this kit

Kit v8 is kit v7 with comments. No statement, constant, string, query or unit setting was changed, and the version strings are still `ref-0.5.0` and `ye-kern 0.3.2`. This file says what the comments are for, where there are none on purpose, and how the claim "comments only" was checked. What turned up while every line was being read is in `REVIEW-V8.md`.

## What was added

125 source files got comments. Counting whole lines only (a comment at the end of a code line is not counted), they went from 1,948 comment lines to 5,254.

| Part | Files | Comment lines before | after |
|---|---:|---:|---:|
| `sensor/bpf` (kernel programs, wire format) | 3 | 127 | 520 |
| `sensor/kern` (the loader) | 1 | 114 | 476 |
| `sensor/daemon` (the daemon and its unit tests) | 24 | 604 | 1,302 |
| `sensor` (installer, build script, unit, drop-in) and `sensor/tools` | 7 | 138 | 264 |
| `sentinel/functions`, `sentinel/queries` | 13 | 70 | 129 |
| `sentinel/tools` | 11 | 70 | 239 |
| `exec-corpus` top level, `lib`, `src` | 14 | 147 | 250 |
| `exec-corpus/telemetry` | 16 | 214 | 887 |
| `exec-corpus/sensor-security` | 16 | 337 | 782 |
| `exec-corpus/bench` | 10 | 32 | 150 |
| `exec-corpus/dev` | 10 | 95 | 255 |

By language: Go 25 files, Python 35, shell 22, C 18, KQL 13, bpftrace 7, systemd unit and drop-in 4, JavaScript 1.

The five tools that are new in v8 (`exec-corpus/dev/comments_only.py` and its neighbours, described further down) are written to the same standard and are not in these counts.

## What a comment here is for

The aim was that a reader who knows Linux and has never seen this code can say, for any piece of it, what it does and why it is the way it is.

- **A file begins with what it is**: its job, who calls it or how to run it, what it needs from the host, how to read what it prints. The two C files of the sensor and the daemon's `main.go` and `sensor.go` have a section "How to read this file" with the order of their parts.
- **A function, a type, a table or a test is introduced by its purpose**, not by a restatement of its name. For a test that means: what it proves, and what would have to be wrong for it to fail.
- **A number says where it comes from**: an offset in a file format, a system call number, a signal's bit in a mask, a limit of another program, or the reason this value was picked.
- **A choice that looks odd gets its reason**: why a script has no `set -e`, why a sensor is stopped before its receiver, why a file is created before the redirect that writes to it, why a pause is as long as it is.
- **Nothing was written down from memory.** A statement in a comment was checked against the code it describes, or against the documentation of the kernel or tool it is about. Where an existing comment and the code disagreed, the comment was corrected; those corrections are listed in `REVIEW-V8.md`.
- **What a comment does not do**: repeat the line below it, or tell the history of the code, except where a guard cannot be understood without the bug it guards against.

## Where there are no new comments, on purpose

- **Generated files.** `sensor/kern/yelloweye_bpf.h` is the compiled kernel programs as an array (`tools/embed.py`). `sensor/daemon/abi_gen.go` comes from `bpf/ye_abi.h` (`tools/gen_abi.py`), which carries the header's notes over, so it has them through its source. `sentinel/functions/LinuxSensorEventsSyslog.kql` is written by `sentinel/tools/gen_syslog_parser.py`, whose `--check` compares it byte for byte. `sensor/daemon/redact_rules.json` is exported from `sentinel/tools/redaction.py`. Each is documented at its generator.
- **Text that is data for another program.** The shell tests carry Python, bpftrace, rsyslog, syslog-ng and systemd texts as here documents, and Python programs as quoted strings. A comment added there would be part of what that other program is given. The comment stands in front of the here document instead.
- **Docstrings.** A docstring is a string of the program (`--help` prints it), so changing one is a code change. Three docstrings in two files are out of date in a small way (a count of runs, a count of test objects); a comment in each file says so.
- **JSON** (the table, the DCR template, the contract, the API specifications) has no comment syntax.
- **`exec-corpus/results/`** of earlier versions: evidence, untouched.

One thing follows from the comments in `sentinel/functions`: `deploy.py` sends a function's file as it is, so a function deployed from v8 has the comments in its text. It returns what the v7 text returns. Deploying again is optional.

## How "comments only" was checked

Four ways, from the source to the running programs.

**1. File by file, with a method that fits each language** (`exec-corpus/dev/comments_only.py OLD NEW`):

| Language | What is compared |
|---|---|
| Go | the token stream of `go/scanner`, which leaves comments out, and the compiler directives (`//go:build`, `//go:embed`) with the line each stands in front of |
| C | the text with comments removed by a state machine that knows string and character literals, and again by the compiler (`gcc -fpreprocessed -E`); both have to agree |
| Python | the token stream of `tokenize` without comment tokens; docstrings are tokens and have to be identical |
| shell | the syntax tree of `shfmt` without positions and comment nodes, in which here documents and strings are kept byte for byte, and the script as `bash --pretty-print` writes it back; both have to agree |
| KQL | the text without `//` comments outside strings; a first line `// params:` is read by `deploy.py` and has to be identical |
| bpftrace | as C, without the compiler |
| JavaScript | the tokens of the parser inside node |
| unit files | the lines that do not begin with `#` or `;` |

Result for v7 against v8: 125 files differ in comments only. 6 differ as a rebuild has to make them differ (the three binaries, their checksum list and build note, and the generated header), and 5 documents were brought up to date. 37 files are new: this document, `REVIEW-V8.md`, five tools and the results of v8. The other 161 are identical. The table is `exec-corpus/results/v8/comments-only.md`.

A checker that passes everything proves nothing, so it has controls (`exec-corpus/dev/comments_only_controls.py`): 48 changed copies of kit files, 17 with a comment added or reworded, which have to pass, and 31 with something else changed (a string, a number, a directive, a docstring, a here document, an indentation, a quoted word), which have to be flagged. All 48 behave.

**2. The planted bugs still apply.** The three fault-injection tools find the place for a bug by its text. `exec-corpus/dev/mutations_apply.py` checks that every one of the 230 entries still occurs as often as its tool expects.

**3. The binaries.** A comment moves the lines below it, and three places in the binaries record source lines, so a rebuild cannot be byte-identical. `exec-corpus/dev/binaries_compare.py OLD_KIT NEW_KIT` shows that nothing else changed (`exec-corpus/results/v8/binaries-v7-v8.txt`):

- `yelloweye.bpf.o`: 28 sections with 59,008 bytes of instructions, the maps, symbols and relocations are byte-identical; the 191 types, the 21 function records and the 431 CO-RE relocations are identical; the line table has the same 2,688 records for the same instructions and the same source text, with other line numbers in 2,323 of them.
- `ye-kern`: with v7's kernel programs put back in the place of v8's, the file is v7's byte for byte except the 20 bytes of the linker's build id.
- `yelloweyed`: the machine code is byte-identical (1,728,273 bytes). Of 16 sections five differ: the one with the Go line tables (`.gopclntab`), the two build ids, and single words in two data sections. Each is taken apart.
  - `.gopclntab` is decoded table by table, once by Go's own `debug/gosym` and once by the tool itself. The 3,933 functions have the same addresses and names, the same stack-pointer tables, the same 13,930 tables for stack maps and inlining, and the same 24,850 references to function data: what the runtime unwinds stacks and finds pointers with is unchanged. For every address both binaries name the same source file, and the line in v8 is the line that v7's line became: 180 functions have other line numbers, 178 another start line, none unexplained.
  - In the read-only data 400 words differ. Each is the start line of an entry of an inline tree (the Go binary keeps the start line of every function it inlined), and each moved as the sources say.
  - In the initialized data 4 words differ. Each is a field of the runtime's description of the program that says where a part of `.gopclntab` lies, which grew by 32 bytes.

The comparison has controls of its own: `exec-corpus/dev/bpfobj_compare.py --self-test` (10 of 10 cases: 8 kinds of damage to the object reported, the unchanged object and a line number that moved accepted), `exec-corpus/dev/binaries_compare.py --self-test` (12 of 12 cases: 10 kinds of damage to the daemon, each reported by the check that is there for it, and the undamaged daemon accepted), and a build with one constant changed in the loader and one in the daemon, which the comparison reports in both (`exec-corpus/results/v8/binaries-control.txt`).

**4. The tests were run again** on the rebuilt binaries, every script that got comments included. `REVIEW-V8.md` has the table.

## Repeating the check

Linux only: the tools need bash, gcc, Go, node and shfmt (`apt install shfmt`, or the package of that name in your distribution). Without shfmt the shell comparison falls back to bash alone, which is stricter than it should be: it flags a script whose only change is a comment directly behind a command, and v8 has such comments. The tool says in a note when it had to fall back. Nothing here is specific to a shell, so the lines are the same in bash and in fish. On macOS or Windows, run them in a Linux VM or in WSL.

```
python3 -I exec-corpus/dev/comments_only.py /path/to/kit-v7 /path/to/kit-v8
python3 -I exec-corpus/dev/comments_only_controls.py /path/to/kit-v8
python3 -I exec-corpus/dev/mutations_apply.py /path/to/kit-v8
python3 -I exec-corpus/dev/binaries_compare.py /path/to/kit-v7 /path/to/kit-v8
```

`binaries_compare.py` needs both kits built with the same toolchain; it reports a difference that comes from another compiler as a difference.

The same tools serve for a later change of your own. After editing comments, the first command against a copy made before the edit tells you whether you changed anything else.

## Where to start reading

1. `sensor/bpf/ye_abi.h`: the record format that all three programs share, and the rules for changing it.
2. `sensor/bpf/yelloweye.bpf.c`, from "How to read this file": what the kernel side records, and why the verifier shapes the code.
3. `sensor/kern/ye-kern.c`, from "How to read this file": loading with fallbacks, the frames it writes, the exit codes.
4. `sensor/daemon/main.go`, then `sensor.go`, `health.go`, `output.go`: the read loop, events, loss accounting, the outputs. `build_test.go` has the helpers every unit test uses.
5. `exec-corpus/telemetry/run.sh`, `acts.c` and `score_telemetry.py`: how an act states what a correct sensor must log, and how the scorer judges it. The other tests follow the same pattern: a script that stages situations, a scorer that reads what the sensor wrote.
6. `sentinel/queries/*.kql` next to `sentinel/tools/query_model.py`: each query and its model, clause by clause.
