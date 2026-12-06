#!/usr/bin/env python3
"""bpfobj_renamed.py OLD.o NEW.o: are the kernel programs of the renamed kit the old ones with
other names, and nothing else?

bpfobj_compare.py answers the question for a change of comments: there the two objects may
differ in line numbers only. A rename is the other case. The line numbers stay, and names
change: of the programs, the maps, the types, and of the source file, all of which the object
records. So this tool takes the names of the old object, puts them through the table of
rename_kit.py, and requires the result to be the new object:

  every section with instructions, the maps, the license, the relocations   byte for byte
  the symbol table        the same symbols in the same order, each the renamed old one
  .BTF                    the same types in the same order, each name the renamed old one
  .BTF.ext                the same function table and CO-RE relocations; the line table has the
                          same instruction, line and column in every record, and the file name
                          and the quoted source line are the renamed old ones

Exit status 0 if all of that holds, 1 if not, 2 if a file cannot be read. Both files are only
read; nothing is loaded into the kernel.

  python3 -I dev/bpfobj_renamed.py OLD-KIT/sensor/bin/cmdwatch.bpf.o sensor/bin/yelloweye.bpf.o
  python3 -I dev/bpfobj_renamed.py --self-test OLD.o NEW.o     the comparison has to be able to
                                 fail: the new object against copies of itself with one name,
                                 one instruction or one line number changed in memory
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bpfobj_compare as obj    # noqa: E402  the reader of ELF sections, BTF and BTF.ext
import rename_kit               # noqa: E402  the table of the rename


def renamed(value):
    """A value read from the old object with every name in it put through the table: a text is
    renamed, a tuple or list is renamed item by item, anything else (numbers, raw bytes) is kept."""
    if isinstance(value, str):
        return rename_kit.rename_text(value)[0]
    if isinstance(value, (tuple, list)):
        return type(value)(renamed(item) for item in value)
    return value


def symbols(sec):
    """The symbol table as a list of (name, info, other, section index, value, size). A symbol is
    24 bytes: the offset of its name in .strtab, two bytes of kind and visibility, the index of
    its section, its address and its size."""
    table, names, out = sec[".symtab"], sec[".strtab"], []
    for at in range(0, len(table), 24):
        name, info, other, shndx, value, size = struct.unpack_from("<IBBHQQ", table, at)
        out.append((names[name:names.index(b"\0", name)].decode("utf-8", "replace"), info, other, shndx, value, size))
    return out


def compare(data_old, data_new, say=print):
    """Compare two objects given as bytes. Returns the number of parts that are not the renamed
    old part; say gets one line per part and a last line with the verdict."""
    old, new = obj.sections(data_old), obj.sections(data_new)
    bo, bn = obj.Btf(old[".BTF"]), obj.Btf(new[".BTF"])
    fo, lo, co = obj.ext_tables(old[".BTF.ext"], bo)
    fn, ln, cn = obj.ext_tables(new[".BTF.ext"], bn)
    bad = 0

    def row(ok, what, detail):
        nonlocal bad
        bad += not ok
        say("%-5s %s: %s" % ("same" if ok else "DIFF", what, detail))

    # 1. Everything that holds no names: instructions, maps, license, relocations. The two string
    # sections of names (.strtab) and the table that points into them (.symtab) are part 2.
    apart = {".BTF", ".BTF.ext", ".strtab", ".symtab"}
    plain = [n for n in old if n not in apart]
    differ = [n for n in plain if old[n] != new.get(n)] + [n for n in new if n not in apart and n not in old]
    code = [n for n in plain if n == ".text" or "/" in n and not n.startswith(".rel")]
    row(not differ, "sections without names, byte for byte",
        "%d sections, %d bytes, of them %d bytes of instructions in %d sections%s" % (
            len(plain), sum(len(old[n]) for n in plain), sum(len(old[n]) for n in code), len(code),
            "; different: " + ", ".join(differ) if differ else ""))
    # 2. The symbols: programs, maps, functions, the source file.
    so, sn = symbols(old), symbols(new)
    changed = sum(1 for a, b in zip(so, sn) if a[0] != b[0])
    row(renamed(so) == sn, "symbol table", "%d symbols in the same order with the same address, size and kind; %d have another name, "
        "each the old name renamed" % (len(so), changed) if renamed(so) == sn else "not the renamed old symbols; the first that differs is number %d" % next(
            (i for i, (a, b) in enumerate(zip(renamed(so), sn)) if a != b), min(len(so), len(sn))))
    # 3. The types.
    changed = sum(1 for a, b in zip(bo.types, bn.types) if a != b)
    row(renamed(bo.types) == bn.types, ".BTF types", "%d types in the same order; %d carry another name, each the old name renamed" % (
        len(bo.types), changed) if renamed(bo.types) == bn.types else "not the renamed old types; the first that differs is number %d" % next(
            (i + 1 for i, (a, b) in enumerate(zip(renamed(bo.types), bn.types)) if a != b), min(len(bo.types), len(bn.types)) + 1))
    # 4. Where each function starts, and the CO-RE relocations.
    row(fo == fn, ".BTF.ext function table", "%d functions in %d sections, identical" % (sum(len(r) for _s, r in fo), len(fo)))
    row(co == cn, ".BTF.ext CO-RE relocations", "%d relocations in %d sections, identical" % (sum(len(r) for _s, r in co), len(co)))
    # 5. The line table, numbers included this time: a rename moves no line.
    records = sum(len(r) for _s, r in lo)
    quoted = sum(1 for (_s, ro), (_t, rn) in zip(lo, ln) for a, b in zip(ro, rn) if a[2] != b[2])
    files = sorted({r[1] for _s, recs in ln for r in recs})
    row(renamed(lo) == ln, ".BTF.ext line table", "%d records with the same instruction, line and column; file %s; %d quote a source line "
        "with another name in it, each the old line renamed" % (records, ", ".join(files), quoted) if renamed(lo) == ln
        else "not the renamed old table")
    say("the new object is the old one with the names of the table exchanged, and nothing else" if not bad
        else "%d part(s) are not the renamed old part" % bad)
    return bad


def self_test(data_old, data_new):
    """The new object against copies of itself changed in one place each. Every change has to be
    reported by the part that is there for it; the unchanged pair has to pass."""
    where = {}                              # receives the file offset of every section
    sec = obj.sections(data_new, where)
    wrong = 0

    def control(description, data, part):
        nonlocal wrong
        lines = []
        compare(data_old, data, lines.append)
        hit = [line for line in lines if line.startswith("DIFF") and part in line]
        wrong += not hit
        print("%s %s%s" % ("caught" if hit else "MISSED", description, "" if hit else ": " + " | ".join(lines)))

    def patched(offset, replacement):
        return data_new[:offset] + replacement + data_new[offset + len(replacement):]

    # A name of the symbol table. .strtab holds the names of the sections as well, so the name
    # is found through the table: the first symbol whose name begins with ye_ gets another
    # letter after the prefix.
    name_off = next(struct.unpack_from("<I", sec[".symtab"], at)[0] for at in range(0, len(sec[".symtab"]), 24)
                    if sec[".strtab"][struct.unpack_from("<I", sec[".symtab"], at)[0]:].startswith(b"ye_"))
    control("one letter of a symbol's name", patched(where[".strtab"] + name_off + 3, b"X"), "symbol table")
    # An instruction: one bit of the first program section.
    code = next(n for n in sec if "/" in n and not n.startswith(".rel"))
    control("one bit of an instruction", patched(where[code], bytes([data_new[where[code]] ^ 0x10])), "sections without names")
    # A type name: the string section of .BTF starts after the header and the types.
    _magic, _v, _f, hlen, _toff, _tlen, soff, _slen = struct.unpack_from("<HBBIIIII", sec[".BTF"], 0)
    name_at = where[".BTF"] + hlen + soff + sec[".BTF"][hlen + soff:].index(b"ye_")
    control("one letter of a name in the type information", patched(name_at, b"zz"), ".BTF")
    # A line number: the last word of the first line record. The line table begins at the offset
    # the header gives; then 4 bytes of record size, 8 of section header, and the record's words.
    _emagic, _ev, _ef, ehlen = struct.unpack_from("<HBBI", sec[".BTF.ext"], 0)
    line_off = struct.unpack_from("<IIIIII", sec[".BTF.ext"], 8)[2]
    word_at = where[".BTF.ext"] + ehlen + line_off + 4 + 8 + 12
    word, = struct.unpack_from("<I", data_new, word_at)
    control("one line number", patched(word_at, struct.pack("<I", word + (1 << 10))), "line table")
    lines = []
    clean = compare(data_old, data_new, lines.append)
    wrong += bool(clean)
    print("%s the two objects as they are" % ("clean " if not clean else "MISSED"))
    print("%d of 5 controls behaved as expected" % (5 - wrong))
    return 1 if wrong else 0


def main(argv):
    args = [a for a in argv[1:] if a != "--self-test"]
    if len(args) != 2:
        print(__doc__.strip().split("\n\n")[0] + "\n\nusage: bpfobj_renamed.py [--self-test] OLD.o NEW.o", file=sys.stderr)
        return 2
    try:
        with open(args[0], "rb") as a, open(args[1], "rb") as b:
            data_old, data_new = a.read(), b.read()
        if "--self-test" in argv:
            return self_test(data_old, data_new)
        return 1 if compare(data_old, data_new) else 0
    except (OSError, ValueError, struct.error) as error:
        print("bpfobj_renamed: %s" % error, file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
