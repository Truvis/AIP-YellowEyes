#!/usr/bin/env python3
"""bpfobj_compare.py OLD.o NEW.o: do two builds of the kernel programs differ in anything
but the line numbers of their source?

A BPF object holds the programs' instructions, their maps and relocations, the type
information (.BTF) and, in .BTF.ext, three tables: which function starts where, which
instruction came from which source line, and the CO-RE relocations. Adding a comment to the
source moves lines, so the line table of a new build cannot be the same as the old one's.
Everything else can be, and has to be, if the comment changed nothing:

  every section but .BTF and .BTF.ext   byte for byte
  .BTF                                   the same types in the same order, names resolved
  .BTF.ext function table                identical
  .BTF.ext CO-RE relocations             identical (instruction, type, access path, kind)
  .BTF.ext line table                    the same instructions from the same files, and the
                                         same source text once comments are taken out; only
                                         the line and column numbers may differ

Exit status 0 if all of that holds, 1 if not, 2 if a file cannot be read. Nothing is loaded
into the kernel; both files are only read.

  python3 -I bpfobj_compare.py sensor/bin/yelloweye.bpf.o /path/to/other/yelloweye.bpf.o
  python3 -I bpfobj_compare.py --self-test sensor/bin/yelloweye.bpf.o
                                 the comparison has to be able to fail: the object against
                                 copies of itself that were changed in memory, one way each
"""
import re
import struct
import sys

# The BTF kinds by number, and what follows the 12 bytes every type begins with: a fixed
# number of bytes (EXTRA), or one record per member, value or parameter (PER: bytes per
# record). The same numbers as in dev/btf_tracepoints.py, written out here once more so that
# this file stands on its own.
KINDS = {1: "int", 2: "ptr", 3: "array", 4: "struct", 5: "union", 6: "enum", 7: "fwd", 8: "typedef", 9: "volatile",
         10: "const", 11: "restrict", 12: "func", 13: "func_proto", 14: "var", 15: "datasec", 16: "float",
         17: "decl_tag", 18: "type_tag", 19: "enum64"}
EXTRA = {1: 4, 3: 12, 14: 4, 17: 4}
PER = {4: 12, 5: 12, 6: 8, 13: 8, 15: 12, 19: 12}
# In each record of a kind, which 32-bit words are offsets into the string section: those are
# replaced by the string itself before two files are compared, because the same name can sit
# at another offset. Members of structs and unions, values of enums, parameters of functions.
NAME_WORD = {4: 0, 5: 0, 6: 0, 13: 0, 19: 0}


# How to read this file
#   sections      an ELF file as its named sections (no library: the format is read directly)
#   Btf           the .BTF section decoded into a list of types
#   ext_tables    the three tables of .BTF.ext
#   no_comment    a quoted source line without its comment
#   compare       the five comparisons of the docstring, one "same" or "DIFF" line each
#   self_test     ten copies of one object, each damaged in one place, to show compare can fail
# The layouts are those of the ELF specification and of the kernel's BTF documentation
# (Documentation/bpf/btf.rst: "Type Encoding" for .BTF, ".BTF.ext section" for the tables).
# All numbers in these files are little-endian here: BPF objects are built for the host.

# Offsets in the ELF header of a 64-bit file: e_shoff, where the section header table starts, is
# at byte 0x28; e_shentsize, e_shnum and e_shstrndx (the size of one entry, their number, and
# which of them holds the section names) are three 16-bit fields from byte 0x3A. Byte 4 is the
# class (2: 64-bit), byte 5 the byte order (1: little-endian). A section header begins with
# sh_name (an offset into the name section), sh_type, sh_flags, sh_addr, sh_offset, sh_size.
def sections(data, where=None):
    """The sections of a 64-bit little-endian ELF file as {name: bytes}, in file order. If
    where is a dictionary, it receives the file offset of every section."""
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("not a 64-bit little-endian ELF file")
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    raw = []
    for i in range(shnum):
        name, typ, _flags, _addr, off, size = struct.unpack_from("<IIQQQQ", data, shoff + i * shentsize)
        raw.append((name, typ, off, size))
    strs_off = raw[shstrndx][2]
    out = {}
    for name, typ, off, size in raw:
        text = data[strs_off + name:data.index(b"\0", strs_off + name)].decode()
        # a section of type 8 (SHT_NOBITS) has a size and no bytes in the file
        out[text] = b"" if typ == 8 else data[off:off + size]
        if where is not None:
            where[text] = off
    return out


class Btf:
    """The .BTF section: the types, with every name resolved to its text."""

    # The header: magic 0xEB9F, version, flags, the header's own length, then offset and length of
    # the type section and of the string section, both counted from the end of the header.
    # A type begins with three 32-bit words: the offset of its name, "info", and a size or the
    # id of another type, depending on the kind. In info, bits 24 to 28 are the kind and the
    # low 16 bits a count (members, values, parameters); what follows the three words depends
    # on the kind (EXTRA and PER above).
    # self.types gets one tuple per type: (kind name, the type's name, info, size or type,
    # the records that follow). Types refer to each other by position in this list, so two
    # lists that are equal describe the same types with the same ids.
    def __init__(self, blob):
        magic, _ver, _flags, hlen, toff, tlen, soff, slen = struct.unpack_from("<HBBIIIII", blob, 0)
        if magic != 0xEB9F:
            raise ValueError("not BTF (magic %#x)" % magic)
        self.strs = blob[hlen + soff:hlen + soff + slen]
        self.types = []
        p, end = hlen + toff, hlen + toff + tlen
        while p < end:
            name, info, size_or_type = struct.unpack_from("<III", blob, p)
            kind, vlen = (info >> 24) & 0x1F, info & 0xFFFF
            if kind not in KINDS:
                raise ValueError("unknown BTF kind %d" % kind)
            p += 12
            if kind in PER:
                recs = []
                for i in range(vlen):
                    words = list(struct.unpack_from("<%dI" % (PER[kind] // 4), blob, p + PER[kind] * i))
                    if kind in NAME_WORD:
                        words[NAME_WORD[kind]] = self.s(words[NAME_WORD[kind]])
                    recs.append(tuple(words))
                p += PER[kind] * vlen
            else:
                recs = [blob[p:p + EXTRA.get(kind, 0)]]
                p += EXTRA.get(kind, 0)
            # info is kept whole: besides kind and count it has the flag that tells a bit
            # field layout from a plain one
            self.types.append((KINDS[kind], self.s(name), info, size_or_type, tuple(recs)))

    def s(self, off):
        """The string at an offset of the string section."""
        return self.strs[off:self.strs.index(b"\0", off)].decode("utf-8", "replace")


def ext_tables(blob, btf):
    """The three tables of .BTF.ext. Each is a list of (section name, records); the string
    offsets in the records are resolved through the .BTF string section."""
    magic, _ver, _flags, hlen = struct.unpack_from("<HBBI", blob, 0)
    if magic != 0xEB9F:
        raise ValueError("not BTF.ext (magic %#x)" % magic)
    offs = struct.unpack_from("<IIIIII", blob, 8)           # func_info, line_info, core_relo: offset and length each

    padded = blob + b"\0" * 16          # a record of the function table has two words; four are read

    # One table. It starts with the size of its records (a newer compiler may write longer
    # records than this file knows; only the first words are read and the size is used to
    # step). Then, per section of the object that has programs: the offset of the section's
    # name, the number of records, and the records. decode turns the first four words of a
    # record into the tuple that is compared.
    def table(off, length, decode):
        out = []
        if not length:
            return out
        p, end = hlen + off, hlen + off + length
        rec_size, = struct.unpack_from("<I", blob, p)
        p += 4
        while p < end:
            sec_name, n = struct.unpack_from("<II", blob, p)
            p += 8
            out.append((btf.s(sec_name), [decode(struct.unpack_from("<4I", padded, p + rec_size * i)) for i in range(n)]))
            p += rec_size * n
        return out

    func = table(offs[0], offs[1], lambda w: (w[0], w[1]))                                # instruction, type id
    # A line record: the instruction's offset, the file name, the text of the source line, and
    # one word with the line number in its upper 22 bits and the column in its lower 10.
    line = table(offs[2], offs[3], lambda w: (w[0], btf.s(w[1]), btf.s(w[2]), w[3] >> 10, w[3] & 0x3FF))
    core = table(offs[4], offs[5], lambda w: (w[0], w[1], btf.s(w[2]), w[3]))             # instruction, type id, access path, kind
    return func, line, core


def no_comment(text):
    """A source line without its comments and without the spaces around what is left. The
    line table quotes single lines, so a block comment that began on an earlier line cannot be
    told from code here; such a line is compared as it is."""
    text = re.sub(r"/\*.*?\*/", " ", text)
    text = re.sub(r"//.*$", "", text)
    text = re.sub(r"/\*.*$", "", text)
    return " ".join(text.split())


def compare(data_old, data_new, say=print):
    """Compare two objects given as bytes. Returns the number of parts that differ; say gets
    one line per part and a last line with the verdict."""
    old, new = sections(data_old), sections(data_new)
    bo, bn = Btf(old[".BTF"]), Btf(new[".BTF"])
    fo, lo, co = ext_tables(old[".BTF.ext"], bo)
    fn, ln, cn = ext_tables(new[".BTF.ext"], bn)
    bad = 0

    # One line of the report, and one more in bad when the part differs. The line starts with
    # "same" or "DIFF": self_test and binaries_compare.py look for that word.
    def row(ok, what, detail):
        nonlocal bad
        bad += not ok
        say("%-5s %s: %s" % ("same" if ok else "DIFF", what, detail))

    # 1. Everything that is not type or line information: the instructions, the maps, the
    # license, the symbols, and every relocation section, those of .BTF and .BTF.ext included.
    skip = {".BTF", ".BTF.ext"}
    names = [n for n in old if n not in skip]
    differ = [n for n in names if old[n] != new.get(n)] + [n for n in new if n not in skip and n not in old]
    code = [n for n in names if n == ".text" or "/" in n and not n.startswith(".rel")]
    row(not differ, "sections other than .BTF and .BTF.ext",
        "%d sections, %d bytes, of them %d bytes of instructions in %d sections%s" % (
            len(names), sum(len(old[n]) for n in names), sum(len(old[n]) for n in code), len(code),
            "; different: " + ", ".join(differ) if differ else ""))
    # 2. The types.
    row(bo.types == bn.types, ".BTF types", "%d types%s" % (
        len(bo.types), "" if bo.types == bn.types else "; the first that differs is number %d" % next(
            (i + 1 for i, (a, b) in enumerate(zip(bo.types, bn.types)) if a != b), min(len(bo.types), len(bn.types)) + 1)))
    # 3. Where each function starts.
    row(fo == fn, ".BTF.ext function table", "%d functions in %d sections" % (sum(len(r) for _s, r in fo), len(fo)))
    # 4. The CO-RE relocations: which instruction is patched at load time, for which type and
    # which member of it.
    row(co == cn, ".BTF.ext CO-RE relocations", "%d relocations in %d sections" % (sum(len(r) for _s, r in co), len(co)))
    # 5. The line table, without the numbers. flat_o and flat_n are the records as (section,
    # instruction, file, source text without comment): these have to be equal. moved counts
    # the records whose line or column number is another one, which is what a comment above
    # the line does; text counts those whose quoted line differs before the comment is taken
    # out, which is what a comment added at the end of that very line does.
    flat_o = [(s, i, f, no_comment(t)) for s, recs in lo for i, f, t, _l, _c in recs]
    flat_n = [(s, i, f, no_comment(t)) for s, recs in ln for i, f, t, _l, _c in recs]
    moved = sum(1 for (_s, ro), (_t, rn) in zip(lo, ln) for a, b in zip(ro, rn) if a[3:] != b[3:])
    text = sum(1 for (_s, ro), (_t, rn) in zip(lo, ln) for a, b in zip(ro, rn) if a[2] != b[2])
    row(flat_o == flat_n, ".BTF.ext line table, numbers aside",
        "%d records; the same instruction, file and code text in each; %d have another line or column number, %d quote a line whose comment changed" % (
            len(flat_o), moved, text))
    say("%s" % ("the two objects differ in line numbers only" if not bad and moved else
                "the two objects are the same in everything compared" if not bad else "%d part(s) differ" % bad))
    return bad


def self_test(data):
    """The comparison has to be able to fail. Each case changes one thing in a copy of the
    object and names the part that has to notice; the unchanged copy has to pass."""
    where = {}
    sec = sections(data, where)

    def at(name, rel):
        """The file offset of a byte of a section."""
        return where[name] + rel

    # A copy of the object with the bits of mask turned over in the byte at file offset off.
    def flipped(off, mask=0x01):
        d = bytearray(data)
        d[off] ^= mask
        return bytes(d)

    # Where things are, read from the two headers as compare reads them: the type and string
    # sections of .BTF, and the three tables of .BTF.ext. name is the first section that holds
    # a program (the sensor's programs are in sections named tp_btf/...).
    # The cases are (what is changed, the changed object, the part that has to report it).
    # None as the part: any part may report it (a changed name shows wherever the name is
    # used). "numbers only": compare has to accept the change and say so in its last line,
    # which is the one case where a difference is the expected outcome.
    # Masks: 0x08 changes an instruction offset by 8, one instruction; 0x20 turns a letter
    # into the other case; byte 14 of a line record lies in its last word above the 10 bits
    # of the column, so the bit turned over there belongs to the line number.
    btf = sec[".BTF"]
    hlen, toff, _tlen, soff, _slen = struct.unpack_from("<IIIII", btf, 4)
    ext = sec[".BTF.ext"]
    ehlen, = struct.unpack_from("<I", ext, 4)
    f_off, _f_len, l_off, _l_len, c_off, _c_len = struct.unpack_from("<IIIIII", ext, 8)
    name = next(n for n in sec if n.startswith("tp_btf/"))
    # the first record of each table: 4 bytes of record size, 8 bytes of section header
    first = lambda off: at(".BTF.ext", ehlen + off + 12)
    cases = [
        ("the unchanged object", data, None),
        ("one bit of an instruction", flipped(at(name, 4)), "sections other than"),
        ("one bit of a map definition", flipped(at(".maps", 0)), "sections other than"),
        ("the size of the first type", flipped(at(".BTF", hlen + toff + 8)), ".BTF types"),
        ("a letter of a type's or member's name", flipped(at(".BTF", hlen + soff + 1), 0x20), None),
        ("the function a table entry belongs to", flipped(first(f_off) + 4), "function table"),
        ("the instruction a relocation patches", flipped(first(c_off), 0x08), "CO-RE relocations"),
        ("the kind of a relocation", flipped(first(c_off) + 12), "CO-RE relocations"),
        ("the instruction a source line is recorded for", flipped(first(l_off), 0x08), "line table"),
        ("only the line number of a record", flipped(first(l_off) + 14), "numbers only"),
    ]
    failed = 0
    for what, changed, want in cases:
        lines = []
        try:
            n = compare(data, changed, lines.append)
        except (ValueError, KeyError, struct.error, IndexError) as e:
            n, lines = 1, ["DIFF unreadable: %s" % e]
        diffs = [x for x in lines if x.startswith("DIFF")]
        if want is None:
            ok = n == 0 if what == "the unchanged object" else n >= 1        # a changed name has to show somewhere
        elif want == "numbers only":
            ok = n == 0 and lines[-1].endswith("line numbers only")
        else:
            ok = n >= 1 and any(want in x for x in diffs)
        failed += not ok
        print("%s  %s: %s" % ("PASS" if ok else "FAIL", what, "accepted" if n == 0 else "; ".join(x.split(":")[0][6:] for x in diffs)))
    print("self-test: %d of %d checks passed" % (len(cases) - failed, len(cases)))
    return 1 if failed else 0


# Two forms: "--self-test OBJECT", or two objects to compare. Anything else prints the usage.
# A file that cannot be read or is not what it should be (not ELF, no BTF, a table cut short)
# ends with status 2 and one line saying why, never with a traceback: this runs in build checks.
def main(argv):
    try:
        if len(argv) == 2 and argv[0] == "--self-test":
            return self_test(open(argv[1], "rb").read())
        if len(argv) != 2:
            print(__doc__)
            return 2
        return 1 if compare(open(argv[0], "rb").read(), open(argv[1], "rb").read()) else 0
    except (OSError, ValueError, KeyError, struct.error, IndexError) as e:
        print("cannot read: %s" % e)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
