#!/usr/bin/env python3
"""binaries_compare.py OLD_KIT NEW_KIT: what did a rebuild change in the three files of sensor/bin?

For a release that changed comments only, the answer has to be "the line numbers, and nothing
that runs". A comment moves the lines below it, and three places in the binaries record source
lines: the line table in the BTF of the kernel programs, the line tables of the Go binary, and
the start lines the Go binary keeps for inlined functions. This tool shows that the difference
between two builds is confined to those places, and that the numbers there changed in step with
the sources:

  yelloweye.bpf.o   through bpfobj_compare.py: instructions, maps, types, function table and
                   CO-RE relocations identical; the line table the same but for its numbers
  ye-kern          identical to the old one, byte for byte, outside the kernel programs it
                   carries and the linker's build id
  yelloweyed        the machine code (.text) identical; every other section identical except
                   the line tables (.gopclntab), the two build ids, and single words of two
                   data sections. Those three are then taken apart:
                     .gopclntab   decoded table by table, twice (by Go's debug/gosym and by this
                                  file): function names, files, stack-pointer tables, stack-map
                                  and inlining indexes and the references to function data
                                  identical; for every address the same source file, and the
                                  new line is the line the old one became in the new sources
                     .rodata      every word that differs is the start line of an entry of an
                                  inline tree, and it moved as the sources say
                     .noptrdata   every word that differs is a field of the runtime's module
                                  description that says where a part of .gopclntab lies

The daemon's checks need the Go toolchain (the helper below reads the line tables with
debug/gosym and pairs the lines of the old and the new sources token by token with
go/scanner). The decoding done by this file itself follows the layout of Go 1.24; a binary of
a Go version that lays these tables out differently is reported as not comparable, not passed.
Both kits have to be built with the same toolchain: a difference that comes from another
compiler is reported as a difference.

Exit status 0 if nothing but line information differs, 1 if anything else does, 2 if a file
cannot be read or the Go toolchain is missing.

  python3 -I binaries_compare.py /path/to/kit-v7 /path/to/kit-v8
  python3 -I binaries_compare.py --self-test /path/to/kit-v7 /path/to/kit-v8
                                 the comparison has to be able to fail: the old daemon against
                                 copies of the new one that were damaged in one place each
"""
import bisect
import collections
import os
import shutil
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True      # importing the neighbour below must not leave a cache directory in the kit
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bpfobj_compare

# How to read this file
#   GO_HELPER       a Go program, written out and built at run time, that reads what Go's own
#                   packages read: the line tables of a Go binary and the tokens of Go files
#   elf_sections    an ELF file as its sections, with the file offset and the address of each
#   check_kern      the loader: put the old kernel programs back and expect the old file
#   Pclntab, gofunc_base, inline_start_lines, moduledata_start
#                   this file's own reading of the three places where a Go binary describes
#                   itself; the long comment in front of them says what is where
#   daemon_report   the daemon: eight checks, from "is the machine code the same" down to
#                   single words of data
#   self_test       twelve cases: the undamaged daemon, and copies damaged in one place each
#   main            the three binaries in turn; one line per check, "ok" or "DIFF"
# The kernel programs are compared by the neighbour bpfobj_compare.py.

# The module path of the daemon (sensor/daemon/go.mod). With -trimpath the line tables name
# the daemon's own files with this prefix, and the standard library's by their import path.
MODULE = "yelloweye.local/sensor/"

# The helper has two jobs, both about lines.
# "dump" prints, for every function of a Go binary, its name, where it starts in .text and how
# long it is (an F line), and then one L line whenever the source file or line changes while
# walking the function's addresses one byte at a time: so the output says, for every address of
# the program, which file and line it came from. It reads the .gopclntab section, the table the
# Go runtime itself uses for stack traces, with the standard package debug/gosym. That table is
# there even in a binary built with -s -w, which the kit's is.
# "map" pairs two versions of each Go file token by token (go/scanner, comments skipped) and
# prints, for every line of the old file that holds a token, the line of the new file that
# holds the same token (an M line). If the two files do not have the same tokens it prints an
# X line instead: then more than comments changed, and there is no pairing to speak of.
# With both, check_daemon can ask of every address: is the line the new binary names the one
# that the old binary's line became?
GO_HELPER = r'''
// pclines: two small jobs for binaries_compare.py.
//
//	pclines dump BINARY          every function of a Go binary with the source file and line of
//	                             every address in it, one line per change of file or line
//	pclines map OLD_DIR NEW_DIR  for every .go file of OLD_DIR: which line of the file in NEW_DIR
//	                             each of its lines became, found by pairing the tokens of the
//	                             two files one by one (comments are not tokens)
package main

import (
	"bufio"
	"debug/elf"
	"debug/gosym"
	"fmt"
	"go/scanner"
	"go/token"
	"os"
	"path/filepath"
)

type tok struct {
	line int
	tok  token.Token
	lit  string
}

// tokens returns the tokens of a Go file with the line each one starts on.
func tokens(path string) ([]tok, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	fset := token.NewFileSet()
	file := fset.AddFile(path, fset.Base(), len(src))
	var s scanner.Scanner
	s.Init(file, src, nil, 0) // mode 0: comments are skipped
	var out []tok
	for {
		pos, t, lit := s.Scan()
		if t == token.EOF {
			return out, nil
		}
		out = append(out, tok{fset.Position(pos).Line, t, lit})
	}
}

func main() {
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	if len(os.Args) == 3 && os.Args[1] == "dump" {
		f, err := elf.Open(os.Args[2])
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		text, pcln := f.Section(".text"), f.Section(".gopclntab")
		if text == nil || pcln == nil {
			fmt.Fprintln(os.Stderr, "no .text or no .gopclntab: not a Go binary")
			os.Exit(2)
		}
		data, err := pcln.Data()
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		tab, err := gosym.NewTable(nil, gosym.NewLineTable(data, text.Addr))
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		for i := range tab.Funcs {
			fn := &tab.Funcs[i]
			fmt.Fprintf(w, "F\t%s\t%x\t%x\n", fn.Name, fn.Entry-text.Addr, fn.End-fn.Entry)
			lastFile, lastLine := "", -1
			for pc := fn.Entry; pc < fn.End; pc++ {
				file, line, _ := tab.PCToLine(pc)
				if file != lastFile || line != lastLine {
					fmt.Fprintf(w, "L\t%x\t%s\t%d\n", pc-fn.Entry, file, line)
					lastFile, lastLine = file, line
				}
			}
		}
		return
	}
	if len(os.Args) == 4 && os.Args[1] == "map" {
		files, _ := filepath.Glob(filepath.Join(os.Args[2], "*.go"))
		for _, old := range files {
			base := filepath.Base(old)
			a, err1 := tokens(old)
			b, err2 := tokens(filepath.Join(os.Args[3], base))
			if err1 != nil || err2 != nil || len(a) != len(b) {
				fmt.Fprintf(w, "X\t%s\tthe two files do not have the same tokens\n", base)
				continue
			}
			done := map[int]bool{}
			for i := range a {
				if a[i].tok != b[i].tok || a[i].lit != b[i].lit {
					fmt.Fprintf(w, "X\t%s\ttoken %d differs\n", base, i)
					break
				}
				if !done[a[i].line] {
					done[a[i].line] = true
					fmt.Fprintf(w, "M\t%s\t%d\t%d\n", base, a[i].line, b[i].line)
				}
			}
		}
		return
	}
	fmt.Fprintln(os.Stderr, "usage: pclines dump BINARY | pclines map OLD_DIR NEW_DIR")
	os.Exit(2)
}
'''


# The same reading of the ELF section table as in bpfobj_compare.py (the header offsets are
# explained there), with two things kept next to the bytes of a section: its offset in the file,
# so that a report can name the place of a difference for a hex viewer, and the address it is
# loaded at, because the Go runtime's tables refer to each other by address.
def elf_sections(data):
    """{name: (file offset, bytes, address)} of a 64-bit little-endian ELF file, in file order."""
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("not a 64-bit little-endian ELF file")
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    raw = [struct.unpack_from("<IIQQQQ", data, shoff + i * shentsize) for i in range(shnum)]
    strs = raw[shstrndx][4]
    out = {}
    for name, typ, _flags, addr, off, size in raw:
        # type 8 (SHT_NOBITS, such as .bss) has a size and no bytes in the file
        out[data[strs + name:data.index(b"\0", strs + name)].decode()] = (off, b"" if typ == 8 else data[off:off + size], addr)
    return out


def differing(a, b):
    """The sections whose bytes differ, and the sections only one of the two files has."""
    return [n for n in a if n in b and a[n][1] != b[n][1]], sorted(set(a) ^ set(b))


def check_kern(old_kit, new_kit, row):
    """ye-kern carries the kernel programs as an array of bytes (kern/yelloweye_bpf.h). With the
    old programs put back in their place and the linker's build id set aside, the new loader
    has to be the old loader byte for byte."""
    old, new = (open(os.path.join(k, "sensor/bin/ye-kern"), "rb").read() for k in (old_kit, new_kit))
    obj_old, obj_new = (open(os.path.join(k, "sensor/bin/yelloweye.bpf.o"), "rb").read() for k in (old_kit, new_kit))
    # First: each loader has to contain the object of its own kit, every byte of it. That also
    # shows that sensor/bin/yelloweye.bpf.o is the object the loader was built with.
    # Then: the old object is put where the new one is. That fits exactly when the two have the
    # same length, which they have as long as no source line that the line table quotes got a
    # comment at its end: a comment on a line of its own changes numbers in the table, not its
    # size. With another length the rest of the file shifts, and this check then reports a
    # difference that has to be judged by hand. The loader is built without debug information
    # (no -g in build.sh), so it has no line tables of its own, and after the swap the only
    # thing left that can differ is the build id, a 20-byte hash the linker computes over the
    # whole file.
    at_old, at_new = old.find(obj_old), new.find(obj_new)
    row(at_old >= 0 and at_new >= 0, "ye-kern carries the kernel programs of its own kit, whole",
        "found at byte %d of the old loader and at byte %d of the new one, %d and %d bytes" % (at_old, at_new, len(obj_old), len(obj_new)))
    if at_old < 0 or at_new < 0:
        return
    swapped = new[:at_new] + obj_old + new[at_new + len(obj_new):]
    so, sn = elf_sections(old), elf_sections(swapped)
    diff, lone = differing(so, sn)
    left = [n for n in diff if n != ".note.gnu.build-id"]
    count = sum(1 for x, y in zip(old, swapped) if x != y) if len(old) == len(swapped) else -1
    row(not left and not lone and len(old) == len(swapped) and 0 <= count <= 20,
        "ye-kern, the kernel programs inside it aside: the same file",
        "%d bytes; %d of %d sections identical; bytes that differ: %d%s" % (
            len(new), len(so) - len(diff), len(so), count,
            ", all of them in the linker's build id" if not left and not lone else "; in " + ", ".join(left + lone)))


# ---- the Go binary's own tables, decoded here ---------------------------------------------------
# A Go binary describes itself to its runtime in three places, and all three are needed to say
# what a difference in them means. The layouts are those of Go 1.24, read from its sources:
#
# .gopclntab (runtime/symtab.go, "type pcHeader struct"; runtime/runtime2.go, "type _func struct")
#   A header: the magic number 0xFFFFFFF1 (the format since Go 1.20), two bytes of padding, the
#   smallest instruction size ("quantum": 1 on x86), the pointer size, and then eight words:
#   the number of functions and of files, the address of the code, and the offsets of five
#   tables inside this section, which follow one another: function names, compile units,
#   file names, "pctab" and the function table.
#   The function table starts with one pair (offset of the code, offset of the record) per
#   function. A function's record is 44 bytes, FUNC_FIXED: the code offset again, the name, the
#   size of its arguments, the place of its deferreturn call, three offsets into pctab (the
#   stack-pointer table "pcsp", the file table "pcfile", the line table "pcln"), the number of
#   further pctab tables ("pcdata"), its compile unit, its start line, two bytes that classify
#   it, a padding byte and the number of its "funcdata" references. Behind the record come
#   the pcdata offsets and then the funcdata offsets, 32 bits each.
#   A pctab table says for every address of a function one number: how far the stack pointer
#   is from the frame's top, which file, which line, which stack map, which entry of the inline
#   tree. It is a list of (change of the number, number of bytes it holds for), both as
#   variable-length integers, the first with its sign in the lowest bit; the number starts
#   at -1 and the list ends with a zero change (runtime/symtab.go, "func step").
#
# .rodata, the inline trees (runtime/symtabinl.go, "type inlinedCall struct")
#   Funcdata reference 3 of a function points to its inline tree: one 16-byte entry per call
#   that the compiler replaced by the callee's body, with the callee's kind, its name, the
#   address of the call in the parent and, in the last four bytes, the line the callee starts
#   on. pcdata table 2 says for every address which entry it belongs to (-1: none), so the
#   highest number in that table is the last entry of the tree. A funcdata offset counts from
#   the address the runtime calls gofunc; 0xFFFFFFFF means "none".
#
# .noptrdata, runtime.firstmoduledata (runtime/symtab.go, "type moduledata struct")
#   The runtime's map of the program. It begins with the address of .gopclntab, which is how it
#   is found here, then six slices (address, length, capacity) for the tables above, then
#   single addresses. MODULEDATA names its first 41 words; the last of them is gofunc.
#
# Only what a comparison needs is decoded. Nothing here is used to run anything.
PCLN_MAGIC = 0xFFFFFFF1
FUNC_FIXED = 44
FUNC_STARTLINE = 36                 # where the start line stands in a function's record
PCDATA_INLTREE, FUNCDATA_INLTREE = 2, 3
NO_FUNCDATA = 0xFFFFFFFF
INL_SIZE, INL_PARENTPC, INL_STARTLINE = 16, 8, 12
LINE_TABLE_SLICES = ("funcnametab", "cutab", "filetab", "pctab", "pclntable", "ftab")
MODULEDATA = (["pcHeader"] + [s + part for s in LINE_TABLE_SLICES for part in (".ptr", ".len", ".cap")] +
              ["findfunctab", "minpc", "maxpc", "text", "etext", "noptrdata", "enoptrdata", "data", "edata", "bss", "ebss",
               "noptrbss", "enoptrbss", "covctrs", "ecovctrs", "end", "gcdata", "gcbss", "types", "etypes", "rodata", "gofunc"])
# The fields that may differ when the line tables changed size: the six slices. Their lengths
# follow the tables, and their addresses follow the lengths of the tables in front of them.
LINE_TABLE_FIELDS = {s + part for s in LINE_TABLE_SLICES for part in (".ptr", ".len", ".cap")}

# What is kept of one function. at holds the places of some of its bytes inside the section,
# for the self-test, which damages them.
Func = collections.namedtuple("Func", "entry name args deferreturn cu start funcid flag pcsp pcfile pcln pcdata funcdata at")


def varint(b, p):
    """The unsigned number that starts at b[p], seven bits to a byte with the lowest bits first
    and the top bit of a byte saying "more follows", and the position behind it."""
    v = shift = 0
    while True:
        c = b[p]
        p += 1
        v |= (c & 0x7F) << shift
        if not c & 0x80:
            return v, p
        shift += 7


class Pclntab:
    """The .gopclntab section of a Go binary: its header, its tables and every function."""

    # blob: the bytes of the section. Raises ValueError for a table of another Go version or of
    # a 32-bit binary, and struct.error or IndexError for one that is cut short; the callers
    # report all three as "cannot be read".
    def __init__(self, blob):
        magic, _pad1, _pad2, self.quantum, ptr = struct.unpack_from("<IBBBB", blob, 0)
        if magic != PCLN_MAGIC or ptr != 8:
            raise ValueError("a .gopclntab this file cannot read (magic %#x, pointer size %d); it knows the layout of Go 1.24 on 64 bits" % (
                magic, ptr))
        self.nfunc, self.nfiles, self.text, names, cus, files, pctab, functab = struct.unpack_from("<8Q", blob, 8)
        self.where = {"pctab": pctab, "functab": functab}           # offsets inside the section
        self.names, self.cutab, self.filetab = blob[names:cus], blob[cus:files], blob[files:pctab]
        self.pctab, self.functab = blob[pctab:functab], blob[functab:]
        self.funcs = [self.func(i) for i in range(self.nfunc)]

    # The i-th function. The pair in the function table and the record have to agree on the
    # code offset; a record that does not is a sign that the layout is not the one assumed.
    def func(self, i):
        entry, rec = struct.unpack_from("<II", self.functab, 8 * i)
        (entry2, name, args, deferreturn, pcsp, pcfile, pcln, npcdata, cu, start, funcid, flag, _pad,
         nfuncdata) = struct.unpack_from("<IiiIIIIIIiBBBB", self.functab, rec)
        if entry2 != entry:
            raise ValueError("function %d: its record does not start where the function table says" % i)
        pcdata = struct.unpack_from("<%dI" % npcdata, self.functab, rec + FUNC_FIXED)
        funcdata = struct.unpack_from("<%dI" % nfuncdata, self.functab, rec + FUNC_FIXED + 4 * npcdata)
        return Func(entry, self.text_at(self.names, name), args, deferreturn, cu, start, funcid, flag,
                    self.table(pcsp), self.table(pcfile), self.table(pcln), tuple(self.table(o) for o in pcdata), funcdata,
                    {"record": rec, "pcsp": pcsp, "pcln": pcln, "funcdata": rec + FUNC_FIXED + 4 * npcdata})

    @staticmethod
    def text_at(b, off):
        """The text that starts at an offset of a table of names and ends with a zero byte."""
        return b[off:b.index(b"\0", off)].decode("utf-8", "replace")

    # One pctab table as ((end, number), ...): the number holds from the end of the run before
    # (or from the function's first byte) up to, not including, end. Offsets count from the
    # function's start. Offset 0 means "no table".
    def table(self, off):
        if off == 0:
            return ()
        p, pc, val, first, out = off, 0, -1, True, []
        while True:
            change, q = varint(self.pctab, p)
            if change == 0 and not first:
                return tuple(out)
            val += (change >> 1) ^ -(change & 1)                    # the sign is in the lowest bit
            length, p = varint(self.pctab, q)
            pc += length * self.quantum
            out.append((pc, val))
            first = False

    # The name of a file from its number in a function's file table: the number counts inside
    # the function's compile unit, the compile-unit table turns it into an offset of the name.
    def file_name(self, f, number):
        off, = struct.unpack_from("<I", self.cutab, 4 * (f.cu + number))
        return self.text_at(self.filetab, off)


def lookup(table):
    """For a decoded pctab table, a function that gives the number at an address."""
    ends = [end for end, _ in table]
    return lambda pc: table[bisect.bisect_right(ends, pc)][1]


# The start of runtime.firstmoduledata inside .noptrdata, as a byte offset, or None: the one
# word of the section (at a multiple of 8) that holds the address of .gopclntab.
def moduledata_start(sec):
    blob, pcln = sec[".noptrdata"][1], sec[".gopclntab"][2]
    starts = [i for i in range(0, len(blob) - 7, 8) if struct.unpack_from("<Q", blob, i)[0] == pcln]
    return starts[0] if len(starts) == 1 else None


# Where the address gofunc points, as an offset inside .rodata. It is read from the module
# description; funcdata offsets count from it.
def gofunc_base(sec):
    start = moduledata_start(sec)
    if start is None:
        raise ValueError("the runtime's module description was not found in .noptrdata")
    gofunc = struct.unpack_from("<Q", sec[".noptrdata"][1], start + 8 * MODULEDATA.index("gofunc"))[0]
    base = gofunc - sec[".rodata"][2]
    if not 0 <= base < len(sec[".rodata"][1]):
        raise ValueError("gofunc does not point into .rodata: not the layout this file knows")
    return base


# Whether a function has an inline tree, and how many entries it has: as many as the highest
# number of the function's inlining table says, plus one, since the entries count from 0.
def inline_entries(f):
    if len(f.funcdata) <= FUNCDATA_INLTREE or f.funcdata[FUNCDATA_INLTREE] == NO_FUNCDATA or len(f.pcdata) <= PCDATA_INLTREE:
        return 0
    return max((v for _end, v in f.pcdata[PCDATA_INLTREE]), default=-1) + 1


# The places in .rodata, as offsets inside the section, where the start line of an entry of an
# inline tree stands: {offset: name of a function the tree belongs to}. Functions with the
# same inlined calls can share one tree; the name is for the report only.
def inline_start_lines(sec, tab):
    base = gofunc_base(sec)
    out = {}
    for f in tab.funcs:
        for i in range(inline_entries(f)):
            out[base + f.funcdata[FUNCDATA_INLTREE] + INL_SIZE * i + INL_STARTLINE] = f.name
    return out


# Build the Go helper in directory tmp, with a build cache of its own inside it, so that nothing
# is left behind and the user's cache is not touched. GO111MODULE=off: one file, standard
# library only, no module. Returns the path of the program, or raises RuntimeError with the
# compiler's words.
def build_helper(tmp):
    go = shutil.which("go")
    if not go:
        raise RuntimeError("the Go toolchain is not installed")
    with open(os.path.join(tmp, "pclines.go"), "w") as fh:
        fh.write(GO_HELPER)
    env = dict(os.environ, GOFLAGS="-mod=mod", GOTOOLCHAIN="local", GO111MODULE="off", GOCACHE=os.path.join(tmp, "cache"))
    helper = os.path.join(tmp, "pclines")
    r = subprocess.run([go, "build", "-o", helper, os.path.join(tmp, "pclines.go")], capture_output=True, text=True, env=env, check=False)
    if r.returncode:
        raise RuntimeError("the helper does not build: " + r.stderr.strip()[:200])
    return helper


# The daemon. A Go binary records source lines in more places than a C binary does, so "the same
# except for line numbers" takes eight checks, each narrower than the one before:
#   1. .text, the machine code, is byte-identical. This alone says the two programs execute the
#      same instructions.
#   2. Of all sections only those in "allowed" differ. Any other section that differs fails.
#   3. The sources of the two kits have the same tokens (the helper's "map"), which also gives
#      the table "old line -> new line" for every line that holds code.
#   4. .gopclntab as Go's own package reads it (the helper's "dump"): the same functions at the
#      same addresses with the same lengths; for every address the same file; and where the
#      line differs, the file is one of the daemon's own and the new line is the one the table
#      of step 3 gives.
#   5. .gopclntab as this file reads it, everything that is not a line number: the header, the
#      tables of names and files, and per function the record's fields, the stack-pointer
#      table, the file table, the pcdata tables and the funcdata references. These are what
#      the runtime unwinds stacks and finds pointers with, so they have to be identical.
#   6. The same decoding for the line of every address, as a second opinion on step 4 from an
#      independent reader, and the start line of every function, which step 4 does not see.
#   7. .rodata, word by word: a word that differs has to be the start line of an inline-tree
#      entry and has to have moved as the sources say.
#   8. .noptrdata, word by word: a word that differs has to be one of the fields of the module
#      description that locate the parts of .gopclntab.
# old and new are the two binaries as bytes, old_src and new_src the two source directories,
# helper the built Go helper, tmp a directory for the two files the helper is given, and row
# the function that takes one line of the report.
def daemon_report(old, new, old_src, new_src, helper, tmp, row):
    so, sn = elf_sections(old), elf_sections(new)
    diff, lone = differing(so, sn)
    row(so[".text"][1] == sn[".text"][1], "yelloweyed, the machine code (.text)", "%d bytes, identical" % len(so[".text"][1])
        if so[".text"][1] == sn[".text"][1] else "DIFFERS")
    # What may differ: the line tables' home, the two build ids, and two sections in which
    # single words hold a line number or the place of a line table (steps 7 and 8).
    allowed = {".gopclntab", ".note.gnu.build-id", ".note.go.buildid", ".rodata", ".noptrdata"}
    row(not lone and set(diff) <= allowed, "yelloweyed, the sections that differ at all",
        "%s of %d; all others identical" % (", ".join(diff) or "none", len(so)))

    # The helper's output as lines. A helper that fails raises CalledProcessError.
    def run(*args):
        return subprocess.run([helper, *args], capture_output=True, text=True, check=True).stdout.splitlines()

    # Step 3. lmap: file name -> {line of the old file: line of the new one}.
    lmap, broken = collections.defaultdict(dict), []
    for line in run("map", old_src, new_src):
        f = line.split("\t")
        if f[0] == "M":
            lmap[f[1]][int(f[2])] = int(f[3])
        else:
            broken.append(f[1] + ": " + f[2])
    row(not broken, "the daemon's sources, old and new, token by token",
        "%d files, %d lines that hold code, each paired with the line it became%s" % (
            len(lmap), sum(len(v) for v in lmap.values()), "; NOT THE SAME TOKENS: " + "; ".join(broken[:3]) if broken else ""))

    # The line a line of one of the daemon's files became, or None: for a file that is not the
    # daemon's (it did not change, so its lines have to be equal) and for a line without code.
    def became(file, line):
        return lmap.get(file[len(MODULE):], {}).get(line) if file.startswith(MODULE) else None

    # Step 4. a and b are the two dumps. They are walked in step: the same number of lines, and
    # each pair either equal or two L lines for the same address and the same file whose line
    # numbers differ. Such a pair is accepted only if the new number is what the pairing of
    # the sources says. moved counts the accepted pairs, bad collects everything else.
    dumps = []
    for name, data in (("old", old), ("new", new)):
        path = os.path.join(tmp, "yelloweyed." + name)
        with open(path, "wb") as fh:
            fh.write(data)
        try:
            dumps.append(run("dump", path))
        except subprocess.CalledProcessError as e:
            dumps.append(None)
            row(False, "yelloweyed, the line of every address (debug/gosym)",
                "the %s binary's line table cannot be read: %s" % (name, e.stderr.strip()[:120]))
    if None not in dumps:
        a, b = dumps
        funcs = sum(1 for x in a if x.startswith("F"))
        bad, moved = [], 0
        if len(a) != len(b):
            bad.append("the two line tables do not have the same number of entries (%d and %d)" % (len(a), len(b)))
        for x, y in zip(a, b):
            if x == y:
                continue
            fx, fy = x.split("\t"), y.split("\t")
            # A function record, or a line record for another address or another file, must not differ at all.
            if fx[0] != "L" or fy[0] != "L" or fx[1:3] != fy[1:3]:
                bad.append("%s / %s" % (x, y))
                continue
            want = became(fx[2], int(fx[3]))
            if want != int(fy[3]):
                bad.append("%s line %s is now line %s, the sources say %s" % (fx[2], fx[3], fy[3], want))
            moved += 1
        own = sum(1 for x in a if x.startswith("L") and x.split("\t")[2].startswith(MODULE))
        row(not bad, "yelloweyed, the line of every address (debug/gosym)",
            "%d functions, %d entries in the line table (%d of them in the daemon's own files); the same file for every address; "
            "%d entries have another line, each the line its old line became in the new sources%s" % (
                funcs, len(a) - funcs, own, moved, "; UNEXPLAINED: " + " | ".join(bad[:3]) if bad else ""))

    # Steps 5 and 6: the section decoded by this file.
    try:
        po, pn = Pclntab(so[".gopclntab"][1]), Pclntab(sn[".gopclntab"][1])
        trees = inline_start_lines(so, po)
        if inline_start_lines(sn, pn) != trees:
            raise ValueError("the inline trees of the two binaries are not at the same places")
    except (ValueError, struct.error, IndexError) as e:
        row(False, "yelloweyed, .gopclntab decoded", "cannot be read: %s" % e)
        return
    bad = []
    if (po.quantum, po.nfunc, po.nfiles, po.text) != (pn.quantum, pn.nfunc, pn.nfiles, pn.text):
        bad.append("the headers differ")
    bad += ["the table of %s differs" % what for what, x, y in (("function names", po.names, pn.names), ("compile units", po.cutab, pn.cutab),
                                                               ("file names", po.filetab, pn.filetab)) if x != y]
    fixed = lambda f: (f.entry, f.name, f.args, f.deferreturn, f.cu, f.funcid, f.flag, f.pcsp, f.pcfile, f.pcdata, f.funcdata)
    bad += ["%s: %s" % (f.name, ", ".join(n for n, x, y in zip(("address", "name", "argument size", "deferreturn", "compile unit", "kind", "flags",
                                                                "stack-pointer table", "file table", "a pcdata table", "funcdata references"),
                                                               fixed(f), fixed(g)) if x != y))
            for f, g in zip(po.funcs, pn.funcs) if fixed(f) != fixed(g)]
    row(not bad, "yelloweyed, .gopclntab decoded: all but the line numbers",
        "%d functions, %d files; the tables of function names, compile units and file names are byte-identical; every function has the same address, "
        "name, argument size, kind and flags, the same stack-pointer and file tables, the same %d pcdata tables (unsafe points, stack maps, "
        "inlining, live arguments) and the same %d funcdata references%s" % (
            po.nfunc, po.nfiles, sum(len(f.pcdata) for f in po.funcs), sum(len(f.funcdata) for f in po.funcs),
            "; DIFFERENT: " + " | ".join(bad[:3]) if bad else ""))

    # Step 6. For each function the addresses at which a file or a line changes, in either
    # binary, cut it into stretches; inside a stretch all four tables are constant, so one
    # look at its first byte answers for every byte of it. The cuts of the two binaries need
    # not be the same: where two neighbouring stretches of different files happen to have the
    # same line number in one build, the line table of that build has one run where the other
    # has two.
    bad, stretches, lines_moved, starts_moved = [], 0, 0, 0
    for f, g in zip(po.funcs, pn.funcs):
        if f.start != g.start:
            files = {po.file_name(f, v) for _end, v in f.pcfile}
            if g.start in {became(x, f.start) for x in files}:
                starts_moved += 1
            else:
                bad.append("%s starts on line %d, now %d, and no file of the function has that pair" % (f.name, f.start, g.start))
        tables = (f.pcfile, f.pcln, g.pcfile, g.pcln)
        if not all(tables):
            if any(tables):
                bad.append("%s has a file or line table in one binary only" % f.name)
            continue
        if len({t[-1][0] for t in tables}) != 1:
            bad.append("%s: its tables do not end at the same address" % f.name)
            continue
        file_o, line_o, file_n, line_n = (lookup(t) for t in tables)
        lo, any_moved = 0, False
        for hi in sorted({end for t in tables for end, _ in t}):
            stretches += 1
            name_o, name_n, was, now = po.file_name(f, file_o(lo)), pn.file_name(g, file_n(lo)), line_o(lo), line_n(lo)
            if name_o != name_n:
                bad.append("%s+%d: %s, now %s" % (f.name, lo, name_o, name_n))
            elif was != now:
                any_moved = True
                if became(name_o, was) != now:
                    bad.append("%s+%d: %s line %d is now line %d, the sources say %s" % (f.name, lo, name_o, was, now, became(name_o, was)))
            lo = hi
        lines_moved += any_moved
    row(not bad, "yelloweyed, .gopclntab decoded: the line of every address, the start line of every function",
        "%d stretches of code with one file and one line each; the same file for every one; %d functions have other line numbers and %d another "
        "start line, each number the one its old line became in the new sources%s" % (
            stretches, lines_moved, starts_moved, "; UNEXPLAINED: " + " | ".join(bad[:3]) if bad else ""))

    # Step 7. .rodata in 32-bit words at multiples of 4 (the entries of an inline tree are made
    # of 32-bit fields and stand at such offsets). A word that differs has to be at a place
    # where an inline-tree entry keeps its start line, and its two values have to be an (old
    # line, new line) pair of the daemon's sources. The entry does not say which file the
    # inlined function is in, so the pair may come from any of the daemon's files; the place
    # is what makes the check narrow. The bytes behind the last whole word are compared too.
    pairs = {(o, n) for m in lmap.values() for o, n in m.items()}
    off_o, ro, _ = so[".rodata"]
    rn = sn[".rodata"][1]
    words, odd = 0, []
    if len(ro) == len(rn):
        for i in range(0, len(ro) - 3, 4):
            if ro[i:i + 4] != rn[i:i + 4]:
                words += 1
                p = (struct.unpack_from("<I", ro, i)[0], struct.unpack_from("<I", rn, i)[0])
                if i not in trees:
                    odd.append("%d -> %d at byte %d of the file, which is not the start line of an inline-tree entry" % (p[0], p[1], off_o + i))
                elif p not in pairs:
                    odd.append("%d -> %d at byte %d of the file (inlined into %s): not a pair of lines of the sources" % (
                        p[0], p[1], off_o + i, trees[i]))
        if ro[len(ro) - len(ro) % 4:] != rn[len(rn) - len(rn) % 4:]:
            odd.append("the last bytes of the section")
    row(len(ro) == len(rn) and not odd, "yelloweyed, the read-only data (.rodata)",
        "%d bytes; %d words differ, each the start line of one of the %d entries of the inline trees, old and new a pair of lines of the "
        "daemon's sources%s" % (len(ro), words, len(trees), "; UNEXPLAINED: " + "; ".join(odd[:4]) if odd else ""))

    # Step 8. .noptrdata in 64-bit words. A word that differs has to be one of the fields of the
    # module description that say where a part of .gopclntab lies and how long it is. Any other
    # word, a field of the description included (the address of the code, of the data), fails.
    off_o, no, _ = so[".noptrdata"]
    nn = sn[".noptrdata"][1]
    grow = len(sn[".gopclntab"][1]) - len(so[".gopclntab"][1])
    start = moduledata_start(so)
    named, odd = [], []
    if len(no) == len(nn):
        for i in range(0, len(no) - 7, 8):
            if no[i:i + 8] != nn[i:i + 8]:
                delta = struct.unpack_from("<Q", nn, i)[0] - struct.unpack_from("<Q", no, i)[0]
                k = (i - start) // 8 if start is not None else -1
                field = MODULEDATA[k] if 0 <= k < len(MODULEDATA) else None
                if field in LINE_TABLE_FIELDS:
                    named.append("%s %+d" % (field, delta))
                else:
                    odd.append("%+d at byte %d of the file%s" % (delta, off_o + i, " (%s of the module description)" % field if field else ""))
        if no[len(no) - len(no) % 8:] != nn[len(nn) - len(nn) % 8:]:
            odd.append("the last bytes of the section")
    row(len(no) == len(nn) and not odd, "yelloweyed, the initialized data (.noptrdata)",
        "%d bytes; %d words differ, each a field of the runtime's module description that locates a part of .gopclntab, "
        "which grew by %d bytes: %s%s" % (
            len(no), len(named) + len(odd), grow, ", ".join(named) or "none", "; UNEXPLAINED: " + "; ".join(odd[:4]) if odd else ""))


# The daemon of two kits: read the two binaries, build the helper, run the checks. A missing
# toolchain or a helper that does not build is a failed check, not a skipped one: without the
# helper the line tables were not looked at.
def check_daemon(old_kit, new_kit, row):
    old, new = (open(os.path.join(k, "sensor/bin/yelloweyed"), "rb").read() for k in (old_kit, new_kit))
    with tempfile.TemporaryDirectory() as tmp:
        try:
            helper = build_helper(tmp)
        except RuntimeError as e:
            row(False, "yelloweyed", "not checked: %s" % e)
            return
        daemon_report(old, new, os.path.join(old_kit, "sensor/daemon"), os.path.join(new_kit, "sensor/daemon"), helper, tmp, row)


# The comparison has to be able to fail. Each case is a copy of the new daemon with one place
# changed, compared with the old daemon as in a real run, and names the check that has to
# report it. The places are chosen so that every one of the eight checks is the one to notice at
# least once, and so that the narrow checks are tried with changes that the wide ones let
# through: a start line that moved, but not to where the sources say; a word next to the fields
# that may differ. The first case is the undamaged pair, which has to pass.
# What is changed: "flip" turns over the bits of mask in one byte; "add" adds a number to a
# 32-bit word. In a pctab table the first byte is the first change of the table's number, so
# turning over its bit 1 moves every number of the table by one.
def self_test(old_kit, new_kit):
    old, new = (open(os.path.join(k, "sensor/bin/yelloweyed"), "rb").read() for k in (old_kit, new_kit))
    sec = elf_sections(new)
    tab = Pclntab(sec[".gopclntab"][1])
    start = moduledata_start(sec)
    # A function of the daemon itself that has an inline tree, and the tree's first entry.
    f = next(f for f in tab.funcs if f.name.startswith("main.") and len(f.pcsp) > 1 and inline_entries(f))
    tree = gofunc_base(sec) + f.funcdata[FUNCDATA_INLTREE]
    other = next(n for n in (".data", ".itablink", ".typelink", ".go.buildinfo") if n in sec and sec[n][1])

    def at(section, off):
        return sec[section][0] + off

    def flip(off, mask=0x02):
        d = bytearray(new)
        d[off] ^= mask
        return bytes(d)

    def add(off, n):
        d = bytearray(new)
        struct.pack_into("<I", d, off, (struct.unpack_from("<I", d, off)[0] + n) & 0xFFFFFFFF)
        return bytes(d)

    pctab, functab = at(".gopclntab", tab.where["pctab"]), at(".gopclntab", tab.where["functab"])
    cases = [
        ("the undamaged new daemon", new, None),
        ("one bit of the machine code", flip(at(".text", 4096)), "machine code"),
        ("one bit of a section that has no line numbers (%s)" % other, flip(at(other, 0)), "sections that differ at all"),
        ("the stack-pointer table of %s" % f.name, flip(pctab + f.at["pcsp"]), "all but the line numbers"),
        ("a funcdata reference of that function", flip(functab + f.at["funcdata"], 0x08), "all but the line numbers"),
        ("every line number of that function, by one", flip(pctab + f.at["pcln"]), "the line of every address, the start line"),
        ("the same, as debug/gosym sees it", flip(pctab + f.at["pcln"]), "(debug/gosym)"),
        ("the start line of that function, by 7,777", add(functab + f.at["record"] + FUNC_STARTLINE, 7777), "the start line of every function"),
        ("the call address in an entry of its inline tree", flip(at(".rodata", tree + INL_PARENTPC)), "read-only data"),
        ("the start line in that entry, by 7,777", add(at(".rodata", tree + INL_STARTLINE), 7777), "read-only data"),
        ("the word in front of the module description", flip(at(".noptrdata", start - 8)), "initialized data"),
        ("the address of the code in the module description", flip(at(".noptrdata", start + 8 * MODULEDATA.index("text"))), "initialized data"),
    ]
    failed = 0
    with tempfile.TemporaryDirectory() as tmp:
        helper = build_helper(tmp)
        for what, data, want in cases:
            rows = []
            daemon_report(old, data, os.path.join(old_kit, "sensor/daemon"), os.path.join(new_kit, "sensor/daemon"), helper, tmp,
                          lambda ok, name, detail: rows.append((ok, name)))
            flagged = [name for ok, name in rows if not ok]
            ok = not flagged if want is None else any(want in name for name in flagged)
            failed += not ok
            print("%s  %s: %s" % ("PASS" if ok else "FAIL", what, "accepted by all %d checks" % len(rows) if not flagged else
                                  "reported by: " + "; ".join(n.replace("yelloweyed, ", "") for n in flagged)))
    print("self-test: %d of %d cases behave" % (len(cases) - failed, len(cases)))
    return 1 if failed else 0


# The three binaries in turn. Each check prints one line and counts in bad when it fails; the
# last line is the verdict. A file that is missing or cannot be read as what it should be, or a
# helper that fails, ends the run with status 2 and one line, never with a traceback.
def main(argv):
    try:
        if len(argv) == 3 and argv[0] == "--self-test":
            return self_test(argv[1], argv[2])
        if len(argv) != 2:
            print(__doc__)
            return 2
        old_kit, new_kit = argv
        bad = 0

        # One line of the report: "ok" or "DIFF", what was checked, and what was found.
        def row(ok, what, detail):
            nonlocal bad
            bad += not ok
            print("%-5s %s: %s" % ("ok" if ok else "DIFF", what, detail))

        print("yelloweye.bpf.o")
        objs = [open(os.path.join(k, "sensor/bin/yelloweye.bpf.o"), "rb").read() for k in (old_kit, new_kit)]
        bad += bpfobj_compare.compare(objs[0], objs[1], lambda s: print("  " + s))
        print("ye-kern")
        check_kern(old_kit, new_kit, row)
        print("yelloweyed")
        check_daemon(old_kit, new_kit, row)
    except (OSError, ValueError, KeyError, struct.error, IndexError, RuntimeError, subprocess.CalledProcessError) as e:
        print("cannot compare: %s" % e)
        return 2
    print("\n%s" % ("the binaries of the two kits differ in line information only" if not bad else "%d check(s) found another difference" % bad))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
