#!/usr/bin/env python3
"""dev/bpf_floors.py: which kernel each of the sensor's programs needs, read from the compiled object.

The sensor says what it can run on (every event from Linux 5.8, the full startup snapshot
from 5.18). Those numbers rest on which kernel functions ("helpers") the programs call. This reads the calls out of the object file,
follows the programs' own subroutines, and fails when a program calls something newer than
the kernel it is promised to run on, or something this file has no version for. It keeps the
promise from drifting when the programs change.

    python3 -I dev/bpf_floors.py [OBJECT]        default: ../sensor/bin/yelloweye.bpf.o
    python3 -I dev/bpf_floors.py --table [OBJECT]
    python3 -I dev/bpf_floors.py --self-test [OBJECT]    the check must fail on three objects changed
                                                         in memory to call what they may not

Versions: the table "Helpers" and "Program types" of the BCC project's kernel-versions.md
(https://github.com/iovisor/bcc/blob/master/docs/kernel-versions.md), which links each entry
to the kernel commit. Numbers: enum bpf_func_id in include/uapi/linux/bpf.h. The object is
only read; nothing is loaded.

What this cannot see: a branch the kernel removes at load because a setting rules it out. The
calls in GUARDED stand in such branches. That they really go away on an old kernel is shown by
loading the programs there: exec-corpus/kernel-lab does that."""
import os
import re
import struct
import sys

# helper number -> (name, first kernel)
HELPERS = {
    1: ('bpf_map_lookup_elem', '3.19'), 2: ('bpf_map_update_elem', '3.19'), 3: ('bpf_map_delete_elem', '3.19'),
    5: ('bpf_ktime_get_ns', '4.1'), 7: ('bpf_get_prandom_u32', '4.1'), 8: ('bpf_get_smp_processor_id', '4.1'), 14: ('bpf_get_current_pid_tgid', '4.2'), 35: ('bpf_get_current_task', '4.8'),
    112: ('bpf_probe_read_user', '5.5'), 113: ('bpf_probe_read_kernel', '5.5'),
    114: ('bpf_probe_read_user_str', '5.5'), 115: ('bpf_probe_read_kernel_str', '5.5'),
    125: ('bpf_ktime_get_boot_ns', '5.8'), 127: ('bpf_seq_write', '5.7'), 130: ('bpf_ringbuf_output', '5.8'), 131: ('bpf_ringbuf_reserve', '5.8'), 132: ('bpf_ringbuf_submit', '5.8'), 133: ('bpf_ringbuf_discard', '5.8'), 134: ('bpf_ringbuf_query', '5.8'),
    156: ('bpf_task_storage_get', '5.11'), 158: ('bpf_get_current_task_btf', '5.11'),
    191: ('bpf_copy_from_user_task', '5.18'),
}
# what a section name asks of the kernel by itself
# (a sleepable iterator arrived with the helper it exists for here, bpf_copy_from_user_task)
SECTIONS = [('tp_btf/', 'tracepoint with typed arguments', '5.5'), ('fentry/', 'entry of a kernel function', '5.5'), ('fexit/', 'end of a kernel function', '5.5'), ('kprobe/', 'kprobe', '4.1'),
            ('iter.s/', 'sleepable iterator', '5.18'), ('iter/', 'iterator', '5.8')]
# the promise: program -> the oldest kernel it is offered on (README "What it needs", ye-kern why_not())
# The names that end in _c and _k are the variants for older kernels, those in _t the second copies
# for kernels whose tracepoint programs can be preempted (sensor/bpf/yelloweye.bpf.c).
PROMISED = {'ye_exec': '5.8', 'ye_fork': '5.8', 'ye_exit': '5.8', 'ye_tcp_state': '5.8', 'ye_kmod': '5.8', 'ye_snap_lite': '5.8',
            'ye_sys_enter': '5.11', 'ye_sys_exit': '5.11', 'ye_sys_enter_c': '5.8', 'ye_sys_exit_c': '5.8', 'ye_snap': '5.18',
            'ye_udp4': '5.8', 'ye_udp6': '5.8', 'ye_udp4_k': '5.8', 'ye_udp6_k': '5.8', 'ye_create': '5.8', 'ye_create_n': '5.8',
            'ye_exec_t': '5.11', 'ye_fork_t': '5.11', 'ye_exit_t': '5.11', 'ye_sys_enter_t': '5.11', 'ye_sys_exit_t': '5.11', 'ye_tcp_state_t': '5.11',
            'ye_udp4_t': '5.11', 'ye_udp6_t': '5.11', 'ye_audit': '5.8', 'ye_audit_k': '5.8', 
            **{'ye_ur_ftruncate' + c: '6.9' for c in ('', '_t', '_in', '_in_t')}, 'ye_ur_fixed': '6.0', 'ye_ur_fixed_t': '6.0',
            **{'ye_ur_%s%s' % (op, c): '6.0' for op in ('open2', 'open1', 'unlink', 'mkdir', 'rename', 'link', 'symlink') for c in ('', '_t', '_in', '_in_t')}}
# Calls that may stand in any program, because ye-kern sets the setting that keeps them only where
# the kernel has them (YE_CFG_NOPREEMPT and YE_CFG_TWICE_UDP, pick_variants in kern/ye-kern.c): the
# mark of the first copy, and the two kernel functions that switch preemption off and on.
GUARDED = {('helper', 156), ('helper', 158), ('kernel function', 'bpf_preempt_disable'), ('kernel function', 'bpf_preempt_enable')}
# In these the task storage is no matter of a setting: they are offered from 5.11 for its sake.
NOT_GUARDED = {'ye_sys_enter', 'ye_sys_exit', 'ye_sys_enter_t', 'ye_sys_exit_t', 'ye_sys_enter_c', 'ye_sys_exit_c'}
# every program writes to the ring buffer, so nothing runs before this
MINIMUM = '5.8'


# ver: "5.11" as (5, 11), so that versions compare as numbers.
def ver(s):
    return tuple(int(x) for x in s.split('.'))


# Elf: just enough of an ELF reader for a BPF object: the section headers with their names,
# the symbol table, and the relocations by (section, offset). The offsets used in __init__ are
# those of the 64-bit ELF header: e_shoff at 0x28, then e_shentsize, e_shnum and e_shstrndx
# from 0x3A. An entry of the symbol table has 24 bytes, a relocation entry (SHT_REL) 16.
class Elf:
    def __init__(self, data):
        if data[:4] != b'\x7fELF' or data[4] != 2 or data[5] != 1:
            raise ValueError('not a 64-bit little-endian ELF file')
        shoff, = struct.unpack_from('<Q', data, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from('<HHH', data, 0x3A)
        self.data, self.sec = data, []
        for i in range(shnum):
            name, typ, _flags, _addr, off, size, link, info, _align, entsize = struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * shentsize)
            self.sec.append(dict(name=name, type=typ, off=off, size=size, link=link, info=info, entsize=entsize))
        strs = self.sec[shstrndx]
        for s in self.sec:
            s['name'] = self.cstr(strs['off'] + s['name'])
        self.syms = []
        for s in self.sec:
            if s['type'] == 2:                                           # SHT_SYMTAB
                st = self.sec[s['link']]
                for o in range(s['off'], s['off'] + s['size'], 24):
                    name, info, _other, shndx, value, size = struct.unpack_from('<IBBHQQ', data, o)
                    self.syms.append(dict(name=self.cstr(st['off'] + name), type=info & 0xf, shndx=shndx, value=value, size=size))
        self.rel = {}                                                    # (section index, offset) -> symbol
        for s in self.sec:
            if s['type'] == 9:                                           # SHT_REL
                for o in range(s['off'], s['off'] + s['size'], 16):
                    r_off, r_info = struct.unpack_from('<QQ', data, o)
                    self.rel[(s['info'], r_off)] = self.syms[r_info >> 32]

    def cstr(self, off):
        return self.data[off:self.data.index(b'\0', off)].decode()

    # insns: a section as BPF instructions of 8 bytes each: the opcode, the two register numbers
    # in one byte (destination in the low half, source in the high half), a 16-bit offset and a
    # 32-bit immediate.
    def insns(self, shndx):
        s = self.sec[shndx]
        return [struct.unpack_from('<BBhi', self.data, s['off'] + o) for o in range(0, s['size'], 8)]

    # func_at: the function symbol (type 2) that contains an instruction.
    def func_at(self, shndx, insn):
        for y in self.syms:
            if y['type'] == 2 and y['shndx'] == shndx and y['value'] <= insn * 8 < y['value'] + max(y['size'], 8):
                return y
        raise ValueError('no function at instruction %d of section %s' % (insn, self.sec[shndx]['name']))


# A call instruction has the opcode 0x85. Its source register field says what is called: 0 a
# helper, whose number is the immediate; 1 a function of the object itself, whose place comes
# from the relocation or, without one, from the immediate as a distance in instructions; 2 a
# kernel function by the id of its type.
def reach(elf, shndx, fn, seen, out):
    """Collect the helpers fn calls, through its subroutines."""
    key = (shndx, fn['value'])
    if key in seen:
        return
    seen.add(key)
    code = elf.insns(shndx)
    for i in range(fn['value'] // 8, (fn['value'] + fn['size']) // 8):
        op, regs, _off, imm = code[i]
        if op != 0x85:                                                   # BPF_JMP | BPF_CALL
            continue
        src = regs >> 4
        if src == 0:
            out.add(('helper', imm))
        elif src == 1:                                                   # a subroutine of the programs
            sym = elf.rel.get((shndx, i * 8))
            if sym is None and imm == -1:                                # what llvm leaves of a call it could not name
                out.add(('kernel function', -1))
                continue
            if sym is None:
                tsec, tinsn = shndx, i + imm + 1
            elif sym['shndx'] == 0:                                      # not of this object: the kernel's
                out.add(('kernel function', sym['name']))
                continue
            elif sym['type'] == 3:                                       # section symbol: the place is in the instruction
                tsec, tinsn = sym['shndx'], imm + 1
            else:
                tsec, tinsn = sym['shndx'], sym['value'] // 8
            reach(elf, tsec, elf.func_at(tsec, tinsn), seen, out)
        else:
            out.add(('kernel function', imm))                            # a kfunc: no version is known here


# analyse: every function in a section whose name says that it holds programs (tp_btf/, iter/,
# iter.s/), with the set of things it calls. A function in any other section is not a program;
# it is only reached through calls.
def analyse(data):
    elf = Elf(data)
    rows = []
    for idx, s in enumerate(elf.sec):
        kind = next((k for k in SECTIONS if s['name'].startswith(k[0])), None)
        if kind is None:
            continue
        for fn in (y for y in elf.syms if y['type'] == 2 and y['shndx'] == idx):
            calls = set()
            reach(elf, idx, fn, set(), calls)
            rows.append((fn['name'], s['name'], kind, calls))
    return sorted(rows)


# What a program needs is the newest of: the kernel its section type needs, the ring buffer
# (MINIMUM), and every helper it calls. A call this file has no version for is a problem by
# itself, because the answer would be a guess. So is a program that is missing from PROMISED,
# and a promise for a program that is not in the object.
def judge(rows):
    """-> (problems, lines): one line per program as (name, section, kind, needs, promised, calls spelled out)."""
    bad, lines, seen = [], [], set()
    for name, section, (_prefix, kind, kfloor), calls in rows:
        seen.add(name)
        need, parts = max(ver(kfloor), ver(MINIMUM)), []
        spared = {c for c in calls if c in GUARDED and (c[0] != 'helper' or name not in NOT_GUARDED)}
        calls = calls - spared
        parts += ['%s (only where the kernel has it)' % (HELPERS[n][0][4:] if what == 'helper' else n[4:]) for what, n in sorted(spared, key=str)]
        known = sorted((c for c in calls if c[0] == 'helper' and c[1] in HELPERS), key=lambda c: (tuple(-x for x in ver(HELPERS[c[1]][1])), c[1]))
        for what, n in sorted(calls - set(known), key=str):
            bad.append('%s calls %s %s, which this file has no kernel version for: add it to HELPERS with its version' % (name, what, n))
            parts.append('%s %s (unknown)' % (what, n))
        for _what, n in known:
            hname, hver = HELPERS[n]
            need = max(need, ver(hver))
            parts.append('%s (%s)' % (hname[4:], hver))
        promised = PROMISED.get(name)
        needs = '.'.join(map(str, need))
        if promised is None:
            bad.append('%s is not in PROMISED: say from which kernel it is offered' % name)
        elif need > ver(promised):
            bad.append('%s needs Linux %s but is promised from %s' % (name, needs, promised))
        lines.append((name, section, kind, needs, promised or '?', parts))
    for name in sorted(set(PROMISED) - seen):
        bad.append('%s is promised but not in the object' % name)
    return bad, lines


# patched returns a copy of the object in which the first helper call of a section is changed:
# to another helper number, or into a call of another kind. (The docstrings speak of three
# changed objects; there are four.)
def self_test(data):
    """The check has to be able to fail: three objects that call what they may not."""
    elf, bad = Elf(data), 0

    def patched(section, imm=None, src=None):
        idx = next(i for i, x in enumerate(elf.sec) if x['name'] == section)
        off = elf.sec[idx]['off']
        at = next(i for i, (op, regs, _o, _imm) in enumerate(elf.insns(idx)) if op == 0x85 and regs >> 4 == 0)
        d = bytearray(data)
        if imm is not None:
            struct.pack_into('<i', d, off + at * 8 + 4, imm)
        if src is not None:
            d[off + at * 8 + 1] = (d[off + at * 8 + 1] & 0x0f) | (src << 4)
        return bytes(d)

    cases = [
        ('the unchanged object passes', data, None),
        ('the short snapshot calling bpf_copy_from_user_task is caught', patched('iter/task', imm=191), 'ye_snap_lite needs Linux 5.18 but is promised from 5.8'),
        ('process start calling a 5.18 helper is caught', patched('tp_btf/sched_process_exec', imm=191), 'ye_exec needs Linux 5.18 but is promised from 5.8'),
        ('a helper this file does not know is caught', patched('tp_btf/sched_process_fork', imm=9999), 'ye_fork calls helper 9999'),
        ('a call to a kernel function by type id is caught', patched('tp_btf/sched_process_exit', src=2), 'ye_exit calls kernel function'),
    ]
    for what, d, want in cases:
        problems, _lines = judge(analyse(d))
        ok = (not problems) if want is None else any(want in x for x in problems)
        bad += not ok
        print('%s  %s%s' % ('PASS' if ok else 'FAIL', what, '' if ok else ': got %s' % (problems[:2] or 'no problem')))
    print('self-test: %d of %d checks passed' % (len(cases) - bad, len(cases)))
    return 1 if bad else 0


def main(argv):
    mode = argv[0] if argv[:1] in (['--table'], ['--self-test']) else ''
    argv = argv[1:] if mode else argv
    here = os.path.dirname(os.path.abspath(__file__))
    obj = argv[0] if argv else os.path.join(here, '..', '..', 'sensor', 'bin', 'yelloweye.bpf.o')
    try:
        data = open(obj, 'rb').read()
        if mode == '--self-test':
            return self_test(data)
        bad, lines = judge(analyse(data))
    except (OSError, ValueError, struct.error, IndexError, StopIteration) as e:
        print('cannot read %s: %s' % (obj, e))
        return 2
    if mode == '--table':
        print('| Program | Kind | Kernel functions it calls (newest first) | Needs | Promised from |')
        print('|---|---|---|---|---|')
    for name, section, kind, needs, promised, parts in lines:
        if mode == '--table':
            print('| `%s` | %s | %s | %s | %s |' % (name, kind, ', '.join(parts), needs, promised))
        else:
            print('%-13s %-28s needs %-5s promised from %-5s %2d kernel functions, newest: %s' % (name, section, needs, promised, len(parts), parts[0] if parts else '-'))
    # A second check, where the kernel's headers are installed: the numbers in HELPERS against the
    # names the header gives those numbers.
    hdr = '/usr/include/linux/bpf.h'
    if os.path.exists(hdr):                                              # the numbers, against the header on this machine
        names = dict((int(n), 'bpf_' + f) for f, n in re.findall(r'FN\((\w+),\s*(\d+),', open(hdr).read()))
        for n, (hname, _v) in HELPERS.items():
            if n in names and names[n] != hname:
                bad.append('helper %d is %s in %s, not %s' % (n, names[n], hdr, hname))
    for b in bad:
        print('FAIL  ' + b)
    if mode != '--table':
        print('%d programs; %s' % (len(lines), 'every one calls only what the kernel it is promised on has' if not bad else '%d problem(s)' % len(bad)))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
