#!/usr/bin/env python3
"""dev/btf_tracepoints.py: what a kernel's tracepoints pass, read from its type information (BTF).

The sensor's programs read tracepoint arguments by position. Relocation checks struct members,
not the order or the type of a tracepoint's arguments, so the loader compares them at every
start (`tp_args()` in sensor/kern/ye-kern.c, and `ye-kern --check-btf FILE` for a kernel that
is somewhere else). This file is the second opinion and the test fixture for that check: an
independent reader of the same data, written without libbpf.

  btf_tracepoints.py FILE...                 one line per file and tracepoint; exit 1 on a mismatch
  btf_tracepoints.py --table FILE...         the distinct argument lists over all files, as a table
  btf_tracepoints.py --swap TP I J IN OUT    write a copy of IN in which arguments I and J of
                                             tracepoint TP (counted from 1) have changed places:
                                             a kernel that does not exist, for testing the loader
  btf_tracepoints.py --sources SENSOR_DIR    compare the three places that state what the programs
                                             read: the BPF_PROG() lines of bpf/yelloweye.bpf.c, the
                                             loader's list in kern/ye-kern.c and the list in this
                                             file; exit 1 if they disagree

FILE is a copy of /sys/kernel/btf/vmlinux, which any user can read. It is only read."""
import struct, sys, os, re, collections

# KINDS: the BTF kinds by number. Every type begins with the same 12 bytes (name, info, and a
# size or a type). After them some kinds have a fixed number of further bytes (EXTRA) and some
# have one record per member, parameter or value (PER, bytes per record). The number of
# records is in the low 16 bits of info, the kind in bits 24 to 28.
KINDS = {1: 'int', 2: 'ptr', 3: 'array', 4: 'struct', 5: 'union', 6: 'enum', 7: 'fwd', 8: 'typedef', 9: 'volatile',
         10: 'const', 11: 'restrict', 12: 'func', 13: 'func_proto', 14: 'var', 15: 'datasec', 16: 'float',
         17: 'decl_tag', 18: 'type_tag', 19: 'enum64'}
EXTRA = {1: 4, 3: 12, 14: 4, 17: 4}                      # bytes after the common part
PER = {4: 12, 5: 12, 6: 8, 13: 8, 15: 12, 19: 12}        # bytes per member

# What the programs read: tracepoint -> the arguments they use, by position after the
# hidden first one. A kernel may pass more arguments after these.
WANT = {
    'sched_process_exec':  ['struct task_struct *', 'int', 'struct linux_binprm *'],
    'sched_process_fork':  ['struct task_struct *', 'struct task_struct *'],
    'sched_process_exit':  ['struct task_struct *'],
    'sys_enter':           ['struct pt_regs *', 'long'],
    'sys_exit':            ['struct pt_regs *', 'long'],
    'inet_sock_set_state': ['struct sock *', 'int', 'int'],
    'module_load':         ['struct module *'],
}


# Btf: the types of a BTF file by id. Ids start at 1; 0 stands for void. The header gives the
# place and size of the type section and of the string section. For a function prototype the
# parameters are kept with their position in the file, which is what --swap rewrites.
# by_name: typedefs by name. funcs: functions by name, with the id of their prototype.
class Btf:
    def __init__(self, data):
        magic, ver, flags, hlen, toff, tlen, soff, slen = struct.unpack_from('<HBBIIIII', data, 0)
        if magic != 0xEB9F:
            raise ValueError('not BTF (magic %#x)' % magic)
        self.strs = data[hlen + soff: hlen + soff + slen]
        self.types = [None]
        p, end = hlen + toff, hlen + toff + tlen
        while p < end:
            name, info, sz = struct.unpack_from('<III', data, p)
            kind, vlen = (info >> 24) & 0x1f, info & 0xffff
            p += 12
            members = []
            if kind in PER:
                if kind == 13:   # function prototype: (name, type) pairs, kept with where they are in the file
                    members = [struct.unpack_from('<II', data, p + 8 * i) + (p + 8 * i,) for i in range(vlen)]
                p += PER[kind] * vlen
            elif kind in EXTRA:
                p += EXTRA[kind]
            elif kind not in KINDS:
                raise ValueError('unknown BTF kind %d' % kind)
            self.types.append((kind, name, sz, members))
        self.by_name, self.funcs = {}, {}
        for i, t in enumerate(self.types):
            if t and t[0] == 8:
                self.by_name.setdefault(self.s(t[1]), i)
            elif t and t[0] == 12:
                self.funcs.setdefault(self.s(t[1]), t[2])

    def s(self, off):
        e = self.strs.find(b'\0', off)
        return self.strs[off:e].decode('utf-8', 'replace')

    def render(self, tid, depth=0):
        """A C-like spelling with typedefs resolved and const/volatile dropped."""
        if tid == 0:
            return 'void'
        if depth > 32:
            return '?'
        kind, name, ref, _ = self.types[tid]
        k = KINDS[kind]
        if k == 'ptr':
            return self.render(ref, depth + 1) + ' *'
        if k in ('const', 'volatile', 'restrict', 'typedef', 'type_tag'):
            return self.render(ref, depth + 1)
        if k in ('struct', 'union', 'enum', 'enum64'):
            return '%s %s' % ('enum' if k.startswith('enum') else k, self.s(name) or '(anonymous)')
        if k == 'fwd':
            return 'struct %s' % self.s(name)
        if k == 'int':
            n = self.s(name)
            return {'long int': 'long', 'long unsigned int': 'unsigned long', '_Bool': 'bool'}.get(n, n)
        if k == 'func_proto':
            return 'fn'
        return k

    # A tracepoint X has a typedef btf_trace_X in the kernel's BTF: a pointer to the prototype of
    # the function that a program attached to X is called as. Its first parameter is the kernel's
    # own and is not one of the arguments a program sees.
    def params(self, tp):
        """The parameters of a tracepoint's function as (name, type id, file offset), or None."""
        tid = self.by_name.get('btf_trace_' + tp)
        if tid is None:
            return None
        t = self.types[self.types[tid][2]]
        if KINDS[t[0]] != 'ptr':
            return None
        fp = self.types[t[2]]
        if KINDS[fp[0]] != 'func_proto':
            return None
        return fp[3]

    def names(self, tp):
        """What the kernel calls the arguments, where its type information says: the typedef
        does not carry names, the function the kernel generates for BPF (__bpf_trace_<name>)
        does. None when that function is not listed (an event that shares one with others)."""
        fp = self.funcs.get('__bpf_trace_' + tp)
        if fp is None or KINDS[self.types[fp][0]] != 'func_proto':
            return None
        return [self.s(n) for n, _ty, _o in self.types[fp][3]][1:]

    def tracepoint(self, tp):
        """The arguments of a tracepoint (without the hidden first one), or None."""
        ps = self.params(tp)
        return None if ps is None else [self.render(ty) for _n, ty, _o in ps][1:]


# check: for every tracepoint the programs use, what this kernel passes. absent: the kernel
# has no such tracepoint. MISMATCH: the first arguments are not the ones the programs read.
# ok, or ok+N when the kernel passes N more arguments after them.
def check(path):
    out = []
    b = Btf(open(path, 'rb').read())
    for tp, want in WANT.items():
        got, names = b.tracepoint(tp), b.names(tp)
        if got is None:
            out.append((tp, 'absent', None, names))
        elif got[:len(want)] != want:
            out.append((tp, 'MISMATCH', got, names))
        else:
            out.append((tp, 'ok' if len(got) == len(want) else 'ok+%d' % (len(got) - len(want)), got, names))
    return out


# swap exchanges the type ids of two parameters in place. Nothing else in the file changes, so
# every struct is still there and every relocation still resolves: only a comparison of the
# arguments can notice.
def swap(tp, i, j, src, dst):
    data = bytearray(open(src, 'rb').read())
    ps = Btf(bytes(data)).params(tp)
    if ps is None or not (1 <= i < len(ps) and 1 <= j < len(ps)) or i == j:
        print('%s has no arguments %d and %d to exchange in %s' % (tp, i, j, src))
        return 1
    a, b = ps[i], ps[j]                       # index 0 is the hidden first parameter
    struct.pack_into('<I', data, a[2] + 4, b[1])
    struct.pack_into('<I', data, b[2] + 4, a[1])
    with open(dst, 'wb') as f:
        f.write(data)
    print('%s now passes (%s)' % (tp, ', '.join(Btf(bytes(data)).tracepoint(tp))))
    return 0


def short(c_type):
    """'struct task_struct *' -> 'task_struct', 'int' -> '4', 'long' -> '8': the loader's spelling."""
    c_type = re.sub(r'\bconst\b', '', c_type).strip()
    m = re.fullmatch(r'struct\s+(\w+?)(___\w+)?\s*\*', c_type)        # ___x is a CO-RE flavour of the same struct
    if m:
        return m.group(1)
    return {'int': '4', 'pid_t': '4', 'long': '8'}.get(c_type, '?' + c_type)


# sources finds the three lists by pattern: the BPF_PROG() line after every SEC("tp_btf/...")
# of the programs, the TP("name", ...) entries of the loader, and WANT above. All three are
# brought to the loader's short spelling and compared.
def sources(sensor):
    bpf = open(os.path.join(sensor, 'bpf', 'yelloweye.bpf.c')).read()
    kern = open(os.path.join(sensor, 'kern', 'ye-kern.c')).read()
    # YE_REGS stands for struct pt_regs as the processor has it, in a flavour (___x86) that CO-RE
    # takes for the same structure.
    bpf = re.sub(r'\bYE_REGS\b', 'struct pt_regs', bpf)
    progs = {}
    for tp, args in re.findall(r'SEC\("tp_btf/(\w+)"\)\s*int BPF_PROG\(\w+((?:,[^,)]+)*)\)', bpf):
        progs[tp] = [short(re.sub(r'\w+$', '', a.strip())) for a in args.split(',')[1:]]      # drop the argument's name
    loader = {tp: re.findall(r'"(\w+)"', rest) for tp, rest in re.findall(r'\bTP\("(\w+)"((?:,\s*"\w+")+)\)', kern)}
    here = {tp: [short(a) for a in want] for tp, want in WANT.items()}
    bad = 0
    for tp in sorted(set(progs) | set(loader) | set(here)):
        a, b, c = progs.get(tp), loader.get(tp), here.get(tp)
        same = a is not None and a == b == c
        bad += not same
        print('%-5s %-22s programs %s; loader %s; this file %s' % ('ok' if same else 'DIFF', tp, a, b, c))
    if not progs:
        print('DIFF  no tp_btf program found in the BPF source')
        bad += 1
    return 1 if bad else 0


def main(argv):
    if argv[:1] == ['--sources']:
        if len(argv) != 2:
            print(__doc__)
            return 2
        return sources(argv[1])
    if argv[:1] == ['--swap']:
        if len(argv) != 6 or not (argv[2].isdigit() and argv[3].isdigit()):
            print(__doc__)
            return 2
        return swap(argv[1], int(argv[2]), int(argv[3]), argv[4], argv[5])
    table = argv[:1] == ['--table']
    files = argv[1:] if table else argv
    if not files:
        print(__doc__)
        return 2
    bad = 0
    # shapes, for --table: per tracepoint, every distinct argument list (with the argument names,
    # where the kernel records them) and the files that have it.
    shapes = collections.defaultdict(lambda: collections.defaultdict(list))
    for f in files:
        label = os.path.basename(f).removesuffix('.btf')
        try:
            res = check(f)
        except (OSError, ValueError, struct.error, IndexError) as e:
            print('%s: cannot read: %s' % (label, e))
            bad += 1
            continue
        for tp, verdict, got, names in res:
            bad += verdict == 'MISMATCH'
            called = 'not recorded' if names is None else ', '.join(names)
            shapes[tp][('absent' if got is None else '(' + ', '.join(got) + ')', called)].append((label, verdict))
            if not table:
                print('%-44s %-22s %-9s %-52s %s' % (label, tp, verdict, '' if got is None else '(' + ', '.join(got) + ')', '' if names is None else 'names: ' + called))
    if table:
        print('| Tracepoint | The programs read | The kernel passes | Argument names in the kernel | Kernels | Verdict |')
        print('|---|---|---|---|---:|---|')
        for tp, want in WANT.items():
            for (shape, called), ks in sorted(shapes[tp].items(), key=lambda kv: -len(kv[1])):
                verdicts = sorted({v for _l, v in ks})
                print('| `%s` | `(%s)` | `%s` | %s | %d | %s |' % (tp, ', '.join(want), shape, called, len(ks), ', '.join(verdicts)))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
