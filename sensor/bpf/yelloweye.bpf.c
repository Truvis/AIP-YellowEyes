// SPDX-License-Identifier: GPL-2.0
/* yelloweye.bpf.c: kernel side of the reference sensor, tracepoint rung.
 *
 * Every program is a BTF-typed raw tracepoint (tp_btf) or a task iterator, so attaching needs
 * CAP_BPF + CAP_PERFMON and nothing from tracefs. Design rules, each backed by a test in
 * exec-corpus/telemetry and exec-corpus/sensor-security:
 *   - Names come from kernel objects wherever one exists: the executed file, the opened file,
 *     the socket, the loaded program. Never from syscall-entry arguments.
 *   - Where no object exists after the call (unlink, rename, chmod by path) the string the
 *     process passed is reported as such (YE_F_UPATH), and userspace labels it.
 *   - Only operations that succeeded are reported: the hook is syscall exit, not entry.
 *   - Identity (argv, image) is captured once, at exec.
 * Verifier notes: variable lengths are stored in the record and read back (ye_len) so every
 * code path continues with the same abstract state; without that the path walks multiply. */

/* How to read this file
 *
 * Order: constants, maps, small helpers, field writers, then the programs by module: process
 * (exec, fork, exit, the startup snapshot), file and kernel (one program on syscall exit with one
 * handler per class of system call), network (TCP state changes), kernel module loads.
 *
 * What a program does: it builds one record and hands it to the ring buffer ye_events. A record
 * is a struct ye_hdr (who, when, what kind) followed by fields, each a 4-byte struct ye_tlv
 * (id, length) and the value. ye_abi.h is the definition. ye-kern passes records on untouched
 * and yelloweyed decodes them. Nothing here formats text or decides what is worth an event beyond
 * "the operation succeeded": interpretation is done in user space, where it can change without
 * touching the kernel side.
 *
 * How a record is built: "off" is the write position in the buffer. Every ye_put_* helper checks
 * that its field still fits, writes it and returns the new position. When a field does not fit,
 * the helper returns "off" unchanged and the field is missing from the record; the reader takes
 * a missing field as absent, so a short record is still a valid one. ye_finish stores the final
 * length in the header and submits.
 *
 * Which of these programs run is decided by ye-kern, not here. It switches programs on per
 * module (--modules), loads ye_snap or ye_snap_lite depending on the kernel, loads ye_sys_enter
 * only with --verify-entry, sets the real size of the ring, fills ye_cfg and the two syscall
 * tables, and freezes every map except the ring before it attaches anything.
 *
 * Why some code looks odd: the kernel's verifier has to prove, for every path through a program,
 * that every memory access is in bounds. Three patterns below exist for its sake and are marked
 * where they occur: a length is and-ed with a constant before it is used as a size; a length
 * that was just stored is read back from memory (ye_len) instead of being reused from a
 * register; the handlers of the syscall-exit program are global functions, which are verified
 * once each instead of once per call site. */
#include "ye_types.h"
#include "ye_abi.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>

/* Several helpers used below, the ones that read kernel memory among them, are offered to
 * GPL-compatible programs only. The kernel reads this section when the object is loaded. */
char LICENSE[] SEC("license") = "GPL";

/* Numbers from the kernel's headers. The programs see kernel structures through CO-RE (the
 * types in ye_types.h, with offsets taken from the running kernel), but a #define is not part
 * of the kernel's type information, so the values are repeated here. All of them are fixed by
 * the kernel's interface to user space or have not changed in the kernels this runs on, with one
 * exception: FMODE_CREATED is internal to the kernel and could be renumbered. A kernel in which
 * it has another value would show in yelloweyed's self-check (health.go), which creates and
 * deletes a file at start and after every heartbeat and expects both events to come back. */
#define YE_FMODE_CREATED 0x100000  /* include/linux/fs.h; not in the kernel's type information, so it cannot be relocated */
/* open(2) flags as x86-64 numbers them. O_TMPFILE in the header is this bit together with
 * O_DIRECTORY; the bit alone is what an open file's flags are tested for. */
#define YE_O_CREAT 0x40
#define YE_O_EXCL 0x80
#define YE_O_TMPFILE 0x400000
/* The directory descriptor that means "the current directory", and the unlinkat flag that turns
 * the call into an rmdir. */
#define YE_AT_FDCWD (-100)
#define YE_AT_REMOVEDIR 0x200
/* File type bits of an inode's mode. Not referenced in this file at present. */
#define YE_S_IFMT 0170000
#define YE_S_IFSOCK 0140000
/* Socket families, the protocol number of TCP and the TCP states (include/net/tcp_states.h)
 * that the network program and the accept handler test. */
#define YE_AF_INET 2
#define YE_AF_INET6 10
#define YE_IPPROTO_TCP 6
#define YE_TCP_ESTABLISHED 1
#define YE_TCP_SYN_SENT 2
#define YE_TCP_CLOSE 7
#define YE_TCP_LISTEN 10
#define YE_TS_COMPAT 0x2            /* x86 thread_info.status */
/* The three ptrace requests that create a tracer relationship. Every other request acts inside
 * one that exists already. */
#define YE_PTRACE_TRACEME 0
#define YE_PTRACE_ATTACH 16
#define YE_PTRACE_SEIZE 0x4206
/* The number of the BPF_PROG_LOAD command of bpf(2). */
#define YE_BPF_PROG_LOAD 5
/* The most path components ye_put_path walks. A loop bound has to be a constant for the
 * verifier; a deeper path is reported as truncated (YE_PF_TRUNC), with the root end missing. */
#define YE_PATH_DEPTH 64
/* File system magic numbers (include/uapi/linux/magic.h). They are how a handler checks that a
 * descriptor holds the kind of object its system call creates: a memfd lives on tmpfs or
 * hugetlbfs, a loaded BPF program on the anonymous inode file system, a socket on sockfs. */
#define YE_TMPFS_MAGIC 0x01021994
#define YE_HUGETLBFS_MAGIC 0x958458f6
#define YE_ANON_INODE_MAGIC 0x09041934
#define YE_SOCKFS_MAGIC 0x534F434B
/* The first bytes of the name such an object has in the kernel, compared as one integer. A
 * memfd is called "memfd:" plus the name its creator chose; a loaded program "bpf-prog". */
#define YE_NAME_MEMFD 0x00003a64666d656dULL   /* "memfd:" as a little-endian u64 */
#define YE_NAME_BPFPROG 0x676f72702d667062ULL /* "bpf-prog" */
/* Apart from the other states because only the simultaneous open needs it: see ye_tcp_state. */
#define YE_TCP_SYN_RECV 3
/* A process that runs into the rate limit is named at most this often: 10 seconds. */
#define YE_NOTICE_EVERY_NS 10000000000ULL

/* ye_buf:   one record under construction. 32 KiB is far more than the 512 bytes of stack a BPF
 *           program has, so the buffer lives in a map (ye_scratch, ye_snapbuf).
 * ye_owner: who started an outgoing TCP connection. Remembered under the socket's address when
 *           the SYN is sent, used when the outcome arrives (ye_tcp_state).
 * ye_rl:    the rate limit state of one process. last: when tokens were last added (ns,
 *           CLOCK_MONOTONIC). tokens: how many file events it may still write. noticed: when it
 *           was last named in a notice. */
struct ye_buf { __u8 d[YE_BUF]; };
struct ye_owner { __u32 tgid; __u32 tid; __u32 uid; __u32 pad; __u64 start; };
struct ye_rl { __u64 last; __u64 tokens; __u64 noticed; };

/* Maps, in the order they follow.
 *
 * ye_events   The ring buffer ye-kern reads: the only way out of the kernel. The 8 MiB here is
 *             a placeholder; ye-kern sets the size it was asked for (--ring-mb) before loading.
 *             One ring for all CPUs keeps the records in the order they were submitted.
 * ye_scratch  One record buffer per CPU. The programs that use it (exec and the syscall-exit
 *             handlers) run in process context and are not preempted while they run, so two of
 *             them are never halfway through a record on one CPU. The programs that can fire
 *             from an interrupt (TCP state, and the small fixed records) build on the stack.
 * ye_snapbuf  The buffer of the startup snapshot. A plain array, not per CPU: the snapshot
 *             program may sleep and wake up on another CPU. Only ye-kern runs it, once.
 * ye_cfg      Settings, written once by ye-kern before anything is attached (struct ye_cfg).
 * ye_sys,     System call number to class (YE_SC_*); 0 means "not interesting". One byte per
 * ye_sys32    number, for the native entry and for the 32-bit entry. ye-kern fills in only the
 *             calls of the modules that are on, so a module that is off costs one lookup.
 * ye_stats    Counters, see the comment in front of it.
 * ye_sock     Socket to owner, for connects in flight. LRU, so that sockets that never report
 *             an outcome cannot fill it.
 * ye_rate     Process id to rate limit state. LRU for the same reason.
 * ye_entered  One mark per thread for --verify-entry: "this thread entered system call N".
 *             Task storage is freed with the thread. */
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 8 << 20); } ye_events SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct ye_buf); } ye_scratch SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct ye_buf); } ye_snapbuf SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct ye_cfg); } ye_cfg SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1024); __type(key, __u32); __type(value, __u8); } ye_sys SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 512); __type(key, __u32); __type(value, __u8); } ye_sys32 SEC(".maps");
/* Counters live in one mmap-able page: ye-kern reads them without a syscall, which also keeps
 * working after it has dropped every capability on kernels that then refuse bpf(2). */
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(map_flags, BPF_F_MMAPABLE); __uint(max_entries, YE_ST_MAX); __type(key, __u32); __type(value, __u64); } ye_stats SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 16384); __type(key, __u64); __type(value, struct ye_owner); } ye_sock SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 8192); __type(key, __u32); __type(value, struct ye_rl); } ye_rate SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_TASK_STORAGE); __uint(map_flags, BPF_F_NO_PREALLOC); __type(key, int); __type(value, __u32); } ye_entered SEC(".maps");

/* ---- small helpers ------------------------------------------------------------------- */

/* Add one to a counter (slots: YE_ST_* in ye_abi.h). One set of slots is shared by all CPUs,
 * hence the atomic add. ye-kern reads the page about once a second and sends the numbers on;
 * that is how lost and suppressed records become SensorDropped events and heartbeat counters. */
static __always_inline void ye_stat(__u32 slot)
{
    __u64 *v = bpf_map_lookup_elem(&ye_stats, &slot);
    if (v)
        __sync_fetch_and_add(v, 1);
}

/* The settings ye-kern wrote. The lookup of index 0 in an array map cannot fail, but the
 * verifier has every caller check for NULL all the same. */
static __always_inline struct ye_cfg *ye_getcfg(void)
{
    __u32 z = 0;
    return bpf_map_lookup_elem(&ye_cfg, &z);
}

/* This CPU's record buffer. */
static __always_inline struct ye_buf *ye_scratch_get(void)
{
    __u32 z = 0;
    return bpf_map_lookup_elem(&ye_scratch, &z);
}

/* Read a length back from the record it was just stored in, limited by mask.
 *
 * Why not use the variable that was stored: after a read of variable length (a string, a path
 * component) the verifier knows the length only as a range, and it explores every distinct
 * register state on every path. Loading the value again through a volatile pointer forces a
 * real load that the compiler cannot replace by the value it still has in a register, and the
 * and with a constant gives the verifier one bounded number that is the same on every path. The
 * states it has to follow then grow with the sum of the branches instead of their product.
 * mask is a power of two minus one and no larger than the room the caller checked for. */
static __always_inline __u32 ye_len(struct ye_tlv *t, __u32 mask)
{
    return *(volatile __u16 *)&t->len & mask;
}

/* Start a record: who and when. t is the task the record is about, which is not always the
 * current one (a fork is reported with the parent, the snapshot walks every task).
 * ts is CLOCK_BOOTTIME: it keeps counting while the machine is suspended, and it is the clock
 * task start times use, so the two can be compared. tgid with start is the key user space keeps
 * a process under: a process id alone is used again. uid is the real user id at this moment. */
static __always_inline void ye_fill_hdr(struct ye_hdr *h, __u8 kind, struct task_struct *t)
{
    h->len = 0;
    h->abi = YE_ABI_VERSION;
    h->kind = kind;
    h->flags = 0;
    h->ts = bpf_ktime_get_boot_ns();
    h->tgid = BPF_CORE_READ(t, tgid);
    h->tid = BPF_CORE_READ(t, pid);
    h->start = BPF_CORE_READ(t, group_leader, start_boottime);
    h->uid = BPF_CORE_READ(t, cred, uid.val);
    h->pad = 0;
}

/* Hand a finished record to the ring buffer and count what became of it. Returns 0 always: a
 * tracepoint program's return value means nothing, and the callers return this directly.
 *
 * Two decisions are taken here, both from one question to the ring (how many bytes are waiting):
 * whether a file record may still use the ring, and whether to wake the reader. When the ring is
 * full bpf_ringbuf_output fails; the record is lost and counted under YE_ST_DROP + kind. */
static __always_inline int ye_submit(void *rec, __u32 len, __u8 kind)
{
    struct ye_cfg *c = ye_getcfg();
    __u64 fl = 0;

    if (c && (c->wake_bytes || c->file_limit)) {
        __u64 avail = bpf_ringbuf_query(&ye_events, BPF_RB_AVAIL_DATA);

        /* File records are the one class a single process can produce by the million. They
         * stop using the ring while part of it is still free, so a flood of them cannot push
         * out process, network or kernel records. */
        if (c->file_limit && kind >= YE_K_FILE_CREATE && kind <= YE_K_FILE_LAST && avail > c->file_limit) {
            ye_stat(YE_ST_DROP + kind);
            return 0;
        }
        /* Wake the reader once enough data is waiting instead of on every record. ye-kern
         * also polls on a timer, so a quiet period cannot strand records. */
        if (c->wake_bytes)
            fl = avail >= c->wake_bytes ? BPF_RB_FORCE_WAKEUP : BPF_RB_NO_WAKEUP;
    }
    if (bpf_ringbuf_output(&ye_events, rec, len, fl)) {
        ye_stat(YE_ST_DROP + kind);
        return 0;
    }
    ye_stat(YE_ST_SUBMIT + kind);
    return 0;
}

/* Finish a record that was built in a ye_buf: store its length in the header and submit it. The
 * and tells the verifier that the size is below YE_BUF. off cannot be YE_BUF or more, because
 * every writer checked for room before it moved off. */
static __always_inline int ye_finish(struct ye_buf *b, __u32 off, __u8 kind)
{
    struct ye_hdr *h = (void *)b->d;
    __u32 len = off & (YE_BUF - 1);

    h->len = len;
    return ye_submit(b, len, kind);
}

/* Records built on the stack. packed keeps the layout equal to the wire format; aligned(8)
 * and naturally aligned members keep the verifier's stack-alignment rule satisfied. Tail
 * padding is zero bytes, which parse as a padding field. */
#define YE_REC __attribute__((packed, aligned(8)))
struct ye_rec_notice { struct ye_hdr h; struct ye_tlv t; struct ye_notice n; } YE_REC;

/* The sensor telling user space about a process, with the process attached: who hit the rate
 * limit, whose syscall result did not come from the kernel. */
/* ye_notice and the ye_sc_* handlers are global (not static) functions on purpose: the
 * verifier checks a global function once, on its own, with unknown scalar arguments. As
 * static functions they were re-verified at every call site in every caller state, and the
 * syscall-exit program's verification grew with the product of its branches instead of the sum. */
/* code: one of YE_N_*. about: the record kind or the syscall class the notice concerns. The
 * record names the current task. It is built on the stack, so it does not disturb a record that
 * may be in progress in ye_scratch. */
__noinline int ye_notice(__u32 code, __u32 about)
{
    struct task_struct *t = (void *)bpf_get_current_task();
    struct ye_rec_notice r = {};

    ye_fill_hdr(&r.h, YE_K_NOTICE, t);
    r.h.len = sizeof(r);
    r.t.id = YE_F_NOTICE;
    r.t.len = sizeof(r.n);
    r.n.code = code;
    r.n.about = about;
    return ye_submit(&r, sizeof(r), YE_K_NOTICE);
}

/* Token bucket per process for the file module: a build or an unpack cannot flood the ring.
 * What it suppresses is counted and reported as SensorDropped, never hidden, and the process
 * that ran into the limit is named (at most once every 10 s). */
/* Returns 1 when the event may be written and 0 when it is suppressed.
 *
 * The bucket holds at most "burst" tokens, "rate" tokens are added per second, an event costs
 * one. The first event of a process creates its bucket, full, and is free. rate == 0 switches
 * the limit off.
 * The time since the last refill is capped at 10 s before it is multiplied by the rate, which
 * keeps the product inside 64 bits up to a rate of about 1.8 billion a second. "last" moves only
 * when at least one whole token was added, so short intervals add up instead of being rounded
 * away each time.
 * Nothing is locked. Threads of one process on several CPUs can race on the bucket; the worst
 * outcome is a few events more or fewer than the limit, which is not worth a lock on this path. */
static __always_inline int ye_rate_ok(__u32 tgid, __u8 kind)
{
    struct ye_cfg *c = ye_getcfg();
    if (!c || !c->rate)
        return 1;
    __u64 now = bpf_ktime_get_ns();
    struct ye_rl *r = bpf_map_lookup_elem(&ye_rate, &tgid);
    if (!r) {
        struct ye_rl n = { .last = now, .tokens = c->burst, .noticed = 0 };
        bpf_map_update_elem(&ye_rate, &tgid, &n, BPF_ANY);
        return 1;
    }
    __u64 dt = now - r->last;
    if (dt > 10000000000ULL)
        dt = 10000000000ULL;
    __u64 add = dt * c->rate / 1000000000ULL;
    __u64 tok = r->tokens;
    if (add) {
        tok += add;
        if (tok > c->burst)
            tok = c->burst;
        r->last = now;
    }
    if (!tok) {
        r->tokens = 0;
        ye_stat(YE_ST_RATE + kind);
        if (now - r->noticed > YE_NOTICE_EVERY_NS) {
            r->noticed = now;
            ye_notice(YE_N_RATE_LIMIT, kind);
        }
        return 0;
    }
    r->tokens = tok - 1;
    return 1;
}

/* ---- field writers ------------------------------------------------------------------- */

/* The field header at byte "off" of a record buffer. */
#define YE_TLV(b, off) ((struct ye_tlv *)&(b)->d[(off)])

/* Append a field of n bytes copied from src. n is a constant at every call (the size of a
 * structure), 64 at most, which is the room this checks for. Returns the new write position, or
 * off unchanged when the record is full. */
static __always_inline __u32 ye_put_raw(struct ye_buf *b, __u32 off, __u16 id, const void *src, __u32 n)
{
    if (off > YE_BUF - 4 - 64)
        return off;
    struct ye_tlv *t = YE_TLV(b, off);
    t->id = id;
    t->len = n;
    __builtin_memcpy(t + 1, src, n);
    return off + 4 + n;
}

/* YE_DEF_PUT_STR defines a function that appends a NUL-terminated string as a field. READ is the
 * helper that copies it (from kernel or from user memory), MAX the most bytes it may copy, the
 * NUL included. MAX has to be a power of two: the stored length is read back and and-ed with
 * MAX - 1 for the verifier (see ye_len).
 * The helper returns the number of bytes copied, NUL included, or a negative error. The field's
 * length leaves the NUL out. A failed read gives an empty field (length 0); the callers that
 * care test for that and set YE_FL_UFAULT.
 * The four functions: ye_put_kstr64 (terminal name), ye_put_kstr256 (interpreter), ye_put_kstr4k
 * (the file name given to exec), ye_put_ustr4k (a path string in the memory of the process). */
#define YE_DEF_PUT_STR(NAME, MAX, READ)                                                    \
    static __always_inline __u32 NAME(struct ye_buf *b, __u32 off, __u16 id, const void *p) \
    {                                                                                      \
        if (off > YE_BUF - 4 - (MAX))                                                      \
            return off;                                                                    \
        struct ye_tlv *t = YE_TLV(b, off);                                                 \
        long r = READ(t + 1, (MAX), p);                                                    \
        t->id = id;                                                                        \
        t->len = r > 0 ? r - 1 : 0;                                                        \
        return off + 4 + ye_len(t, (MAX) - 1);                                             \
    }
YE_DEF_PUT_STR(ye_put_kstr64, 64, bpf_probe_read_kernel_str)
YE_DEF_PUT_STR(ye_put_kstr256, 256, bpf_probe_read_kernel_str)
YE_DEF_PUT_STR(ye_put_kstr4k, 4096, bpf_probe_read_kernel_str)
YE_DEF_PUT_STR(ye_put_ustr4k, 4096, bpf_probe_read_user_str)

/* Walk dentry and mount parents up to the namespace root and write the names leaf first.
 * This is the kernel's own view of where the object is: it crosses mount points, ignores
 * what the process called the file, and cannot be raced from user space. */
/* The field: one byte of flags (YE_PF_*), then one segment per path component, leaf first, each
 * a length byte and that many bytes of name. User space reverses the order and joins with "/".
 * Limits: 64 components (YE_PATH_DEPTH), 255 bytes a name, 4095 bytes in all. Beyond any of them
 * the walk stops and YE_PF_TRUNC says the root end is missing.
 * A struct mount is not reached from its struct vfsmount through a pointer: the vfsmount is a
 * member of it. mnt_off is the offset of that member in the running kernel, and
 * (void *)mnt - mnt_off is what the kernel itself calls real_mount().
 * __noinline keeps one copy of the loop in the program instead of one per call. */
static __noinline __u32 ye_put_path(struct ye_buf *b, __u32 off, __u16 id, struct dentry *d, struct vfsmount *mnt)
{
    if (!b || off > YE_BUF - 4 - 1 - 4096 - 260)
        return off;
    struct ye_tlv *t = YE_TLV(b, off);
    __u8 *flags = (__u8 *)(t + 1);
    __u8 *seg = flags + 1;
    __u8 pf = 0;
    __u32 mnt_off = __builtin_preserve_field_info(((struct mount *)0)->mnt, BPF_FIELD_BYTE_OFFSET);
    int i;

    t->id = id;
    t->len = 0;
    if (!d || !mnt)
        goto done;
    for (i = 0; i < YE_PATH_DEPTH; i++) {
        /* w: how many bytes of segments are written so far, read back from the field (see ye_len). */
        __u32 w = ye_len(t, 0xFFF);
        struct dentry *root = BPF_CORE_READ(mnt, mnt_root);

        if (d == root) {                                /* top of this mount: step to its parent */
            struct mount *m = (void *)mnt - mnt_off;
            struct mount *pm = BPF_CORE_READ(m, mnt_parent);
            if (pm == m)
                break;                                  /* namespace root: done */
            d = BPF_CORE_READ(m, mnt_mountpoint);
            mnt = (void *)pm + mnt_off;
            continue;
        }
        /* Room for one more segment: the length byte, up to 255 bytes of name and the NUL the helper
         * writes after them. */
        if (w > 4095 - 257) {
            pf |= YE_PF_TRUNC;
            break;
        }
        struct dentry *parent = BPF_CORE_READ(d, d_parent);
        const unsigned char *name = BPF_CORE_READ(d, d_name.name);
        long r = bpf_probe_read_kernel_str(seg + w + 1, 256, name);
        if (r <= 0) {
            pf |= YE_PF_TRUNC;
            break;
        }
        /* r counts the NUL, the length byte does not. */
        seg[w] = r - 1;
        t->len = w + r;
        if (d == parent) {                              /* no parent and not a mount root */
            pf |= YE_PF_PSEUDO;
            break;
        }
        d = parent;
    }
    /* The loop ended before the walk reached the root. */
    if (i == YE_PATH_DEPTH)
        pf |= YE_PF_TRUNC;
done:;
    /* The flags byte counts as part of the field. */
    __u32 w = ye_len(t, 0xFFF);
    *flags = pf;
    t->len = w + 1;
    return off + 4 + 1 + w;
}

/* Append what identifies and describes a file: inode number and device (together unique on a
 * host), size, link count, mode, owner, and the magic number of its file system, which tells
 * tmpfs from ext4 from overlayfs. All of it is read from the inode the kernel holds, none of it
 * through a path. */
static __always_inline __u32 ye_put_inode(struct ye_buf *b, __u32 off, __u16 id, struct inode *ino)
{
    struct ye_ino v = {};
    struct super_block *sb = BPF_CORE_READ(ino, i_sb);

    v.ino = BPF_CORE_READ(ino, i_ino);
    v.size = BPF_CORE_READ(ino, i_size);
    v.mode = BPF_CORE_READ(ino, i_mode);
    v.nlink = BPF_CORE_READ(ino, i_nlink);
    v.uid = BPF_CORE_READ(ino, i_uid.val);
    v.gid = BPF_CORE_READ(ino, i_gid.val);
    v.dev = BPF_CORE_READ(sb, s_dev);
    v.magic = BPF_CORE_READ(sb, s_magic);
    return ye_put_raw(b, off, id, &v, sizeof(v));
}

/* The eight user and group ids of a task: real, saved, effective and file system. */
static __always_inline void ye_read_creds(struct task_struct *t, struct ye_creds *c)
{
    const struct cred *cr = BPF_CORE_READ(t, cred);

    c->uid = BPF_CORE_READ(cr, uid.val);
    c->gid = BPF_CORE_READ(cr, gid.val);
    c->suid = BPF_CORE_READ(cr, suid.val);
    c->sgid = BPF_CORE_READ(cr, sgid.val);
    c->euid = BPF_CORE_READ(cr, euid.val);
    c->egid = BPF_CORE_READ(cr, egid.val);
    c->fsuid = BPF_CORE_READ(cr, fsuid.val);
    c->fsgid = BPF_CORE_READ(cr, fsgid.val);
}

/* The file object behind descriptor n of task t, or NULL. The descriptor table is read as it
 * is: no lock, no reference. The pointers stay valid for this run of the program, which is all
 * they are used for. Another thread can close or replace the descriptor between the system call
 * and this lookup, which is why every handler checks that the object it finds is of the kind
 * the call creates (see ye_sc_memfd). */
static __always_inline struct file *ye_fd_file(struct task_struct *t, long n)
{
    struct fdtable *fdt = BPF_CORE_READ(t, files, fdt);
    struct file **arr;
    struct file *f = 0;

    if (n < 0 || (__u64)n >= BPF_CORE_READ(fdt, max_fds))
        return 0;
    arr = BPF_CORE_READ(fdt, fd);
    bpf_probe_read_kernel(&f, sizeof(f), arr + n);
    return f;
}

/* Everything that describes a process image, shared by exec and the startup snapshot.
 * No branches on optional parts: a missing tty or mm reads as empty, so the verifier keeps
 * a single state through both path walks. */
/* Fields, in this order: YE_F_IDS (parent, audit login uid and session, credentials), YE_F_COMM,
 * YE_F_TTY, YE_F_EXE_INO, YE_F_CWD, YE_F_EXE_PATH. loginuid and sessionid exist only in kernels
 * built with audit support; 0xffffffff is the kernel's own value for "not set". */
static __always_inline __u32 ye_put_proc(struct ye_buf *b, __u32 off, struct task_struct *p, struct mm_struct *mm)
{
    struct ye_ids ids = {};
    char comm[16] = {};
    struct tty_struct *tty = BPF_CORE_READ(p, signal, tty);
    struct file *exe = BPF_CORE_READ(mm, exe_file);

    /* real_parent: the process that will be told about the exit, not a tracer that has attached. */
    ids.ppid = BPF_CORE_READ(p, real_parent, tgid);
    ids.loginuid = 0xffffffff;
    ids.sessionid = 0xffffffff;
    if (bpf_core_field_exists(p->loginuid)) {
        ids.loginuid = BPF_CORE_READ(p, loginuid.val);
        ids.sessionid = BPF_CORE_READ(p, sessionid);
    }
    ye_read_creds(p, &ids.c);
    off = ye_put_raw(b, off, YE_F_IDS, &ids, sizeof(ids));
    bpf_probe_read_kernel(comm, sizeof(comm), &p->comm);
    off = ye_put_raw(b, off, YE_F_COMM, comm, sizeof(comm));
    off = ye_put_kstr64(b, off, YE_F_TTY, &tty->name);
    off = ye_put_inode(b, off, YE_F_EXE_INO, BPF_CORE_READ(exe, f_inode));
    off = ye_put_path(b, off, YE_F_CWD, BPF_CORE_READ(p, fs, pwd.dentry), BPF_CORE_READ(p, fs, pwd.mnt));
    off = ye_put_path(b, off, YE_F_EXE_PATH, BPF_CORE_READ(exe, f_path.dentry), BPF_CORE_READ(exe, f_path.mnt));
    return off;
}

/* ---- process module ------------------------------------------------------------------ */

/* ye_exec: a program was started. The tracepoint fires inside execve after the point of no
 * return: the new image is in place and a failed exec never gets here. p is the task (the
 * current one), bprm what is being executed.
 * One record: the process image (ye_put_proc), the path as the caller named it (YE_F_FILENAME),
 * the file the kernel loaded in the end (YE_F_INTERP: the interpreter when the target was a
 * script), the length of all the arguments and the first 4095 bytes of them. */
SEC("tp_btf/sched_process_exec")
int BPF_PROG(ye_exec, struct task_struct *p, int old_pid, struct linux_binprm *bprm)
{
    struct ye_buf *b = ye_scratch_get();
    if (!b)
        return 0;
    struct ye_hdr *h = (void *)b->d;
    struct mm_struct *mm = BPF_CORE_READ(p, mm);
    __u32 off = sizeof(*h);

    ye_fill_hdr(h, YE_K_EXEC, p);
    off = ye_put_proc(b, off, p, mm);
    off = ye_put_kstr4k(b, off, YE_F_FILENAME, BPF_CORE_READ(bprm, filename));
    off = ye_put_kstr256(b, off, YE_F_INTERP, BPF_CORE_READ(bprm, interp));

    /* argv as the kernel copied it onto the new stack. The process can overwrite it later
     * (ATT&CK T1036.011); this is the one moment it is trustworthy. */
    /* Room for the length field (4 + 4 bytes) and the largest argument field (4 + 4096).
     * mm->arg_start to arg_end is where the kernel put the argument strings on the new stack, one
     * after the other, each ended by a NUL. */
    if (off <= YE_BUF - 4 - 4096 - 8) {
        unsigned long s = BPF_CORE_READ(mm, arg_start), e = BPF_CORE_READ(mm, arg_end);
        __u64 n = e > s ? e - s : 0;
        __u32 full = n > 0xffffffffULL ? 0xffffffff : n;

        off = ye_put_raw(b, off, YE_F_ARGV_LEN, &full, sizeof(full));
        struct ye_tlv *t = YE_TLV(b, off);
        /* Longer than the capture limit: keep the first 4095 bytes and say so. YE_F_ARGV_LEN, written
         * above, has the real length. */
        if (n > 4095) {
            n = 4095;
            h->flags |= YE_FL_ARGV_TRUNC;
        }
        t->id = YE_F_ARGV;
        t->len = n;
        /* If the copy fails the record goes out without arguments, and YE_FL_UFAULT tells user space
         * that this is not a program started without any. */
        if (bpf_probe_read_user(t + 1, ye_len(t, 0xFFF), (void *)s)) {
            t->len = 0;
            h->flags |= YE_FL_UFAULT;
        }
        off += 4 + ye_len(t, 0xFFF);
    }
    return ye_finish(b, off, YE_K_EXEC);
}

/* The fork record: fixed size, built on the stack. */
struct ye_rec_fork { struct ye_hdr h; struct ye_tlv t; struct ye_child c; } YE_REC;

/* ye_fork: a new process. Reported at the end of the kernel's fork; a new thread is skipped.
 * The header names the forking process. YE_F_CHILD carries the child's process id, its parent
 * as the kernel has it (not the forker when CLONE_PARENT was used) and its start time, which
 * with the process id is its key. User space creates the child's entry from this and writes no
 * event: the event for a new program is the exec. */
SEC("tp_btf/sched_process_fork")
int BPF_PROG(ye_fork, struct task_struct *parent, struct task_struct *child)
{
    struct ye_rec_fork r = {};

    if (BPF_CORE_READ(child, pid) != BPF_CORE_READ(child, tgid))
        return 0;                                       /* a new thread, not a new process */
    ye_fill_hdr(&r.h, YE_K_FORK, parent);
    r.h.len = sizeof(r);
    r.t.id = YE_F_CHILD;
    r.t.len = sizeof(r.c);
    r.c.tgid = BPF_CORE_READ(child, tgid);
    r.c.ppid = BPF_CORE_READ(child, real_parent, tgid);
    __u64 st = BPF_CORE_READ(child, start_boottime);
    r.c.start_lo = st;
    r.c.start_hi = st >> 32;
    return ye_submit(&r, sizeof(r), YE_K_FORK);
}

/* The exit record. */
struct ye_rec_exit { struct ye_hdr h; struct ye_tlv t; __u32 code; } YE_REC;

/* ye_exit: a process ended. The tracepoint fires for every thread that exits; signal->live
 * counts the threads of the process that are still alive, so this reports once, with the last
 * one. code is the wait status: the exit code in bits 8 to 15, or the number of the signal that
 * ended the process in the low 7 bits with 0x80 for a core dump. */
SEC("tp_btf/sched_process_exit")
int BPF_PROG(ye_exit, struct task_struct *p)
{
    struct ye_rec_exit r = {};

    if (BPF_CORE_READ(p, signal, live.counter) != 0)
        return 0;                                       /* other threads are still running */
    ye_fill_hdr(&r.h, YE_K_EXIT, p);
    r.h.len = sizeof(r);
    r.t.id = YE_F_EXIT;
    r.t.len = sizeof(r.code);
    r.code = BPF_CORE_READ(p, exit_code);
    return ye_submit(&r, sizeof(r), YE_K_EXIT);
}

/* Startup snapshot: one record per existing process, so events from programs that were
 * already running are attributed correctly. Sleepable, so it can copy another task's argv;
 * it has its own buffer because the per-CPU scratch is not safe across a sleep. */
/* ctx->task is every task in turn and NULL once at the end. Only thread group leaders are
 * reported: one record a process. A kernel thread has no address space (mm is NULL): the record
 * says YE_FL_KTHREAD and the image fields read as empty.
 * bpf_copy_from_user_task (Linux 5.18) reads the memory of another process and may sleep, hence
 * "iter.s". When the arguments cannot be read although their length is not 0, the record says
 * so (YE_FL_UFAULT). */
SEC("iter.s/task")
int ye_snap(struct bpf_iter__task *ctx)
{
    struct task_struct *p = ctx->task;
    __u32 z = 0;

    if (!p || BPF_CORE_READ(p, pid) != BPF_CORE_READ(p, tgid))
        return 0;
    struct ye_buf *b = bpf_map_lookup_elem(&ye_snapbuf, &z);
    if (!b)
        return 0;
    struct ye_hdr *h = (void *)b->d;
    struct mm_struct *mm = BPF_CORE_READ(p, mm);
    __u32 off = sizeof(*h);

    ye_fill_hdr(h, YE_K_SNAP, p);
    if (!mm)
        h->flags |= YE_FL_KTHREAD;
    off = ye_put_proc(b, off, p, mm);
    if (off <= YE_BUF - 4 - 4096 - 8) {
        unsigned long s = BPF_CORE_READ(mm, arg_start), e = BPF_CORE_READ(mm, arg_end);
        __u64 n = e > s ? e - s : 0;
        __u32 full = n > 0xffffffffULL ? 0xffffffff : n;

        off = ye_put_raw(b, off, YE_F_ARGV_LEN, &full, sizeof(full));
        struct ye_tlv *t = YE_TLV(b, off);
        if (n > 4095) {
            n = 4095;
            h->flags |= YE_FL_ARGV_TRUNC;
        }
        t->id = YE_F_ARGV;
        t->len = n;
        if (bpf_copy_from_user_task(t + 1, ye_len(t, 0xFFF), (void *)s, p, 0)) {
            t->len = 0;
            if (full)
                h->flags |= YE_FL_UFAULT;
        }
        off += 4 + ye_len(t, 0xFFF);
    }
    return ye_finish(b, off, YE_K_SNAP);
}

/* The same snapshot for kernels without bpf_copy_from_user_task (before 5.18): everything
 * except argv, which yelloweyed then reads from /proc. ye-kern loads one of the two. */
/* YE_FL_NOARGV is what tells yelloweyed to read the command line from /proc. */
SEC("iter/task")
int ye_snap_lite(struct bpf_iter__task *ctx)
{
    struct task_struct *p = ctx->task;
    __u32 z = 0;

    if (!p || BPF_CORE_READ(p, pid) != BPF_CORE_READ(p, tgid))
        return 0;
    struct ye_buf *b = bpf_map_lookup_elem(&ye_snapbuf, &z);
    if (!b)
        return 0;
    struct ye_hdr *h = (void *)b->d;
    struct mm_struct *mm = BPF_CORE_READ(p, mm);
    __u32 off = sizeof(*h);

    ye_fill_hdr(h, YE_K_SNAP, p);
    h->flags |= mm ? YE_FL_NOARGV : YE_FL_KTHREAD;
    off = ye_put_proc(b, off, p, mm);
    return ye_finish(b, off, YE_K_SNAP);
}

/* ---- file and kernel modules: one program on syscall exit ----------------------------- */

/* YE_F_ROOT, written only for a process whose root directory is not the root of its mount
 * namespace, which is what chroot(2) produces. The kernel resolves a path string from the
 * process root; the paths ye_put_path writes start at the namespace root. User space needs this
 * field to make the first kind mean the same as the second. */
static __always_inline __u32 ye_put_root(struct ye_buf *b, __u32 off, struct task_struct *t)
{
    struct dentry *rd = BPF_CORE_READ(t, fs, root.dentry);
    struct vfsmount *rm = BPF_CORE_READ(t, fs, root.mnt);
    __u32 mnt_off = __builtin_preserve_field_info(((struct mount *)0)->mnt, BPF_FIELD_BYTE_OFFSET);
    struct mount *m = (void *)rm - mnt_off;

    if (rd == BPF_CORE_READ(rm, mnt_root) && BPF_CORE_READ(m, mnt_parent) == m)
        return off;                                     /* not a chroot */
    return ye_put_path(b, off, YE_F_ROOT, rd, rm);
}

/* A path the process passed as a string, plus what is needed to make it absolute. */
/* id: the field for the string. base_id: the field for the directory a relative string starts
 * from. dfd: the directory descriptor the call was given, YE_AT_FDCWD for the current directory.
 * An absolute string needs no base. For a relative one the base is the current directory or the
 * directory open at dfd, either one read from kernel objects.
 * A string that cannot be read (the process may have unmapped it since) leaves an empty field
 * and sets YE_FL_UFAULT. The string is read here, at syscall exit, a second time after the
 * kernel read it: a process that changes it in between makes the two differ. That is why user
 * space labels these names as strings the process passed (PathSource "syscall_arg") and not as
 * facts from the kernel. */
static __always_inline __u32 ye_put_upath(struct ye_buf *b, __u32 off, struct task_struct *t,
                                          __u16 id, __u16 base_id, long dfd, __u64 uptr)
{
    if (off > YE_BUF - 4 - 4096)
        return off;
    struct ye_tlv *pt = YE_TLV(b, off);
    __u8 first = 0;

    off = ye_put_ustr4k(b, off, id, (void *)uptr);
    if (ye_len(pt, 0xFFF) == 0)
        ((struct ye_hdr *)b->d)->flags |= YE_FL_UFAULT;
    else
        first = *(__u8 *)(pt + 1);
    if (first == '/')
        return off;
    if ((int)dfd == YE_AT_FDCWD)
        return ye_put_path(b, off, base_id, BPF_CORE_READ(t, fs, pwd.dentry), BPF_CORE_READ(t, fs, pwd.mnt));
    struct file *f = ye_fd_file(t, (int)dfd);
    return ye_put_path(b, off, base_id, BPF_CORE_READ(f, f_path.dentry), BPF_CORE_READ(f, f_path.mnt));
}

/* hf: header flags worked out by the dispatcher (32-bit entry, unchecked result) */
/* Start a record for the current system call in this CPU's scratch buffer. NULL only when the
 * map lookup fails, which cannot happen and which the verifier still wants handled. */
static __always_inline struct ye_buf *ye_begin(__u8 kind, struct task_struct *t, __u32 hf)
{
    struct ye_buf *b = ye_scratch_get();
    if (!b)
        return 0;
    struct ye_hdr *h = (void *)b->d;
    ye_fill_hdr(h, kind, t);
    h->flags |= hf;
    return b;
}

/* open, openat, creat, openat2: report only when this call created the file. The check is
 * on the opened file object (FMODE_CREATED), so O_CREAT on an existing file is silent and
 * the path cannot be swapped under us. */
/* sure: the flags the kernel was given (O_CREAT|O_EXCL) mean a successful call created a file,
 * whatever the descriptor holds by the time this runs. */
__noinline int ye_sc_open(long ret, __u32 hf, __u32 sure)
{
    struct task_struct *t = (void *)bpf_get_current_task();
    struct file *f = ye_fd_file(t, ret);
    __u32 fl = BPF_CORE_READ(f, f_flags);

    /* A file created with O_TMPFILE has no FMODE_CREATED; its open flags say what it is. */
    if (f && (fl & YE_O_TMPFILE))
        hf |= YE_FL_UNNAMED;
    else if (!f || !(BPF_CORE_READ(f, f_mode) & YE_FMODE_CREATED)) {
        if (!sure)
            return 0;                                   /* an existing file was opened: not an event */
        /* A file was created, and the descriptor that should hold it holds something else or
         * nothing: another thread got to it first. The file cannot be named any more; the
         * process that arranged this can. */
        ye_stat(YE_ST_MISMATCH);
        if (!ye_rate_ok(BPF_CORE_READ(t, tgid), YE_K_FILE_CREATE))
            return 0;                                   /* counted above; the per-process limit also caps these notices */
        return ye_notice(YE_N_MISMATCH, YE_K_FILE_CREATE);
    }
    /* The limit is asked before any work is done for the record. */
    if (!ye_rate_ok(BPF_CORE_READ(t, tgid), YE_K_FILE_CREATE))
        return 0;
    struct ye_buf *b = ye_begin(YE_K_FILE_CREATE, t, hf);
    if (!b)
        return 0;
    __u32 off = sizeof(struct ye_hdr);

    /* The inode, the open flags as the file object has them, and the path from its dentry. */
    off = ye_put_inode(b, off, YE_F_PATH_INO, BPF_CORE_READ(f, f_inode));
    off = ye_put_raw(b, off, YE_F_FLAGS, &fl, sizeof(fl));
    off = ye_put_path(b, off, YE_F_PATH, BPF_CORE_READ(f, f_path.dentry), BPF_CORE_READ(f, f_path.mnt));
    return ye_finish(b, off, YE_K_FILE_CREATE);
}

/* unlink, unlinkat, chmod, fchmodat: the object is gone or was never opened, so the name is
 * the string the process passed. */
/* kind: YE_K_FILE_DELETE or YE_K_FILE_CHMOD. dfd and upath: as the call was given them, dfd
 * being YE_AT_FDCWD for the forms without one. mode: the new mode for chmod, otherwise 0. */
__noinline int ye_sc_path1(__u32 kind, long dfd, __u64 upath, __u32 mode, __u32 hf)
{
    struct task_struct *t = (void *)bpf_get_current_task();

    if (!ye_rate_ok(BPF_CORE_READ(t, tgid), kind))
        return 0;
    struct ye_buf *b = ye_begin(kind, t, hf);
    if (!b)
        return 0;
    __u32 off = sizeof(struct ye_hdr);

    off = ye_put_raw(b, off, YE_F_MODE, &mode, sizeof(mode));
    off = ye_put_upath(b, off, t, YE_F_UPATH, YE_F_BASE, dfd, upath);
    off = ye_put_root(b, off, t);
    return ye_finish(b, off, kind);
}

/* rename and link: two names, both strings the process passed. A BPF function takes at most
 * five arguments, so the record kind and the header flags travel in one (YE_KH). */
#define YE_KH(kind, hf) ((kind) | ((hf) << 8))
__noinline int ye_sc_path2(__u32 kh, long odfd, __u64 opath, long ndfd, __u64 npath)
{
    struct task_struct *t = (void *)bpf_get_current_task();
    __u32 kind = kh & 0xff, hf = kh >> 8;

    if (!ye_rate_ok(BPF_CORE_READ(t, tgid), kind))
        return 0;
    struct ye_buf *b = ye_begin(kind, t, hf);
    if (!b)
        return 0;
    __u32 off = sizeof(struct ye_hdr);

    off = ye_put_upath(b, off, t, YE_F_UPATH, YE_F_BASE, odfd, opath);
    off = ye_put_upath(b, off, t, YE_F_UPATH2, YE_F_BASE2, ndfd, npath);
    off = ye_put_root(b, off, t);
    return ye_finish(b, off, kind);
}

/* symlink: the target is free text and is kept as written; the link's own name is a path. */
__noinline int ye_sc_symlink(__u64 target, long ndfd, __u64 npath, __u32 hf)
{
    struct task_struct *t = (void *)bpf_get_current_task();

    if (!ye_rate_ok(BPF_CORE_READ(t, tgid), YE_K_FILE_SYMLINK))
        return 0;
    struct ye_buf *b = ye_begin(YE_K_FILE_SYMLINK, t, hf);
    if (!b)
        return 0;
    __u32 off = sizeof(struct ye_hdr);

    off = ye_put_ustr4k(b, off, YE_F_NAME, (void *)target);
    off = ye_put_upath(b, off, t, YE_F_UPATH, YE_F_BASE, ndfd, npath);
    off = ye_put_root(b, off, t);
    return ye_finish(b, off, YE_K_FILE_SYMLINK);
}

/* fchmod: an fd exists, so the name comes from the file object. */
/* A descriptor that is gone by the time this runs gives no event and no notice: the fchmod
 * succeeded, but nothing is left here that could name the file. */
__noinline int ye_sc_fchmod(long fd, __u32 mode, __u32 hf)
{
    struct task_struct *t = (void *)bpf_get_current_task();
    struct file *f = ye_fd_file(t, fd);

    if (!f)
        return 0;
    if (!ye_rate_ok(BPF_CORE_READ(t, tgid), YE_K_FILE_CHMOD))
        return 0;
    struct ye_buf *b = ye_begin(YE_K_FILE_CHMOD, t, hf);
    if (!b)
        return 0;
    __u32 off = sizeof(struct ye_hdr);

    off = ye_put_raw(b, off, YE_F_MODE, &mode, sizeof(mode));
    off = ye_put_inode(b, off, YE_F_PATH_INO, BPF_CORE_READ(f, f_inode));
    off = ye_put_path(b, off, YE_F_PATH, BPF_CORE_READ(f, f_path.dentry), BPF_CORE_READ(f, f_path.mnt));
    return ye_finish(b, off, YE_K_FILE_CHMOD);
}

/* memfd_create: the returned fd should hold a memfd. An fd number is a name too: another
 * thread can close or replace it before this runs, and seccomp can invent the return value.
 * So the object is checked, and a mismatch is reported as one instead of being named after
 * whatever sits at that number. */
__noinline int ye_sc_memfd(long fd, __u32 flags, __u32 hf)
{
    struct task_struct *t = (void *)bpf_get_current_task();
    struct file *f = ye_fd_file(t, fd);
    struct ye_buf *b = ye_begin(YE_K_MEMFD, t, hf);
    if (!b)
        return 0;
    struct ye_hdr *h = (void *)b->d;
    __u32 off = sizeof(*h);
    unsigned long magic = BPF_CORE_READ(f, f_inode, i_sb, s_magic);
    __u64 nm = 0;

    /* The first six bytes of the object's name, as one integer (YE_NAME_MEMFD). */
    bpf_probe_read_kernel(&nm, 6, BPF_CORE_READ(f, f_path.dentry, d_name.name));
    off = ye_put_raw(b, off, YE_F_FLAGS, &flags, sizeof(flags));
    if (!f || nm != YE_NAME_MEMFD || (magic != YE_TMPFS_MAGIC && magic != YE_HUGETLBFS_MAGIC)) {
        h->flags |= YE_FL_OBJ_MISMATCH;
        return ye_finish(b, off, YE_K_MEMFD);
    }
    off = ye_put_inode(b, off, YE_F_PATH_INO, BPF_CORE_READ(f, f_inode));
    off = ye_put_path(b, off, YE_F_PATH, BPF_CORE_READ(f, f_path.dentry), BPF_CORE_READ(f, f_path.mnt));
    return ye_finish(b, off, YE_K_MEMFD);
}

/* Fixed-size records, built on the stack, one per kind: a header, then field headers and values
 * laid out as on the wire. A field header whose id stays 0 is padding to the reader, which is
 * how an optional field (the tracee in ye_rec_ptrace) is left out. */
struct ye_rec_ptrace { struct ye_hdr h; struct ye_tlv t1; __u32 target; struct ye_tlv t2; __u32 req; struct ye_tlv t3; struct ye_child tk; } YE_REC;
struct ye_rec_cred { struct ye_hdr h; struct ye_tlv t; struct ye_creds c; } YE_REC;
struct ye_rec_prog { struct ye_hdr h; struct ye_tlv t1; struct ye_prog p; struct ye_tlv t2; char name[16]; } YE_REC;
struct ye_rec_tcp { struct ye_hdr h; struct ye_tlv t1; struct ye_sock s; struct ye_tlv t2; __s32 err; } YE_REC;
struct ye_rec_kmod { struct ye_hdr h; struct ye_tlv t; char name[56]; } YE_REC;

/* ptrace attach, seize and traceme: a tracer relationship was created. req: the request. target:
 * the process id argument as the caller wrote it. For TRACEME it means nothing: the tracer is
 * the caller's parent. */
__noinline int ye_sc_ptrace(__u32 req, __u32 target, __u32 hf)
{
    struct task_struct *t = (void *)bpf_get_current_task();
    struct ye_rec_ptrace r = {};

    ye_fill_hdr(&r.h, YE_K_PTRACE, t);
    r.h.flags |= hf;
    r.h.len = sizeof(r);
    r.t1.id = YE_F_TARGET;
    r.t1.len = sizeof(r.target);
    r.target = target;
    r.t2.id = YE_F_REQUEST;
    r.t2.len = sizeof(r.req);
    r.req = req;
    /* The pid argument is a number in the caller's pid namespace. The kernel has just linked
     * the tracee at the head of the caller's ptraced list: take the target from that task. */
    if (req != YE_PTRACE_TRACEME) {
        __u32 poff = __builtin_preserve_field_info(((struct task_struct *)0)->ptraced, BPF_FIELD_BYTE_OFFSET);
        __u32 eoff = __builtin_preserve_field_info(((struct task_struct *)0)->ptrace_entry, BPF_FIELD_BYTE_OFFSET);
        struct list_head *first = BPF_CORE_READ(t, ptraced.next);
        struct task_struct *tracee = (void *)first - eoff;

        /* Only when the list is not empty (its head does not point at itself) and the task found there
         * is traced by the caller is that task reported, as YE_F_PROC. */
        if (first && (void *)first != (void *)t + poff && BPF_CORE_READ(tracee, parent) == t) {
            __u64 st = BPF_CORE_READ(tracee, group_leader, start_boottime);

            r.t3.id = YE_F_PROC;
            r.t3.len = sizeof(r.tk);
            r.tk.tgid = BPF_CORE_READ(tracee, tgid);
            r.tk.ppid = BPF_CORE_READ(tracee, pid);     /* the traced thread */
            r.tk.start_lo = st;
            r.tk.start_hi = st >> 32;
        }
    }
    return ye_submit(&r, sizeof(r), YE_K_PTRACE);
}

/* set*id family: report the credentials the task has now. Userspace compares them with
 * what it knew and emits CredentialsChanged only on a real change. */
__noinline int ye_sc_cred(__u32 hf)
{
    struct task_struct *t = (void *)bpf_get_current_task();
    struct ye_rec_cred r = {};

    ye_fill_hdr(&r.h, YE_K_CRED, t);
    r.h.flags |= hf;
    r.h.len = sizeof(r);
    r.t.id = YE_F_CREDS;
    r.t.len = sizeof(r.c);
    ye_read_creds(t, &r.c);
    return ye_submit(&r, sizeof(r), YE_K_CRED);
}

/* bpf(BPF_PROG_LOAD): the returned fd's private data is the loaded program. */
__noinline int ye_sc_bpf(long ret, __u32 hf)
{
    struct task_struct *t = (void *)bpf_get_current_task();
    struct file *f = ye_fd_file(t, ret);
    struct ye_rec_prog r = {};

    unsigned long magic = BPF_CORE_READ(f, f_inode, i_sb, s_magic);
    __u64 nm = 0;

    /* The first eight bytes of the object's name (YE_NAME_BPFPROG). */
    bpf_probe_read_kernel(&nm, 8, BPF_CORE_READ(f, f_path.dentry, d_name.name));
    ye_fill_hdr(&r.h, YE_K_BPF_LOAD, t);
    r.h.flags |= hf;
    r.h.len = sizeof(r);
    if (!f || magic != YE_ANON_INODE_MAGIC || nm != YE_NAME_BPFPROG) {
        r.h.flags |= YE_FL_OBJ_MISMATCH;                /* private_data is not a bpf_prog: do not read it as one */
        return ye_submit(&r, sizeof(r), YE_K_BPF_LOAD);
    }
    struct bpf_prog *prog = BPF_CORE_READ(f, private_data);
    struct bpf_prog_aux *aux = BPF_CORE_READ(prog, aux);

    r.t1.id = YE_F_PROG;
    r.t1.len = sizeof(r.p);
    r.p.id = BPF_CORE_READ(aux, id);
    r.p.type = BPF_CORE_READ(prog, type);
    r.t2.id = YE_F_NAME;
    r.t2.len = sizeof(r.name);
    bpf_probe_read_kernel(r.name, sizeof(r.name), &aux->name);
    return ye_submit(&r, sizeof(r), YE_K_BPF_LOAD);
}

/* Local and remote address and port, from the socket itself. skc_num is the local port in host
 * byte order, skc_dport the remote port in network order. An IPv4 address fills the first four
 * bytes of a 16-byte field; user space goes by the family. */
static __always_inline void ye_tuple(struct sock *sk, struct ye_sock *s, __u16 fam)
{
    s->family = fam;
    s->lport = BPF_CORE_READ(sk, __sk_common.skc_num);
    s->rport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
    if (fam == YE_AF_INET) {
        __be32 l = BPF_CORE_READ(sk, __sk_common.skc_rcv_saddr), r = BPF_CORE_READ(sk, __sk_common.skc_daddr);
        __builtin_memcpy(s->laddr, &l, 4);
        __builtin_memcpy(s->raddr, &r, 4);
    } else {
        BPF_CORE_READ_INTO(&s->laddr, sk, __sk_common.skc_v6_rcv_saddr);
        BPF_CORE_READ_INTO(&s->raddr, sk, __sk_common.skc_v6_daddr);
    }
}

/* accept, accept4: the returned fd is the connected socket; the caller is the acceptor. */
__noinline int ye_sc_accept(long ret, __u32 hf)
{
    struct task_struct *t = (void *)bpf_get_current_task();
    struct file *f = ye_fd_file(t, ret);
    struct ye_rec_tcp r = {};

    if (!f || BPF_CORE_READ(f, f_inode, i_sb, s_magic) != YE_SOCKFS_MAGIC) {
        ye_stat(YE_ST_MISMATCH);                        /* closed or replaced by another thread already */
        return ye_notice(YE_N_MISMATCH, YE_K_TCP_ACCEPT);
    }
    struct socket *sock = BPF_CORE_READ(f, private_data);
    struct sock *sk = BPF_CORE_READ(sock, sk);
    __u16 fam = BPF_CORE_READ(sk, __sk_common.skc_family);

    /* Sockets of other families and protocols (unix, UDP, netlink) are not reported. */
    if ((fam != YE_AF_INET && fam != YE_AF_INET6) || BPF_CORE_READ(sk, sk_protocol) != YE_IPPROTO_TCP)
        return 0;
    ye_fill_hdr(&r.h, YE_K_TCP_ACCEPT, t);
    r.h.flags |= hf;
    r.h.len = sizeof(r);
    r.t1.id = YE_F_SOCK;
    r.t1.len = sizeof(r.s);
    ye_tuple(sk, &r.s, fam);
    r.t2.id = YE_F_ERR;
    r.t2.len = sizeof(r.err);
    return ye_submit(&r, sizeof(r), YE_K_TCP_ACCEPT);
}

/* Which class of syscall is this, if any? Two direct loads and one inlined array lookup. */
/* nr: the system call number without the x32 bit. *compat is set when the call came in through
 * the 32-bit entry of a 64-bit kernel (int 0x80 or sysenter from a 32-bit program). Those calls
 * are numbered differently, hence the second table. The kernel marks such a call in
 * thread_info.status (TS_COMPAT) while it serves it; where the kernel has no such member,
 * bpf_core_field_exists() removes the test when the program is loaded.
 * cur comes from bpf_get_current_task_btf(), a pointer the verifier trusts, so its members are
 * read directly. */
static __always_inline __u32 ye_class(struct task_struct *cur, __u32 nr, __u32 *compat)
{
    __u8 *cls;

    *compat = 0;
    if (bpf_core_field_exists(cur->thread_info.status))
        *compat = cur->thread_info.status & YE_TS_COMPAT;
    if (*compat)
        cls = bpf_map_lookup_elem(&ye_sys32, &nr);
    else
        cls = bpf_map_lookup_elem(&ye_sys, &nr);
    return cls ? *cls : 0;
}

/* Classes whose event rests on the return value alone: there is no kernel object to check. */
/* These are unlink, rename, chmod, link, symlink (each with its "at" forms, and fchmod) and
 * ptrace. The other classes leave something that can be looked at: a descriptor whose object is
 * checked (open, memfd_create, accept, bpf) or the credentials themselves (the set*id calls). */
static __always_inline int ye_result_only(__u32 cls)
{
    return (cls >= YE_SC_UNLINK && cls <= YE_SC_FCHMODAT) || cls == YE_SC_PTRACE || (cls >= YE_SC_LINK && cls <= YE_SC_SYMLINKAT);
}

/* Optional (--verify-entry). seccomp can make a syscall return 0 without running it
 * (SECCOMP_RET_ERRNO with errno 0). The exit tracepoint still fires for such a call; the
 * entry tracepoint, which sits after seccomp, does not. So an exit with no entry is a result
 * the process gave itself, and its event would be a forgery. */
/* ye_sys_enter marks the thread as having entered system call nr. The mark is nr + 1, so that 0
 * means "no mark". */
SEC("tp_btf/sys_enter")
int BPF_PROG(ye_sys_enter, struct pt_regs___x86 *regs, long id)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    __u32 nr = id & ~0x40000000UL, compat;
    __u32 cls = ye_class(cur, nr, &compat);

    if (!ye_result_only(cls))
        return 0;
    __u32 *m = bpf_task_storage_get(&ye_entered, cur, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (m)
        *m = nr + 1;
    return 0;
}

/* ye_sys_exit: one program for the file module, the kernel module's memfd, ptrace, credential
 * and BPF-load events, and accepted connections. regs: the saved user registers of the call.
 * ret: its return value.
 * Steps: find the class of the call (most runs end there); for a class that rests on the return
 * value, check the entry mark or set YE_FL_FILTERED; take the arguments from the registers the
 * entry used; call the handler of the class, and only for a call that succeeded. */
SEC("tp_btf/sys_exit")
int BPF_PROG(ye_sys_exit, struct pt_regs___x86 *regs, long ret)
{
    /* Hot path: this runs after every syscall on the host. */
    struct task_struct *cur = bpf_get_current_task_btf();
    __u32 nr = regs->orig_ax & ~0x40000000UL;           /* x32 numbers carry this bit */
    __u32 compat;
    __u32 cls = ye_class(cur, nr, &compat);

    if (!cls)
        return 0;
    /* hf collects the header flags for the record the handler will write. */
    __u32 hf = compat ? YE_FL_COMPAT : 0;
    if (ye_result_only(cls)) {
        struct ye_cfg *c = ye_getcfg();

        if (c && (c->flags & YE_CFG_VERIFY_ENTRY)) {
            /* Always consume the mark, also on failure: a leftover mark from a failed call
             * would vouch for a later forged one. */
            __u32 *m = bpf_task_storage_get(&ye_entered, cur, 0, 0);
            __u32 seen = m ? *m : 0;

            if (m)
                *m = 0;
            if (ret == 0 && seen != nr + 1) {
                ye_stat(YE_ST_SKIPPED);
                return ye_notice(YE_N_SKIPPED, cls);
            }
        } else {
            /* Not checking entries: at least say when the caller is in a position to invent
             * the result (a seccomp filter of its own, or a tracer that emulates syscalls). */
            if (bpf_core_field_exists(cur->seccomp.mode) && cur->seccomp.mode)
                hf |= YE_FL_FILTERED;
            if (cur->ptrace && cls != YE_SC_PTRACE)      /* a successful TRACEME sets this itself */
                hf |= YE_FL_FILTERED;
        }
    }

    /* 32-bit entry passes arguments in bx, cx, dx, si; the native one in di, si, dx, r10.
     * The registers are scalars the kernel already consumed: they cannot be raced. */
    __u64 a0, a1, a2, a3;
    if (compat) {
        a0 = regs->bx; a1 = regs->cx; a2 = regs->dx; a3 = regs->si;
    } else {
        a0 = regs->di; a1 = regs->si; a2 = regs->dx; a3 = regs->r10;
    }
    /* One case per class. The condition in front of a handler is the kernel's definition of success
     * for that call (0, or a descriptor that is not negative). For open and openat it is also a
     * filter: a call without O_CREAT or O_TMPFILE cannot have created a file. */
    switch (cls) {
    case YE_SC_OPEN:
        if (ret >= 0 && (a1 & (YE_O_CREAT | YE_O_TMPFILE)))
            return ye_sc_open(ret, hf, (a1 & (YE_O_CREAT | YE_O_EXCL)) == (YE_O_CREAT | YE_O_EXCL));
        return 0;
    case YE_SC_OPENAT:
        if (ret >= 0 && (a2 & (YE_O_CREAT | YE_O_TMPFILE)))
            return ye_sc_open(ret, hf, (a2 & (YE_O_CREAT | YE_O_EXCL)) == (YE_O_CREAT | YE_O_EXCL));
        return 0;
    case YE_SC_CREAT:
    case YE_SC_OPENAT2:                                  /* flags live in user memory: no pre-filter, no certainty */
        return ret >= 0 ? ye_sc_open(ret, hf, 0) : 0;
    case YE_SC_UNLINK:
        return ret == 0 ? ye_sc_path1(YE_K_FILE_DELETE, YE_AT_FDCWD, a0, 0, hf) : 0;
    case YE_SC_UNLINKAT:
        /* With AT_REMOVEDIR the call removes a directory. Directories are not reported. */
        return ret == 0 && !(a2 & YE_AT_REMOVEDIR) ? ye_sc_path1(YE_K_FILE_DELETE, a0, a1, 0, hf) : 0;
    case YE_SC_RENAME:
        return ret == 0 ? ye_sc_path2(YE_KH(YE_K_FILE_RENAME, hf), YE_AT_FDCWD, a0, YE_AT_FDCWD, a1) : 0;
    case YE_SC_RENAMEAT:
        return ret == 0 ? ye_sc_path2(YE_KH(YE_K_FILE_RENAME, hf), a0, a1, a2, a3) : 0;
    case YE_SC_LINK:
        return ret == 0 ? ye_sc_path2(YE_KH(YE_K_FILE_LINK, hf), YE_AT_FDCWD, a0, YE_AT_FDCWD, a1) : 0;
    case YE_SC_LINKAT:
        return ret == 0 ? ye_sc_path2(YE_KH(YE_K_FILE_LINK, hf), a0, a1, a2, a3) : 0;
    case YE_SC_SYMLINK:
        return ret == 0 ? ye_sc_symlink(a0, YE_AT_FDCWD, a1, hf) : 0;
    case YE_SC_SYMLINKAT:
        return ret == 0 ? ye_sc_symlink(a0, a1, a2, hf) : 0;
    case YE_SC_CHMOD:
        return ret == 0 ? ye_sc_path1(YE_K_FILE_CHMOD, YE_AT_FDCWD, a0, a1, hf) : 0;
    case YE_SC_FCHMODAT:
        return ret == 0 ? ye_sc_path1(YE_K_FILE_CHMOD, a0, a1, a2, hf) : 0;
    case YE_SC_FCHMOD:
        return ret == 0 ? ye_sc_fchmod(a0, a1, hf) : 0;
    case YE_SC_MEMFD:
        return ret >= 0 ? ye_sc_memfd(ret, a1, hf) : 0;
    case YE_SC_PTRACE:
        if (ret == 0 && (a0 == YE_PTRACE_ATTACH || a0 == YE_PTRACE_SEIZE || a0 == YE_PTRACE_TRACEME))
            return ye_sc_ptrace(a0, a1, hf);
        return 0;
    case YE_SC_SETID:
        return ret == 0 ? ye_sc_cred(hf) : 0;
    /* setfsuid and setfsgid return the previous id and never an error: report, and let user space
     * see whether anything changed. */
    case YE_SC_SETFSID:
        return ye_sc_cred(hf);
    case YE_SC_BPF:
        /* bpf(2) has many commands. Only the load of a program is an event. */
        return ret >= 0 && a0 == YE_BPF_PROG_LOAD ? ye_sc_bpf(ret, hf) : 0;
    case YE_SC_ACCEPT:
        return ret >= 0 ? ye_sc_accept(ret, hf) : 0;
    }
    return 0;
}

/* ---- network module ------------------------------------------------------------------ */

/* TCP state changes, below the syscall layer, so io_uring connects are seen too. The
 * connector is recorded at SYN_SENT (its own context); the outcome arrives later, often in
 * softirq context where "current" is whoever happened to be running. */
/* sk: the socket. oldstate, newstate: TCP states.
 *   to LISTEN                        a listening socket: record from the caller of listen()
 *   to SYN_SENT                      a connect was started: remember the caller, no record
 *   SYN_SENT (or SYN_RECV, see below) to ESTABLISHED: the connect succeeded
 *                                    to CLOSE: it failed; sk_err says how (refused, timed out)
 * The header of an outcome record is filled in from the remembered owner, not from the task
 * that happens to be current. */
SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(ye_tcp_state, struct sock *sk, int oldstate, int newstate)
{
    /* An active open normally goes SYN_SENT -> ESTABLISHED. A simultaneous open (both ends
     * connect to each other; a socket connecting to its own port is the one-host case) goes
     * SYN_SENT -> SYN_RECV -> ESTABLISHED, so that second step is looked at too. */
    int simopen = oldstate == YE_TCP_SYN_RECV && (newstate == YE_TCP_ESTABLISHED || newstate == YE_TCP_CLOSE);
    if (newstate != YE_TCP_SYN_SENT && newstate != YE_TCP_LISTEN && oldstate != YE_TCP_SYN_SENT && !simopen)
        return 0;
    if (BPF_CORE_READ(sk, sk_protocol) != YE_IPPROTO_TCP)
        return 0;
    __u16 fam = BPF_CORE_READ(sk, __sk_common.skc_family);
    if (fam != YE_AF_INET && fam != YE_AF_INET6)
        return 0;

    struct task_struct *t = (void *)bpf_get_current_task();
    __u64 key = (__u64)sk;
    struct ye_rec_tcp r = {};
    __u8 kind;

    if (newstate == YE_TCP_SYN_SENT) {
        struct ye_owner o = {};
        o.tgid = BPF_CORE_READ(t, tgid);
        o.tid = BPF_CORE_READ(t, pid);
        o.uid = BPF_CORE_READ(t, cred, uid.val);
        o.start = BPF_CORE_READ(t, group_leader, start_boottime);
        bpf_map_update_elem(&ye_sock, &key, &o, BPF_ANY);
        return 0;
    }
    if (newstate == YE_TCP_LISTEN) {
        kind = YE_K_TCP_LISTEN;
        ye_fill_hdr(&r.h, kind, t);
    } else {
        if (newstate == YE_TCP_ESTABLISHED)
            kind = YE_K_TCP_CONNECT;
        else if (newstate == YE_TCP_CLOSE)
            kind = YE_K_TCP_FAIL;
        else
            return 0;
        struct ye_owner *o = bpf_map_lookup_elem(&ye_sock, &key);
        if (!o) {
            if (!simopen)                               /* from SYN_RECV without an owner: an accepted connection, not ours */
                ye_stat(YE_ST_NOOWNER);
            return 0;
        }
        /* The header by hand: ye_fill_hdr would describe whoever is running now. */
        r.h.abi = YE_ABI_VERSION;
        r.h.kind = kind;
        r.h.ts = bpf_ktime_get_boot_ns();
        r.h.tgid = o->tgid;
        r.h.tid = o->tid;
        r.h.uid = o->uid;
        r.h.start = o->start;
        /* The outcome is final: forget the socket. */
        bpf_map_delete_elem(&ye_sock, &key);
    }
    r.h.len = sizeof(r);
    r.t1.id = YE_F_SOCK;
    r.t1.len = sizeof(r.s);
    ye_tuple(sk, &r.s, fam);
    r.t2.id = YE_F_ERR;
    r.t2.len = sizeof(r.err);
    /* 0 for a listen and for a connect that succeeded, otherwise the error (ECONNREFUSED,
     * ETIMEDOUT and so on). */
    r.err = BPF_CORE_READ(sk, sk_err);
    return ye_submit(&r, sizeof(r), kind);
}

/* ---- kernel module ------------------------------------------------------------------- */

/* Only loadable on kernels built with module support; ye-kern checks BTF first. */
/* mod->name is the module's name as lsmod shows it. The record names the current task: the
 * process that asked for the load, or the kernel's helper when the kernel loaded it on demand. */
SEC("tp_btf/module_load")
int BPF_PROG(ye_kmod, struct module *mod)
{
    struct task_struct *t = (void *)bpf_get_current_task();
    struct ye_rec_kmod r = {};

    ye_fill_hdr(&r.h, YE_K_KMOD, t);
    r.h.len = sizeof(r);
    r.t.id = YE_F_NAME;
    r.t.len = sizeof(r.name);
    bpf_probe_read_kernel_str(r.name, sizeof(r.name), &mod->name);
    return ye_submit(&r, sizeof(r), YE_K_KMOD);
}
