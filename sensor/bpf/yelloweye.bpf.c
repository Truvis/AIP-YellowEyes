// SPDX-License-Identifier: GPL-2.0
/* yelloweye.bpf.c: kernel side of the reference sensor, tracepoint rung.
 *
 * Every program is a BTF-typed raw tracepoint (tp_btf), a task iterator or, for UDP, attached to
 * the entry of a kernel function (fentry), so attaching needs CAP_BPF + CAP_PERFMON and nothing
 * from tracefs. Design rules, each backed by a test in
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
 * handler per class of system call), network (TCP state changes, UDP sends), kernel module loads.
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
 * only with --verify-entry, takes the _c variants of the two syscall programs on kernels before
 * 5.11, sets the real size of the ring, writes the settings into ye_c, fills the syscall tables
 * and the watch list, and freezes every map except the ring before it attaches anything.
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
/* The two bits of an open file that say what it may be used for. Fixed since the first versions. */
#define YE_FMODE_READ 0x1
#define YE_FMODE_WRITE 0x2
/* open(2) flags, the same numbers on x86-64 and arm64. O_TMPFILE in the header is this bit
 * together with O_DIRECTORY; the bit alone is what an open file's flags are tested for. */
#define YE_O_ACCMODE 0x3
#define YE_O_TRUNC 0x200
#define YE_O_PATH 0x200000
#define YE_O_CREAT 0x40
#define YE_O_EXCL 0x80
#define YE_O_TMPFILE 0x400000
/* The directory descriptor that means "the current directory", and the unlinkat flag that turns
 * the call into an rmdir. */
#define YE_AT_FDCWD (-100)
#define YE_AT_REMOVEDIR 0x200
/* File type bits of an inode's mode: only regular files are reported when they are opened. */
#define YE_S_IFMT 0170000
#define YE_S_IFREG 0100000
/* Socket families, the protocol number of TCP and the TCP states (include/net/tcp_states.h)
 * that the network program and the accept handler test. */
#define YE_AF_INET 2
#define YE_AF_INET6 10
#define YE_AF_PACKET 17
#define YE_SOCK_RAW 3
#define YE_IPPROTO_TCP 6
#define YE_IPPROTO_UDP 17
#define YE_IPPROTO_UDPLITE 136
#define YE_IPPROTO_MPTCP 262
#define YE_BINDPORT_LOCK 8           /* sk_userlocks: the program chose the local port itself */
#define YE_TCP_ESTABLISHED 1
#define YE_TCP_SYN_SENT 2
#define YE_TCP_CLOSE 7
#define YE_TCP_LISTEN 10
#define YE_TS_COMPAT 0x2            /* x86 thread_info.status */
#define YE_TIF_32BIT (1UL << 22)    /* arm64 thread_info.flags */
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
/* File systems whose files are controls and not data. Opening one of their files for writing is
 * an event only when the file is on the watch list: monitoring agents and container runtimes
 * write to them all the time. */
#define YE_PROC_MAGIC 0x9fa0
#define YE_SYSFS_MAGIC 0x62656572
#define YE_CGROUP_MAGIC 0x27e0eb
#define YE_CGROUP2_MAGIC 0x63677270
#define YE_DEBUGFS_MAGIC 0x64626720
#define YE_TRACEFS_MAGIC 0x74726163
#define YE_SECURITYFS_MAGIC 0x73636673
#define YE_SELINUX_MAGIC 0xf97cff8c
#define YE_CONFIGFS_MAGIC 0x62656570
#define YE_BINFMTFS_MAGIC 0x42494e4d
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
 *           the SYN is sent, used when the outcome arrives (ye_tcp_state). quiet: the process was
 *           over its rate limit then. That is counted already, and the outcome is not reported.
 * ye_rl:    the rate limit state of one process. last: when tokens were last added (ns,
 *           CLOCK_MONOTONIC). tokens: how many file events it may still write. noticed: when it
 *           was last named in a notice.
 * ye_seenkey: one thing a process did that is worth one record a window. mm is the address of the
 *           process's address space with the number of execs it went through in the upper bits (all
 *           ones in a kernel address), so that neither a process id used again nor another program
 *           in the same process inherits the mark; the address alone does come back after two
 *           execs. what: the record kind, for UDP with the port in the upper half and the address
 *           family in between. a, b: of a file the inode number, and the device and the address of
 *           the inode (the subvolumes of a btrfs share a device and count their inodes from the
 *           same number); or the peer's address.
 * ye_name:  a key of the watch list.
 * ye_mark:  what the first copies of the programs have done in this task (ye_done_by_first). bits:
 *           YE_T_*. ev: for the TCP program, which change of which socket. */
struct ye_buf { __u8 d[YE_BUF]; };
struct ye_owner { __u32 tgid; __u32 tid; __u32 uid; __u32 quiet; __u64 start; };
struct ye_rl { __u64 last; __u64 tokens; __u64 noticed; };
struct ye_seenkey { __u32 tgid; __u32 what; __u64 mm; __u64 a; __u64 b; };
struct ye_name { char s[YE_WATCH_NAME]; };
struct ye_mark { __u32 bits; __u32 pad; __u64 ev[2]; };

/* The settings (struct ye_cfg in ye_abi.h). ye-kern writes them into the object's constant data
 * before the load. The kernel freezes that data, so the verifier reads the values and removes
 * the branches they rule out: a switched-off event costs nothing at run time. */
const volatile struct ye_cfg ye_c = {};
/* Whether a record kind is wanted. */
#define YE_ON(kind) (ye_c.kinds & (1ULL << (kind)))

/* Maps, in the order they follow.
 *
 * ye_events   The ring buffer ye-kern reads: the only way out of the kernel. The 8 MiB here is
 *             a placeholder; ye-kern sets the size it was asked for (--ring-mb) before loading.
 *             One ring for all CPUs keeps the records in the order they were submitted.
 * ye_scratch  Two record buffers per CPU: one for exec, one for the syscall-exit handlers. Both
 *             programs run in process context. Up to Linux 6.19 they cannot be preempted while
 *             they run, so a buffer has one user at a time. From 7.0 on they can be, and
 *             ye_enter() switches that off again; a buffer of its own for each program is what
 *             holds even where that is not possible, because the kernel never runs one program
 *             twice at a time on one CPU. The programs that can fire from an interrupt (TCP
 *             state, and the small fixed records) build on the stack.
 * ye_dnsbuf   The same for the UDP programs: one for each of them and each second copy.
 * ye_snapbuf  The buffer of the startup snapshot. A plain array, not per CPU: the snapshot
 *             program may sleep and wake up on another CPU. Only ye-kern runs it, once.
 * ye_sys,     System call number to class (YE_SC_*); 0 means "not interesting". One byte per
 * ye_sys32    number, for the native entry and for the 32-bit entry. ye-kern fills in only the
 *             calls of the modules that are on, so a module that is off costs one lookup.
 * ye_stats    Counters, see the comment in front of it.
 * ye_sock     Socket to owner, for connects in flight. LRU, so that sockets that never report
 *             an outcome cannot fill it.
 * ye_rate     Process id to rate limit state. LRU for the same reason. The top bits of the key
 *             keep the classes apart: a flood of DNS queries does not use up the file budget.
 * ye_made     Before Linux 4.19: the directory entry of the file a thread created last.
 * ye_did      The marks of the first copies of the programs (ye_done_by_first).
 * ye_seen     What a process did already within the window (ye_cfg.seen_s), and when.
 * ye_watch    File and directory names whose opening is of interest (YE_W_*), from ye-kern.
 * ye_entered  One mark per thread for --verify-entry: "this thread entered system call N".
 *             Task storage is freed with the thread. ye_entered_c does the same for kernels
 *             before 5.11, which have no task storage: keyed by thread id, and LRU. */
struct { __uint(type, BPF_MAP_TYPE_RINGBUF); __uint(max_entries, 8 << 20); } ye_events SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 2); __type(key, __u32); __type(value, struct ye_buf); } ye_scratch SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1); __type(key, __u32); __type(value, struct ye_buf); } ye_snapbuf SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 1024); __type(key, __u32); __type(value, __u8); } ye_sys SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(max_entries, 512); __type(key, __u32); __type(value, __u8); } ye_sys32 SEC(".maps");
/* Counters live in one mmap-able page: ye-kern reads them without a syscall, which also keeps
 * working after it has dropped every capability on kernels that then refuse bpf(2). */
struct { __uint(type, BPF_MAP_TYPE_ARRAY); __uint(map_flags, BPF_F_MMAPABLE); __uint(max_entries, YE_ST_MAX); __type(key, __u32); __type(value, __u64); } ye_stats SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 16384); __type(key, __u64); __type(value, struct ye_owner); } ye_sock SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 8192); __type(key, __u32); __type(value, struct ye_rl); } ye_rate SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 16384); __type(key, struct ye_seenkey); __type(value, __u64); } ye_seen SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_HASH); __uint(max_entries, 1024); __type(key, struct ye_name); __type(value, __u32); } ye_watch SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_TASK_STORAGE); __uint(map_flags, BPF_F_NO_PREALLOC); __type(key, int); __type(value, __u32); } ye_entered SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 16384); __type(key, __u32); __type(value, __u32); } ye_entered_c SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_LRU_HASH); __uint(max_entries, 4096); __type(key, __u32); __type(value, __u64); } ye_made SEC(".maps");
struct { __uint(type, BPF_MAP_TYPE_TASK_STORAGE); __uint(map_flags, BPF_F_NO_PREALLOC); __type(key, int); __type(value, struct ye_mark); } ye_did SEC(".maps");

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

/* From Linux 7.0 on the kernel runs tracepoint programs with preemption enabled (before that the
 * tracepoint itself disabled it). Two things follow.
 *
 * Another program of this file can run on the same CPU while one is in the middle of its work,
 * and the buffers here are one for each CPU. So a program switches preemption off before it
 * touches one, and on again as its last step. The two functions are kernel functions of Linux
 * 6.10; ye-kern sets the flag only where they are needed, and on every other kernel the calls are
 * removed at load. Every path out of a program has to pass ye_leave(): the verifier refuses the
 * program otherwise.
 *
 * And a program that is preempted is still "running" on its CPU: the kernel skips the same program
 * for every other task that gets the CPU meanwhile, which can be for milliseconds. Switching
 * preemption off does not help against that, on the contrary: a switch that was due in the
 * meantime happens inside bpf_preempt_enable(), with the program still counted as running.
 * What helps is a second copy of the program (the names that end in _t), attached behind the
 * first one: see ye_done_by_first. */
extern void bpf_preempt_disable(void) __weak __ksym;
extern void bpf_preempt_enable(void) __weak __ksym;
static __always_inline void ye_enter(void)
{
    if (ye_c.flags & YE_CFG_NOPREEMPT)
        bpf_preempt_disable();
}
static __always_inline void ye_leave(void)
{
    if (ye_c.flags & YE_CFG_NOPREEMPT)
        bpf_preempt_enable();
}

/* The two copies of a program run one after the other for the same event, in the same task. The
 * first leaves a mark with the task when it does its work; the second takes the mark away and has
 * nothing to do. Where the kernel skipped the first, there is no mark, and the second does the
 * work. bit: which program (YE_T_*). second: 0 in the first copy, 1 in the second. Returns 1 when
 * the work is the other copy's, otherwise 0 and with preemption off (ye_enter). The second copy looks
 * before it switches preemption off, because switching it on again is where it would most likely
 * lose the CPU itself. On a kernel that needs no second copy this is nothing but ye_enter.
 *
 * ev is for the TCP program alone (0 in the others). An interrupt can bring it a change of
 * another process's socket while this task is between its own two copies, or inside the first,
 * where the kernel skips the first copy for the other socket. A mark that does not say which change
 * it stands for would then be taken for the other one's, and that event would be lost without a
 * trace. Two places, because at most one such interrupt can be served at a time.
 *
 * The UDP programs are attached to a function and not to a tracepoint. The kernel has always run
 * those with preemption possible, so where it is a preemptible one they have a second copy before
 * Linux 7.0 as well (YE_CFG_TWICE_UDP). */
enum { YE_T_EXEC = 1, YE_T_FORK = 2, YE_T_EXIT = 4, YE_T_SYS = 8, YE_T_TCP = 16, YE_T_UDP4 = 32, YE_T_UDP6 = 64 };
static __always_inline int ye_done_by_first(__u32 bit, int second, __u64 ev)
{
    struct ye_mark *did;

    if (!(ye_c.flags & (bit >= YE_T_UDP4 ? YE_CFG_TWICE_UDP : YE_CFG_NOPREEMPT))) {
        ye_enter();
        return 0;
    }
    if (second) {
        did = bpf_task_storage_get(&ye_did, bpf_get_current_task_btf(), 0, 0);
        if (did && ev) {
            for (int i = 0; i < 2; i++)
                if (did->ev[i] == ev) {
                    did->ev[i] = 0;
                    return 1;
                }
        } else if (did && (did->bits & bit)) {
            did->bits &= ~bit;
            return 1;
        }
        ye_enter();
        return 0;
    }
    ye_enter();
    did = bpf_task_storage_get(&ye_did, bpf_get_current_task_btf(), 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (!did) {
        /* No mark to be had: the storage is busy while a task preempted inside it waits for this
         * CPU. Without one the second copy would do the work again, so the work is left to it. */
        ye_leave();
        return 1;
    }
    if (ev)
        did->ev[did->ev[0] ? 1 : 0] = ev;
    else
        did->bits |= bit;
    return 0;
}

/* This CPU's record buffer: which is 0 for exec and 1 for the syscall-exit handlers. */
static __always_inline struct ye_buf *ye_scratch_get(__u32 which)
{
    return bpf_map_lookup_elem(&ye_scratch, &which);
}

/* When the process of task t was created, ns of CLOCK_BOOTTIME: with the process id it names a
 * process for good. Before Linux 5.5 the member had another name. */
static __always_inline __u64 ye_start(struct task_struct *t)
{
    struct task_struct *l = BPF_CORE_READ(t, group_leader);

    if (bpf_core_field_exists(l->start_boottime))
        return BPF_CORE_READ(l, start_boottime);
    return BPF_CORE_READ((struct task_struct___old *)l, real_start_time);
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
    __u32 pidlevel = bpf_core_field_exists(t->thread_pid) ? BPF_CORE_READ(t, thread_pid, level) : BPF_CORE_READ(t, nsproxy, pid_ns_for_children, level);
    h->flags = (BPF_CORE_READ(t, cred, user_ns, level) ? YE_FL_USERNS : 0) | (pidlevel ? YE_FL_PIDNS : 0);
    h->ts = bpf_ktime_get_boot_ns();
    h->tgid = BPF_CORE_READ(t, tgid);
    h->tid = BPF_CORE_READ(t, pid);
    h->start = ye_start(t);
    h->uid = BPF_CORE_READ(t, cred, uid.val);
    h->pad = 0;
}

/* The busy classes: records any process can produce by the million, whatever its privileges. The
 * rate limit and the reserve in the ring are for them. The others are the start and end of
 * processes, without which nothing else can be attributed, the loading of code into the kernel,
 * the audit messages, which take a privilege to send, and the notices about a process that floods.
 * A flood of file events must not be a way to lose a failed logon. */
static __always_inline int ye_busy(__u8 kind)
{
    return !(kind <= YE_K_SNAP || kind == YE_K_BPF_LOAD || kind == YE_K_KMOD || kind == YE_K_AUDIT || kind == YE_K_NOTICE);
}

/* Which budget of its process a record of a busy class is taken from, so that a flood of one sort
 * does not use up another: DNS queries do not hide file events. */
static __always_inline __u32 ye_budget(__u8 kind)
{
    switch (kind) {
    case YE_K_SYSOP: return 1;
    case YE_K_UDP: return 2;
    case YE_K_DNS: return 3;
    case YE_K_TCP_CONNECT: case YE_K_TCP_FAIL: case YE_K_TCP_ACCEPT: return 4;
    case YE_K_TCP_LISTEN: case YE_K_UDP_BIND: case YE_K_MEMFD: case YE_K_PTRACE: case YE_K_CRED: return 5;
    case YE_K_AUDIT: return 6;
    }
    return 0;                                           /* files */
}

/* Hand a finished record to the ring buffer and count what became of it. Returns 0 always: a
 * tracepoint program's return value means nothing, and the callers return this directly.
 *
 * Two decisions are taken before, both from one question to the ring (how many bytes are waiting):
 * whether a record of a busy class may still use the ring, and whether to wake the reader (fl). When
 * the ring is full bpf_ringbuf_output fails; the record is lost and counted under YE_ST_DROP + kind. */
static __always_inline int ye_may_submit(__u8 kind, __u64 *fl)
{
    if (ye_c.wake_bytes || ye_c.file_limit) {
        __u64 avail = bpf_ringbuf_query(&ye_events, BPF_RB_AVAIL_DATA);

        /* The busy classes stop using the ring while part of it is still free, so a flood of
         * them cannot push out process, connection or kernel records. */
        if (ye_c.file_limit && ye_busy(kind) && avail > ye_c.file_limit) {
            ye_stat(YE_ST_DROP + kind);
            return 0;
        }
        /* Wake the reader once enough data is waiting instead of on every record. ye-kern
         * also polls on a timer, so a quiet period cannot strand records. */
        if (ye_c.wake_bytes)
            *fl = avail >= ye_c.wake_bytes ? BPF_RB_FORCE_WAKEUP : BPF_RB_NO_WAKEUP;
    }
    return 1;
}
static __always_inline int ye_submit(void *rec, __u32 len, __u8 kind)
{
    __u64 fl = 0;

    if (!ye_may_submit(kind, &fl))
        return 0;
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
static __always_inline int ye_finish(struct ye_buf *b, __u64 off, __u8 kind)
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

/* Token bucket per process for the busy classes: a build or an unpack cannot flood the ring.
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
    if (!ye_c.rate)
        return 1;
    __u64 now = bpf_ktime_get_ns();
    tgid |= ye_budget(kind) << 24;                      /* process ids stay below 2^22 */
    struct ye_rl *r = bpf_map_lookup_elem(&ye_rate, &tgid);
    if (!r) {
        struct ye_rl n = { .last = now, .tokens = ye_c.burst, .noticed = 0 };
        bpf_map_update_elem(&ye_rate, &tgid, &n, BPF_ANY);
        return 1;
    }
    __u64 dt = now > r->last ? now - r->last : 0;       /* another CPU may have been here a moment later than "now" */
    if (dt > 10000000000ULL)
        dt = 10000000000ULL;
    __u64 add = dt * ye_c.rate / 1000000000ULL;
    __u64 tok = r->tokens;
    if (add) {
        tok += add;
        if (tok > ye_c.burst)
            tok = ye_c.burst;
        r->last = now;
    }
    if (!tok) {
        r->tokens = 0;
        ye_stat(YE_ST_RATE + kind);
        if (now > r->noticed && now - r->noticed > YE_NOTICE_EVERY_NS) {
            r->noticed = now;
            ye_notice(YE_N_RATE_LIMIT, kind);
        }
        return 0;
    }
    r->tokens = tok - 1;
    return 1;
}

/* Whether this process did the same thing within the window already: opened the same file for
 * writing, read the same watched file, sent to the same UDP peer. A program that appends to its
 * log by opening it for every line gives one record a window instead of one a line. Not a loss:
 * it is counted apart (YE_ST_SEEN). The mark is made before the rate limit is asked, so an event
 * the limit suppresses is not repeated within the window either.
 * window: in seconds, 0 for "never seen before". stat: the counter for what is left out. */
static __always_inline int ye_seen_before(struct task_struct *t, __u32 what, __u64 a, __u64 b, __u32 window, __u32 stat)
{
    if (!window)
        return 0;
    struct ye_seenkey k = { .tgid = BPF_CORE_READ(t, tgid), .what = what, .mm = (__u64)BPF_CORE_READ(t, mm), .a = a, .b = b };
    if (bpf_core_field_exists(t->self_exec_id))         /* RHEL 8 has it under another name, out of reach */
        k.mm ^= (__u64)BPF_CORE_READ(t, self_exec_id) << 48;
    __u64 now = bpf_ktime_get_ns();
    __u64 *last = bpf_map_lookup_elem(&ye_seen, &k);

    if (last) {
        if (now < *last || now - *last < (__u64)window * 1000000000ULL) {
            ye_stat(stat);
            return 1;
        }
        *last = now;
        return 0;
    }
    bpf_map_update_elem(&ye_seen, &k, &now, BPF_ANY);
    return 0;
}

/* ---- field writers ------------------------------------------------------------------- */

/* The field header at byte "off" of a record buffer. */
#define YE_TLV(b, off) ((struct ye_tlv *)&(b)->d[(off)])

/* Append a field of n bytes copied from src. n is a constant at every call (the size of a
 * structure), 64 at most, which is the room this checks for. Returns the new write position, or
 * off unchanged when the record is full. */
static __always_inline __u64 ye_put_raw(struct ye_buf *b, __u64 off, __u16 id, const void *src, __u32 n)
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
 * The functions: ye_put_kstr64 (terminal name), ye_put_kstr256 (interpreter, the source or type of a mount), ye_put_kstr4k
 * (the file name given to exec), ye_put_ustr4k (a path string in the memory of the process),
 * ye_put_ustr256 (a shorter text from there: the source or type of a mount, a module name). */
#define YE_DEF_PUT_STR(NAME, MAX, READ)                                                    \
    static __always_inline __u64 NAME(struct ye_buf *b, __u64 off, __u16 id, const void *p) \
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
YE_DEF_PUT_STR(ye_put_ustr256, 256, bpf_probe_read_user_str)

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
static __noinline __u64 ye_put_path(struct ye_buf *b, __u64 off, __u16 id, struct dentry *d, struct vfsmount *mnt)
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

/* The directory a cgroup directory is in, under either name of the member. */
static __always_inline struct kernfs_node *ye_kn_parent(struct kernfs_node *kn)
{
    struct kernfs_node___new *n = (void *)kn;

    if (bpf_core_field_exists(n->__parent))
        return BPF_CORE_READ(n, __parent);
    return BPF_CORE_READ(kn, parent);
}

/* Append the control group of a task in the form of a path field: leaf first, up to 12 levels.
 * Its last components are the name systemd gives a service or a login session, and the id the
 * container runtime gives a container. On a host with version 1 control groups the unified tree
 * holds nothing but its root, and the group of the pids controller is used instead, which systemd
 * and the container runtimes keep in the same form. Limits: 1023 bytes in all, and a name longer
 * than 255 bytes is cut; YE_PF_TRUNC says when the root end is missing. */
#define YE_CG_DEPTH 12
static __noinline __u64 ye_put_cgroup(struct ye_buf *b, __u64 off, struct task_struct *task)
{
    if (!b || off > YE_BUF - 4 - 1 - 1024 - 260)
        return off;
    struct ye_tlv *t = YE_TLV(b, off);
    __u8 *flags = (__u8 *)(t + 1);
    __u8 *seg = flags + 1;
    __u8 pf = 0;
    struct css_set *cs = BPF_CORE_READ(task, cgroups);
    struct kernfs_node *kn = BPF_CORE_READ(cs, dfl_cgrp, kn);
    int i;

    t->id = YE_F_CGROUP;
    t->len = 0;
    if (!ye_kn_parent(kn) && bpf_core_enum_value_exists(enum cgroup_subsys_id___ye, pids_cgrp_id___ye)) {
        __u32 at = __builtin_preserve_field_info(((struct css_set *)0)->subsys, BPF_FIELD_BYTE_OFFSET) +
                   8 * bpf_core_enum_value(enum cgroup_subsys_id___ye, pids_cgrp_id___ye);
        struct cgroup_subsys_state *css = 0;

        bpf_probe_read_kernel(&css, sizeof(css), (void *)cs + at);
        kn = BPF_CORE_READ(css, cgroup, kn);
    }
    for (i = 0; i < YE_CG_DEPTH; i++) {
        __u32 w = ye_len(t, 0x3FF);
        struct kernfs_node *parent = ye_kn_parent(kn);

        if (!parent)
            break;                                      /* the root of the tree, which has no name */
        if (w > 1023 - 257) {
            pf |= YE_PF_TRUNC;
            break;
        }
        long r = bpf_probe_read_kernel_str(seg + w + 1, 256, BPF_CORE_READ(kn, name));
        if (r <= 0) {
            pf |= YE_PF_TRUNC;
            break;
        }
        seg[w] = r - 1;
        t->len = w + r;
        kn = parent;
    }
    if (i == YE_CG_DEPTH)
        pf |= YE_PF_TRUNC;
    __u32 w = ye_len(t, 0x3FF);
    *flags = pf;
    t->len = w + 1;
    return off + 4 + 1 + w;
}

/* Append what identifies and describes a file: inode number and device (together unique on a
 * host), size, link count, mode, owner, and the magic number of its file system, which tells
 * tmpfs from ext4 from overlayfs. All of it is read from the inode the kernel holds, none of it
 * through a path. */
static __always_inline __u64 ye_put_inode(struct ye_buf *b, __u64 off, __u16 id, struct inode *ino)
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
 * YE_F_TTY, YE_F_EXE_INO, YE_F_CGROUP, YE_F_CWD, YE_F_EXE_PATH. loginuid and sessionid exist only in kernels
 * built with audit support; 0xffffffff is the kernel's own value for "not set". */
static __always_inline __u64 ye_put_proc(struct ye_buf *b, __u64 off, struct task_struct *p, struct mm_struct *mm)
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
    off = ye_put_cgroup(b, off, p);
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
static __always_inline int ye_exec_record(struct task_struct *p, struct linux_binprm *bprm)
{
    struct ye_buf *b = ye_scratch_get(0);
    if (!b)
        return 0;
    struct ye_hdr *h = (void *)b->d;
    struct mm_struct *mm = BPF_CORE_READ(p, mm);
    __u64 off = sizeof(*h);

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

static __always_inline int ye_exec_do(struct task_struct *p, struct linux_binprm *bprm, int second)
{
    if (ye_done_by_first(YE_T_EXEC, second, 0))
        return 0;
    ye_exec_record(p, bprm);
    ye_leave();
    return 0;
}
SEC("tp_btf/sched_process_exec")
int BPF_PROG(ye_exec, struct task_struct *p, int old_pid, struct linux_binprm *bprm) { return ye_exec_do(p, bprm, 0); }
SEC("tp_btf/sched_process_exec")
int BPF_PROG(ye_exec_t, struct task_struct *p, int old_pid, struct linux_binprm *bprm) { return ye_exec_do(p, bprm, 1); }

/* The fork record: fixed size, built on the stack. */
struct ye_rec_fork { struct ye_hdr h; struct ye_tlv t; struct ye_child c; } YE_REC;

/* ye_fork: a new process. Reported at the end of the kernel's fork; a new thread is skipped.
 * The header names the forking process. YE_F_CHILD carries the child's process id, its parent
 * as the kernel has it (not the forker when CLONE_PARENT was used) and its start time, which
 * with the process id is its key. User space creates the child's entry from this and writes no
 * event: the event for a new program is the exec. */
static __always_inline int ye_fork_do(struct task_struct *parent, struct task_struct *child, int second)
{
    struct ye_rec_fork r = {};

    if (BPF_CORE_READ(child, pid) != BPF_CORE_READ(child, tgid))
        return 0;                                       /* a new thread, not a new process */
    if (ye_done_by_first(YE_T_FORK, second, 0))
        return 0;
    ye_fill_hdr(&r.h, YE_K_FORK, parent);
    r.h.len = sizeof(r);
    r.t.id = YE_F_CHILD;
    r.t.len = sizeof(r.c);
    r.c.tgid = BPF_CORE_READ(child, tgid);
    r.c.ppid = BPF_CORE_READ(child, real_parent, tgid);
    __u64 st = ye_start(child);
    r.c.start_lo = st;
    r.c.start_hi = st >> 32;
    ye_submit(&r, sizeof(r), YE_K_FORK);
    ye_leave();
    return 0;
}
SEC("tp_btf/sched_process_fork")
int BPF_PROG(ye_fork, struct task_struct *parent, struct task_struct *child) { return ye_fork_do(parent, child, 0); }
SEC("tp_btf/sched_process_fork")
int BPF_PROG(ye_fork_t, struct task_struct *parent, struct task_struct *child) { return ye_fork_do(parent, child, 1); }

/* The exit record. */
struct ye_rec_exit { struct ye_hdr h; struct ye_tlv t; __u32 code; } YE_REC;

/* ye_exit: a process ended. The tracepoint fires for every thread that exits; signal->live
 * counts the threads of the process that are still alive, so this reports once, with the last
 * one. code is the wait status: the exit code in bits 8 to 15, or the number of the signal that
 * ended the process in the low 7 bits with 0x80 for a core dump. */
static __always_inline int ye_exit_do(struct task_struct *p, int second)
{
    struct ye_rec_exit r = {};

    if (BPF_CORE_READ(p, signal, live.counter) != 0)
        return 0;                                       /* other threads are still running */
    if (ye_done_by_first(YE_T_EXIT, second, 0))
        return 0;
    ye_fill_hdr(&r.h, YE_K_EXIT, p);
    r.h.len = sizeof(r);
    r.t.id = YE_F_EXIT;
    r.t.len = sizeof(r.code);
    r.code = BPF_CORE_READ(p, exit_code);
    ye_submit(&r, sizeof(r), YE_K_EXIT);
    ye_leave();
    return 0;
}
SEC("tp_btf/sched_process_exit")
int BPF_PROG(ye_exit, struct task_struct *p) { return ye_exit_do(p, 0); }
SEC("tp_btf/sched_process_exit")
int BPF_PROG(ye_exit_t, struct task_struct *p) { return ye_exit_do(p, 1); }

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

    if (p)
        bpf_seq_write(ctx->meta->seq, "", 1);           /* what makes ye-kern's read() return in steps */
    if (!p || BPF_CORE_READ(p, pid) != BPF_CORE_READ(p, tgid))
        return 0;
    struct ye_buf *b = bpf_map_lookup_elem(&ye_snapbuf, &z);
    if (!b)
        return 0;
    struct ye_hdr *h = (void *)b->d;
    struct mm_struct *mm = BPF_CORE_READ(p, mm);
    __u64 off = sizeof(*h);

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

    if (p)
        bpf_seq_write(ctx->meta->seq, "", 1);           /* what makes ye-kern's read() return in steps */
    if (!p || BPF_CORE_READ(p, pid) != BPF_CORE_READ(p, tgid))
        return 0;
    struct ye_buf *b = bpf_map_lookup_elem(&ye_snapbuf, &z);
    if (!b)
        return 0;
    struct ye_hdr *h = (void *)b->d;
    struct mm_struct *mm = BPF_CORE_READ(p, mm);
    __u64 off = sizeof(*h);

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
static __always_inline __u64 ye_put_root(struct ye_buf *b, __u64 off, struct task_struct *t)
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
static __always_inline __u64 ye_put_upath(struct ye_buf *b, __u64 off, struct task_struct *t,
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
    struct ye_buf *b = ye_scratch_get(1);
    if (!b)
        return 0;
    struct ye_hdr *h = (void *)b->d;
    ye_fill_hdr(h, kind, t);
    h->flags |= hf;
    return b;
}

/* Write the record of an opened file: what it is and where it is, both from the file object. */
static __always_inline int ye_put_file(__u8 kind, struct task_struct *t, struct file *f, __u32 fl, __u32 hf)
{
    struct ye_buf *b = ye_begin(kind, t, hf);
    if (!b)
        return 0;
    __u64 off = sizeof(struct ye_hdr);

    /* The inode, the open flags as the file object has them, and the path from its dentry. */
    off = ye_put_inode(b, off, YE_F_PATH_INO, BPF_CORE_READ(f, f_inode));
    off = ye_put_raw(b, off, YE_F_FLAGS, &fl, sizeof(fl));
    off = ye_put_path(b, off, YE_F_PATH, BPF_CORE_READ(f, f_path.dentry), BPF_CORE_READ(f, f_path.mnt));
    return ye_finish(b, off, kind);
}

/* What the watch list says about the name of a dentry (YE_W_*), 0 for a name that is not on it. */
static __always_inline __u32 ye_watched(struct dentry *d)
{
    __u64 first = 0, q[2] = {};      /* a struct qstr: the length in the upper half of the first word, then the address */

    bpf_core_read(q, sizeof(q), &d->d_name);
    const void *name = (void *)q[1];
    /* Eight bytes can be read of any name: a short one lives in the dentry itself, and the
     * others are longer than that. */
    bpf_probe_read_kernel(&first, sizeof(first), name);
    __u32 bit = ye_name_bit(q[0] >> 32, first);
    if (!(ye_c.names[(bit >> 6) & (YE_NAME_WORDS - 1)] >> (bit & 63) & 1))
        return 0;
    struct ye_name n = {};

    if (bpf_probe_read_kernel_str(n.s, sizeof(n.s), name) <= 1)
        return 0;
    __u32 *v = bpf_map_lookup_elem(&ye_watch, &n);
    return v ? *v : 0;
}

/* The file systems whose files are controls (see YE_PROC_MAGIC). */
static __always_inline int ye_is_control(unsigned long magic)
{
    return magic == YE_PROC_MAGIC || magic == YE_SYSFS_MAGIC || magic == YE_CGROUP_MAGIC || magic == YE_CGROUP2_MAGIC ||
           magic == YE_DEBUGFS_MAGIC || magic == YE_TRACEFS_MAGIC || magic == YE_SECURITYFS_MAGIC || magic == YE_SELINUX_MAGIC ||
           magic == YE_CONFIGFS_MAGIC || magic == YE_BINFMTFS_MAGIC;
}

/* What the dispatcher knows about an open from its arguments (the third argument of ye_sc_open). */
#define YE_HOW_SURE 1   /* O_CREAT|O_EXCL: a successful call created a file */
#define YE_HOW_TRUNC 2  /* O_TRUNC: the kernel does not keep this flag in the open file */

/* open, openat, creat, openat2. Three events come from here, and all three rest on the opened
 * file object, so the path cannot be swapped under us:
 *   created (FMODE_CREATED): O_CREAT on an existing file is not a creation;
 *   an existing regular file opened for writing: the common form of a file being modified. What
 *     is written, and whether anything is, is not looked at: that would mean a program on every
 *     write(2) on the host;
 *   a file on the watch list opened for reading.
 * The last two are reported once a window for a process and a file (ye_seen_before). */
/* Whether the open that returned f created the file. The kernel marks such a file (FMODE_CREATED)
 * since Linux 4.19. RHEL 8 is 4.18 and does not: there ye_create notes which directory entry this
 * thread last asked for a new file under, and a file that hangs on that entry is the new one. In
 * other, the caller learns that something was created and that this is not it.
 * A few file systems (NFS) make the new entry in another way, and no note is there. Then the flags
 * of the call decide: O_CREAT|O_EXCL cannot succeed on a file that exists. */
static __always_inline int ye_created(struct file *f, __u32 mode, __u32 how, int *other)
{
    if (!(ye_c.flags & YE_CFG_MADE))
        return !!(mode & YE_FMODE_CREATED);
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    __u64 *made = bpf_map_lookup_elem(&ye_made, &tid);

    if (!made) {
        *other = !f;
        return f && (how & YE_HOW_SURE);
    }
    __u64 d = *made;
    bpf_map_delete_elem(&ye_made, &tid);
    if (f && d == (__u64)BPF_CORE_READ(f, f_path.dentry))
        return 1;
    *other = 1;
    return 0;
}

/* how: YE_HOW_*. With YE_HOW_SURE a successful call created a file, whatever the descriptor holds
 * by the time this runs. */
__noinline int ye_sc_open(long ret, __u32 hf, __u32 how)
{
    struct task_struct *t = (void *)bpf_get_current_task();
    struct file *f = ye_fd_file(t, ret);
    __u32 fl = BPF_CORE_READ(f, f_flags);
    __u32 mode = BPF_CORE_READ(f, f_mode);

    /* A file created with O_TMPFILE has no FMODE_CREATED; its open flags say what it is. */
    int other = !(ye_c.flags & YE_CFG_MADE);

    if (f && (fl & YE_O_TMPFILE))
        hf |= YE_FL_UNNAMED;
    else if (!ye_created(f, mode, how, &other)) {
        struct inode *ino = BPF_CORE_READ(f, f_inode);

        if ((how & YE_HOW_SURE) && other && YE_ON(YE_K_FILE_CREATE)) {
            /* A file was created, and the descriptor that should hold it holds something else or
             * nothing: another thread got to it first. The file cannot be named any more; the
             * process that arranged this can. */
            ye_stat(YE_ST_MISMATCH);
            if (!ye_rate_ok(BPF_CORE_READ(t, tgid), YE_K_FILE_CREATE))
                return 0;                               /* counted above; the per-process limit also caps these notices */
            return ye_notice(YE_N_MISMATCH, YE_K_FILE_CREATE);
        }
        if (!f || (fl & YE_O_PATH))
            return 0;                                   /* a mere handle */
        struct dentry *d = BPF_CORE_READ(f, f_path.dentry);

        if (mode & YE_FMODE_WRITE) {
            if (!YE_ON(YE_K_FILE_WRITE) || (BPF_CORE_READ(ino, i_mode) & YE_S_IFMT) != YE_S_IFREG)
                return 0;                               /* a device or a pipe */
            if (ye_is_control(BPF_CORE_READ(ino, i_sb, s_magic)) && !(ye_watched(d) & YE_W_WRITE_BASE))
                return 0;
            if (ye_seen_before(t, YE_K_FILE_WRITE, BPF_CORE_READ(ino, i_ino), (__u64)ino ^ BPF_CORE_READ(ino, i_sb, s_dev), ye_c.seen_s, YE_ST_SEEN))
                return 0;
            if (!ye_rate_ok(BPF_CORE_READ(t, tgid), YE_K_FILE_WRITE))
                return 0;
            return ye_put_file(YE_K_FILE_WRITE, t, f, fl, how & YE_HOW_TRUNC ? hf | YE_FL_TRUNCATED : hf);
        }
        if (!YE_ON(YE_K_FILE_SENS) || !(ye_c.flags & YE_CFG_WATCH) || !(mode & YE_FMODE_READ))
            return 0;
        /* By far the most opens on a host end here, so the cheap question comes first. */
        if (!(ye_watched(d) & YE_W_READ_BASE) && !(ye_watched(BPF_CORE_READ(d, d_parent)) & YE_W_READ_DIR))
            return 0;
        if ((BPF_CORE_READ(ino, i_mode) & YE_S_IFMT) != YE_S_IFREG)
            return 0;                                   /* a directory of that name */
        if (ye_seen_before(t, YE_K_FILE_SENS, BPF_CORE_READ(ino, i_ino), (__u64)ino ^ BPF_CORE_READ(ino, i_sb, s_dev), ye_c.seen_s, YE_ST_SEEN))
            return 0;
        if (!ye_rate_ok(BPF_CORE_READ(t, tgid), YE_K_FILE_SENS))
            return 0;
        return ye_put_file(YE_K_FILE_SENS, t, f, fl, hf);
    }
    /* The limit is asked before any work is done for the record. */
    if (!YE_ON(YE_K_FILE_CREATE) || !ye_rate_ok(BPF_CORE_READ(t, tgid), YE_K_FILE_CREATE))
        return 0;
    return ye_put_file(YE_K_FILE_CREATE, t, f, fl, hf);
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
    __u64 off = sizeof(struct ye_hdr);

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
    __u64 off = sizeof(struct ye_hdr);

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
    __u64 off = sizeof(struct ye_hdr);

    off = ye_put_ustr4k(b, off, YE_F_NAME, (void *)target);
    off = ye_put_upath(b, off, t, YE_F_UPATH, YE_F_BASE, ndfd, npath);
    off = ye_put_root(b, off, t);
    return ye_finish(b, off, YE_K_FILE_SYMLINK);
}

/* fchmod and fchown: an fd exists, so the name comes from the file object. */
/* kind: YE_K_FILE_CHMOD or YE_K_FILE_CHOWN. a: the mode, or the uid. b: the gid.
 * A descriptor that is gone by the time this runs leaves nothing that could name the file, but the
 * call succeeded: it is counted, and the process that arranged it is named. */
__noinline int ye_sc_fdattr(__u32 kind, long fd, __u32 a, __u32 b, __u32 hf)
{
    struct task_struct *t = (void *)bpf_get_current_task();
    struct file *f = ye_fd_file(t, fd);
    __u32 own[2] = { a, b };

    if (!f)
        ye_stat(YE_ST_MISMATCH);
    if (!ye_rate_ok(BPF_CORE_READ(t, tgid), kind))
        return 0;
    if (!f)
        return ye_notice(YE_N_MISMATCH, kind);
    struct ye_buf *buf = ye_begin(kind, t, hf);
    if (!buf)
        return 0;
    __u64 off = sizeof(struct ye_hdr);

    if (kind == YE_K_FILE_CHOWN)
        off = ye_put_raw(buf, off, YE_F_OWNER, own, sizeof(own));
    else
        off = ye_put_raw(buf, off, YE_F_MODE, &a, sizeof(a));
    off = ye_put_inode(buf, off, YE_F_PATH_INO, BPF_CORE_READ(f, f_inode));
    off = ye_put_path(buf, off, YE_F_PATH, BPF_CORE_READ(f, f_path.dentry), BPF_CORE_READ(f, f_path.mnt));
    return ye_finish(buf, off, kind);
}

/* chown, lchown, fchownat: the name is the string the process passed. uid or gid 0xffffffff
 * leaves that one as it is. */
__noinline int ye_sc_chown(long dfd, __u64 upath, __u32 uid, __u32 gid, __u32 hf)
{
    struct task_struct *t = (void *)bpf_get_current_task();
    __u32 own[2] = { uid, gid };

    if (!ye_rate_ok(BPF_CORE_READ(t, tgid), YE_K_FILE_CHOWN))
        return 0;
    struct ye_buf *b = ye_begin(YE_K_FILE_CHOWN, t, hf);
    if (!b)
        return 0;
    __u64 off = sizeof(struct ye_hdr);

    off = ye_put_raw(b, off, YE_F_OWNER, own, sizeof(own));
    off = ye_put_upath(b, off, t, YE_F_UPATH, YE_F_BASE, dfd, upath);
    off = ye_put_root(b, off, t);
    return ye_finish(b, off, YE_K_FILE_CHOWN);
}

/* setxattr, lsetxattr, fsetxattr: only the attribute that gives a file capabilities, which is
 * what setcap(8) writes. at: the descriptor when byfd is set, otherwise the address of the path.
 * The value (struct vfs_cap_data, 20 bytes, 24 with a user namespace) is copied as it is. */
/* Whether the attribute name at uname is that one. The kernel has just read it there. When it is
 * gone, another thread took it away in between, and no other event would say what happened: the
 * call is counted and the process is named. */
static __always_inline int ye_is_caps(struct task_struct *t, __u64 uname)
{
    static const char want[] = "security.capability";
    char name[24] = {};
    long n = bpf_probe_read_user_str(name, sizeof(name), (void *)uname);

    if (n < 0) {
        ye_stat(YE_ST_MISMATCH);
        if (ye_rate_ok(BPF_CORE_READ(t, tgid), YE_K_FILE_CAPS))
            ye_notice(YE_N_MISMATCH, YE_K_FILE_CAPS);
        return 0;
    }
    if (n != sizeof(want))
        return 0;
    for (int i = 0; i < (int)sizeof(want); i++)
        if (name[i] != want[i])
            return 0;
    return ye_rate_ok(BPF_CORE_READ(t, tgid), YE_K_FILE_CAPS);
}

/* The start of the record: the value, 24 bytes at most. */
static __always_inline __u64 ye_put_caps(struct ye_buf *b, __u64 uvalue, __u32 size)
{
    __u8 caps[24] = {};

    if (size > sizeof(caps))
        size = sizeof(caps);
    if (bpf_probe_read_user(caps, size & 31, (void *)uvalue))
        ((struct ye_hdr *)b->d)->flags |= YE_FL_UFAULT;
    return ye_put_raw(b, sizeof(struct ye_hdr), YE_F_CAPS, caps, sizeof(caps));
}

__noinline int ye_sc_setxattr(__u64 at, __u64 uname, __u64 uvalue, __u32 size, __u32 bh)
{
    struct task_struct *t = (void *)bpf_get_current_task();
    __u32 hf = bh >> 1, byfd = bh & 1;

    if (!ye_is_caps(t, uname))
        return 0;
    struct ye_buf *b = ye_begin(YE_K_FILE_CAPS, t, hf);
    if (!b)
        return 0;
    __u64 off = ye_put_caps(b, uvalue, size);
    if (byfd) {
        struct file *f = ye_fd_file(t, (int)at);

        off = ye_put_inode(b, off, YE_F_PATH_INO, BPF_CORE_READ(f, f_inode));
        off = ye_put_path(b, off, YE_F_PATH, BPF_CORE_READ(f, f_path.dentry), BPF_CORE_READ(f, f_path.mnt));
    } else {
        off = ye_put_upath(b, off, t, YE_F_UPATH, YE_F_BASE, YE_AT_FDCWD, at);
        off = ye_put_root(b, off, t);
    }
    return ye_finish(b, off, YE_K_FILE_CAPS);
}

/* setxattrat: the path is relative to a descriptor, and an empty one means the descriptor itself.
 * The value and its size are in a structure (struct xattr_args: address, size, flags). */
__noinline int ye_sc_setxattrat(long dfd, __u64 upath, __u64 uname, __u64 uargs, __u32 hf)
{
    struct task_struct *t = (void *)bpf_get_current_task();
    struct { __u64 value; __u32 size; __u32 flags; } x = {};
    char first = 0;

    if (!ye_is_caps(t, uname))
        return 0;
    struct ye_buf *b = ye_begin(YE_K_FILE_CAPS, t, hf);
    if (!b)
        return 0;
    bpf_probe_read_user(&x, sizeof(x), (void *)uargs);
    __u64 off = ye_put_caps(b, x.value, x.size);

    if (!upath || (!bpf_probe_read_user(&first, 1, (void *)upath) && !first)) {
        struct file *f = ye_fd_file(t, (int)dfd);

        off = ye_put_inode(b, off, YE_F_PATH_INO, BPF_CORE_READ(f, f_inode));
        off = ye_put_path(b, off, YE_F_PATH, BPF_CORE_READ(f, f_path.dentry), BPF_CORE_READ(f, f_path.mnt));
    } else {
        off = ye_put_upath(b, off, t, YE_F_UPATH, YE_F_BASE, dfd, upath);
        off = ye_put_root(b, off, t);
    }
    return ye_finish(b, off, YE_K_FILE_CAPS);
}

/* The source and the type of a mount, from the kernel's own object. With the interface mount(8) uses
 * from util-linux 2.39 on (fsopen, fsconfig, fsmount, move_mount) they are arguments of earlier
 * calls, and what the last one gets is a descriptor. The source is the name in /proc/mounts: of a
 * directory mounted a second time that is its device. */
static __always_inline __u64 ye_put_mount(struct ye_buf *b, __u64 off, struct vfsmount *mnt)
{
    __u32 mnt_off = __builtin_preserve_field_info(((struct mount *)0)->mnt, BPF_FIELD_BYTE_OFFSET);
    struct mount *m = (void *)mnt - mnt_off;

    if (!mnt || !bpf_core_field_exists(m->mnt_devname))
        return off;
    off = ye_put_kstr256(b, off, YE_F_NAME, BPF_CORE_READ(m, mnt_devname));
    return ye_put_kstr256(b, off, YE_F_FSTYPE, BPF_CORE_READ(mnt, mnt_sb, s_type, name));
}

/* The rare calls: one record with the class and the first four arguments, plus the names the
 * class has. ch: the class with the header flags above it. Rare on a quiet host does not mean
 * rare everywhere (a container start makes dozens of mounts), so these share the rate limit of
 * the busy classes, with a budget of their own. */
#define YE_CH(cls, hf) ((cls) | ((hf) << 8))
__noinline int ye_sc_op(__u32 ch, __u64 a0, __u64 a1, __u64 a2, __u64 a3)
{
    struct task_struct *t = (void *)bpf_get_current_task();
    __u32 cls = ch & 0xff, hf = ch >> 8;
    struct ye_op op = { .cls = cls, .a = { a0, a1, a2, a3 } };

    if (!ye_rate_ok(BPF_CORE_READ(t, tgid), YE_K_SYSOP))
        return 0;
    struct ye_buf *b = ye_begin(YE_K_SYSOP, t, hf);
    if (!b)
        return 0;
    __u64 off = sizeof(struct ye_hdr);

    off = ye_put_raw(b, off, YE_F_OP, &op, sizeof(op));
    switch (cls) {
    case YE_SC_MOUNT:                                   /* what, of which type, where */
        off = ye_put_ustr256(b, off, YE_F_NAME, (void *)a0);
        off = ye_put_ustr256(b, off, YE_F_FSTYPE, (void *)a2);
        off = ye_put_upath(b, off, t, YE_F_UPATH, YE_F_BASE, YE_AT_FDCWD, a1);
        break;
    case YE_SC_MOVE_MOUNT: {                            /* the same, as far as the kernel can still say */
        char first = 0;

        if (a1 && !bpf_probe_read_user(&first, 1, (void *)a1) && first)
            off = ye_put_ustr256(b, off, YE_F_NAME, (void *)a1);    /* a mount that is moved, by its path */
        else
            off = ye_put_mount(b, off, BPF_CORE_READ(ye_fd_file(t, (int)a0), f_path.mnt));
        off = ye_put_upath(b, off, t, YE_F_UPATH, YE_F_BASE, a2, a3);
        break;
    }
    case YE_SC_UMOUNT:
        off = ye_put_upath(b, off, t, YE_F_UPATH, YE_F_BASE, YE_AT_FDCWD, a0);
        break;
    case YE_SC_DELMOD:
    case YE_SC_PIVOT:
        off = ye_put_ustr256(b, off, YE_F_NAME, (void *)a0);
        break;
    case YE_SC_SETHOSTNAME: {                           /* not terminated: the length is argument 1 */
        char name[64] = {};
        __u32 n = a1 > 63 ? 63 : a1;

        asm volatile("" : "+r"(n));                     /* or the compiler finds the next limit needless, and the verifier misses it */
        bpf_probe_read_user(name, n & 63, (void *)a0);
        off = ye_put_raw(b, off, YE_F_NAME, name, sizeof(name));
        break;
    }
    case YE_SC_CHROOT:                                  /* the new root, from the kernel's own object */
        off = ye_put_path(b, off, YE_F_PATH, BPF_CORE_READ(t, fs, root.dentry), BPF_CORE_READ(t, fs, root.mnt));
        break;
    }
    return ye_finish(b, off, YE_K_SYSOP);
}

/* memfd_create: the returned fd should hold a memfd. An fd number is a name too: another
 * thread can close or replace it before this runs, and seccomp can invent the return value.
 * So the object is checked, and a mismatch is reported as one instead of being named after
 * whatever sits at that number. */
__noinline int ye_sc_memfd(long fd, __u32 flags, __u32 hf)
{
    struct task_struct *t = (void *)bpf_get_current_task();
    struct file *f = ye_fd_file(t, fd);
    if (!ye_rate_ok(BPF_CORE_READ(t, tgid), YE_K_MEMFD))
        return 0;
    struct ye_buf *b = ye_begin(YE_K_MEMFD, t, hf);
    if (!b)
        return 0;
    struct ye_hdr *h = (void *)b->d;
    __u64 off = sizeof(*h);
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

    if (!ye_rate_ok(BPF_CORE_READ(t, tgid), YE_K_PTRACE))
        return 0;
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
            __u64 st = ye_start(tracee);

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

    if (!ye_rate_ok(BPF_CORE_READ(t, tgid), YE_K_CRED))
        return 0;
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

/* The socket behind descriptor n of task t, or NULL when the descriptor holds something else. */
static __always_inline struct sock *ye_fd_sock(struct task_struct *t, long n)
{
    struct file *f = ye_fd_file(t, n);

    if (!f || BPF_CORE_READ(f, f_inode, i_sb, s_magic) != YE_SOCKFS_MAGIC)
        return 0;
    struct socket *sock = BPF_CORE_READ(f, private_data);
    return BPF_CORE_READ(sock, sk);
}

/* accept, accept4: the returned fd is the connected socket; the caller is the acceptor. */
__noinline int ye_sc_accept(long ret, __u32 hf)
{
    struct task_struct *t = (void *)bpf_get_current_task();
    struct sock *sk = ye_fd_sock(t, ret);
    struct ye_rec_tcp r = {};

    if (!sk)
        ye_stat(YE_ST_MISMATCH);                        /* closed or replaced by another thread already */
    else {
        __u32 proto = BPF_CORE_READ_BITFIELD_PROBED(sk, sk_protocol);

        /* A unix socket is not reported, and not counted by the limit. Multipath TCP is what
         * servers written in Go listen with by default, and a peer that speaks it too is
         * accepted as a socket of that protocol. */
        if (proto != YE_IPPROTO_TCP && proto != YE_IPPROTO_MPTCP)
            return 0;
    }
    if (!ye_rate_ok(BPF_CORE_READ(t, tgid), YE_K_TCP_ACCEPT))
        return 0;
    if (!sk)
        return ye_notice(YE_N_MISMATCH, YE_K_TCP_ACCEPT);
    __u16 fam = BPF_CORE_READ(sk, __sk_common.skc_family);

    if (fam != YE_AF_INET && fam != YE_AF_INET6)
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

/* bind: a UDP socket that will receive on a port the program chose. UDP has no listen(2), so this
 * is the moment a UDP service appears. A bind to port 0 lets the kernel choose, which is what a
 * client does: the lock bit is not set then, and nothing is reported. UDP-Lite sends through the
 * same functions as UDP and is reported as it. */
__noinline int ye_sc_bind(long fd, __u32 hf)
{
    struct task_struct *t = (void *)bpf_get_current_task();
    struct sock *sk = ye_fd_sock(t, fd);
    struct ye_rec_tcp r = {};
    __u16 fam = BPF_CORE_READ(sk, __sk_common.skc_family);

    if (!sk) {
        /* The call succeeded, so there was a socket: another thread closed or replaced it. */
        ye_stat(YE_ST_MISMATCH);
        return ye_rate_ok(BPF_CORE_READ(t, tgid), YE_K_UDP_BIND) ? ye_notice(YE_N_MISMATCH, YE_K_UDP_BIND) : 0;
    }
    __u32 proto = BPF_CORE_READ_BITFIELD_PROBED(sk, sk_protocol);
    if ((fam != YE_AF_INET && fam != YE_AF_INET6) || (proto != YE_IPPROTO_UDP && proto != YE_IPPROTO_UDPLITE))
        return 0;
    if (!(BPF_CORE_READ_BITFIELD_PROBED(sk, sk_userlocks) & YE_BINDPORT_LOCK) || !ye_rate_ok(BPF_CORE_READ(t, tgid), YE_K_UDP_BIND))
        return 0;
    ye_fill_hdr(&r.h, YE_K_UDP_BIND, t);
    r.h.flags |= hf;
    r.h.len = sizeof(r);
    r.t1.id = YE_F_SOCK;
    r.t1.len = sizeof(r.s);
    ye_tuple(sk, &r.s, fam);
    r.t2.id = YE_F_ERR;
    r.t2.len = sizeof(r.err);
    return ye_submit(&r, sizeof(r), YE_K_UDP_BIND);
}

/* ---- the syscall-exit program ---- */

/* Where the number and the arguments of a system call are in the saved registers. On arm64 the
 * result replaces the first argument in its register, which is why the kernel keeps a copy. */
#if defined(__TARGET_ARCH_arm64)
#define YE_REGS struct pt_regs___a64
#define YE_NR(r) ((__u32)(r)->syscallno)
#else
#define YE_REGS struct pt_regs___x86
#define YE_NR(r) ((__u32)((r)->orig_ax & ~0x40000000UL))  /* x32 numbers carry this bit */
#endif

/* The two syscall programs exist twice. ye_sys_exit gets the current task as a pointer the
 * verifier trusts and reads its members directly, which is the cheap way in a program that runs
 * after every system call of the host; that takes Linux 5.11. ye_sys_exit_c is for older kernels
 * (5.8 to 5.10, and distribution kernels with a newer BPF than their version says): it gets the
 * task as a number and copies every member out with a helper. The code is the same function for
 * both; "trusted" is a constant in each. */
#define YE_CUR(cur, trusted, member) ((trusted) ? (cur)->member : BPF_CORE_READ(cur, member))

/* Which class of syscall is this, if any? One flag and one inlined array lookup. */
/* nr: the system call number without the x32 bit. *compat is set when the call came in through
 * the 32-bit entry of a 64-bit kernel. Those calls are numbered differently, hence the second
 * table. x86 marks such a call in thread_info.status (TS_COMPAT) while it serves it (int 0x80 or
 * sysenter, also from a 64-bit program); on arm64 it is a property of the task (TIF_32BIT). Where
 * the kernel has no such member, bpf_core_field_exists() removes the test when the program is
 * loaded. */
static __always_inline __u32 ye_class(struct task_struct *cur, int trusted, __u32 nr, __u32 *compat)
{
    __u8 *cls;

    *compat = 0;
#if defined(__TARGET_ARCH_arm64)
    *compat = (YE_CUR(cur, trusted, thread_info.flags) & YE_TIF_32BIT) != 0;
#else
    if (bpf_core_field_exists(cur->thread_info.status))
        *compat = YE_CUR(cur, trusted, thread_info.status) & YE_TS_COMPAT;
#endif
    if (*compat)
        cls = bpf_map_lookup_elem(&ye_sys32, &nr);
    else
        cls = bpf_map_lookup_elem(&ye_sys, &nr);
    return cls ? *cls : 0;
}

/* Classes whose event rests on the return value alone: there is no kernel object to check. */
/* These are unlink, rename, chmod, chown, link, symlink and setxattr (each with its "at" forms),
 * ptrace, and the rare calls. The other classes leave something that can be looked at: a
 * descriptor whose object is checked (open, memfd_create, accept, bind, bpf) or the credentials
 * themselves (the set*id calls). */
static __always_inline int ye_result_only(__u32 cls)
{
    return (cls >= YE_SC_UNLINK && cls <= YE_SC_FCHMODAT) || cls == YE_SC_PTRACE || (cls >= YE_SC_LINK && cls <= YE_SC_FSETXATTR) ||
           cls == YE_SC_SETXATTRAT || cls == YE_SC_SOCKETCALL || cls >= YE_SC_OP_FIRST;
}

/* Optional (--verify-entry). seccomp can make a syscall return 0 without running it
 * (SECCOMP_RET_ERRNO with errno 0). The exit tracepoint still fires for such a call; the
 * entry tracepoint, which sits after seccomp, does not. So an exit with no entry is a result
 * the process gave itself, and its event would be a forgery. */
/* The two entry programs mark the thread as having entered system call nr. The mark is nr + 1, so
 * that 0 means "no mark". */
static __always_inline int ye_enter_do(YE_REGS *regs, long id)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    __u32 nr = id & ~0x40000000UL, compat;
    __u32 cls = ye_class(cur, 1, nr, &compat);

    if (!ye_result_only(cls))
        return 0;
    __u32 *m = bpf_task_storage_get(&ye_entered, cur, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
    if (m)
        *m = nr + 1;
    return 0;
}
SEC("tp_btf/sys_enter")
int BPF_PROG(ye_sys_enter, YE_REGS *regs, long id) { return ye_enter_do(regs, id); }
SEC("tp_btf/sys_enter")     /* setting the mark twice does no harm */
int BPF_PROG(ye_sys_enter_t, YE_REGS *regs, long id) { return ye_enter_do(regs, id); }

SEC("tp_btf/sys_enter")
int BPF_PROG(ye_sys_enter_c, YE_REGS *regs, long id)
{
    struct task_struct *cur = (void *)bpf_get_current_task();
    __u32 nr = id & ~0x40000000UL, compat, mark = nr + 1;
    __u32 cls = ye_class(cur, 0, nr, &compat);

    if (!ye_result_only(cls))
        return 0;
    __u32 tid = (__u32)bpf_get_current_pid_tgid();
    bpf_map_update_elem(&ye_entered_c, &tid, &mark, BPF_ANY);
    return 0;
}

/* Take the mark of the current thread: what it was, and 0 from now on. */
static __always_inline __u32 ye_take_mark(struct task_struct *cur, int trusted)
{
    __u32 *m, seen;

    if (trusted) {
        m = bpf_task_storage_get(&ye_entered, cur, 0, 0);
    } else {
        __u32 tid = (__u32)bpf_get_current_pid_tgid();
        m = bpf_map_lookup_elem(&ye_entered_c, &tid);
    }
    seen = m ? *m : 0;
    if (m)
        *m = 0;
    return seen;
}

#if !defined(__TARGET_ARCH_arm64)
/* socketcall(2): the one entry through which older 32-bit x86 code reaches every socket call.
 * call: which one it is. uargs: its arguments, 32 bits each, in the memory of the process. Read
 * here a second time after the kernel did, so for bind the descriptor could be another one by
 * now; what is reported is what that descriptor holds. */
static __always_inline int ye_socketcall(__u32 call, __u64 uargs, long ret, __u32 hf)
{
    __u32 a[3] = {};

    /* One entry for calls of two modules, so what is switched off has to be sorted out here. */
    if ((call == 5 || call == 18) && ret >= 0)          /* SYS_ACCEPT, SYS_ACCEPT4 */
        return YE_ON(YE_K_TCP_ACCEPT) ? ye_sc_accept(ret, hf) : 0;
    if (call != 1 && call != 2)                         /* SYS_SOCKET, SYS_BIND */
        return 0;
    if (ret < 0 || bpf_probe_read_user(a, sizeof(a), (void *)uargs))
        return 0;
    if (call == 2)
        return YE_ON(YE_K_UDP_BIND) ? ye_sc_bind((int)a[0], hf) : 0;
    if (!YE_ON(YE_K_SYSOP))
        return 0;
    if (a[0] == YE_AF_PACKET || ((a[0] == YE_AF_INET || a[0] == YE_AF_INET6) && (a[1] & 0xf) == YE_SOCK_RAW))
        return ye_sc_op(YE_CH(YE_SC_RAWSOCK, hf), a[0], a[1], a[2], 0);
    return 0;
}
#endif

/* ye_exit_work: the syscall-exit program from the point where the call is known to be of a class
 * that is looked at. regs: the saved user registers of the call. ret: its return value.
 * Steps: for a class that rests on the return value, check the entry mark or set YE_FL_FILTERED;
 * take the arguments from the registers the entry used; call the handler of the class, and only
 * for a call that succeeded. */
static __always_inline int ye_exit_work(YE_REGS *regs, long ret, struct task_struct *cur, int trusted, __u32 nr, __u32 cls, __u32 compat)
{
    /* hf collects the header flags for the record the handler will write. */
    __u32 hf = compat ? YE_FL_COMPAT : 0;
    if (ye_result_only(cls)) {
        if (ye_c.flags & YE_CFG_VERIFY_ENTRY) {
            /* Always consume the mark, also on failure: a leftover mark from a failed call
             * would vouch for a later forged one. */
            __u32 seen = ye_take_mark(cur, trusted);

            if (ret >= 0 && seen != nr + 1) {
                ye_stat(YE_ST_SKIPPED);
                return ye_notice(YE_N_SKIPPED, cls);
            }
        } else {
            /* Not checking entries: at least say when the caller is in a position to invent
             * the result (a seccomp filter of its own, or a tracer that emulates syscalls). */
            if (bpf_core_field_exists(cur->seccomp.mode) && YE_CUR(cur, trusted, seccomp.mode))
                hf |= YE_FL_FILTERED;
            if (cls != YE_SC_PTRACE && YE_CUR(cur, trusted, ptrace))   /* a successful TRACEME sets this itself */
                hf |= YE_FL_FILTERED;
        }
    }

    /* The registers are scalars the kernel already consumed: they cannot be raced. They are 64
     * bits wide, and the kernel uses as many as its argument has: 32 of a 32-bit call and of an int
     * argument of any call. The rest is whatever the process left there, so it has to be cut off
     * before a comparison: otherwise one stray bit is enough to hide a call. */
    __u64 a0, a1, a2, a3, a4;
#if defined(__TARGET_ARCH_arm64)
    a0 = regs->orig_x0; a1 = regs->regs[1]; a2 = regs->regs[2]; a3 = regs->regs[3]; a4 = regs->regs[4];
#else
    /* The 32-bit entry passes arguments in bx, cx, dx, si, di; the native one in di, si, dx, r10, r8. */
    if (compat) {
        a0 = regs->bx; a1 = regs->cx; a2 = regs->dx; a3 = regs->si; a4 = regs->di;
    } else {
        a0 = regs->di; a1 = regs->si; a2 = regs->dx; a3 = regs->r10; a4 = regs->r8;
    }
#endif
    if (compat) {
        a0 = (__u32)a0; a1 = (__u32)a1; a2 = (__u32)a2; a3 = (__u32)a3; a4 = (__u32)a4;
    }
    /* One case per class. The condition in front of a handler is the kernel's definition of success
     * for that call (0, or a descriptor that is not negative). For open and openat it is also a
     * filter: whether the flags can lead to an event that is wanted at all. */
    __u64 ofl = 0;
    switch (cls) {
    case YE_SC_OPEN:
        ofl = a1;
        goto opened;
    case YE_SC_OPENAT:
        ofl = a2;
    opened:
        if (ret < 0)
            return 0;
        if ((ofl & (YE_O_CREAT | YE_O_TMPFILE)) || ((ofl & YE_O_ACCMODE) && YE_ON(YE_K_FILE_WRITE)) ||
            (!(ofl & YE_O_ACCMODE) && (ye_c.flags & YE_CFG_WATCH)))
            return ye_sc_open(ret, hf, ((ofl & (YE_O_CREAT | YE_O_EXCL)) == (YE_O_CREAT | YE_O_EXCL) ? YE_HOW_SURE : 0) |
                                       (ofl & YE_O_TRUNC ? YE_HOW_TRUNC : 0));
        return 0;
    case YE_SC_CREAT:
        return ret >= 0 ? ye_sc_open(ret, hf, YE_HOW_TRUNC) : 0;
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
        return ret == 0 ? ye_sc_fdattr(YE_K_FILE_CHMOD, (int)a0, a1, 0, hf) : 0;
    case YE_SC_CHOWN:
        return ret == 0 ? ye_sc_chown(YE_AT_FDCWD, a0, a1, a2, hf) : 0;
    case YE_SC_FCHOWNAT:
        return ret == 0 ? ye_sc_chown(a0, a1, a2, a3, hf) : 0;
    case YE_SC_FCHOWN:
        return ret == 0 ? ye_sc_fdattr(YE_K_FILE_CHOWN, (int)a0, a1, a2, hf) : 0;
    case YE_SC_SETXATTR:
        return ret == 0 ? ye_sc_setxattr(a0, a1, a2, a3, hf << 1) : 0;
    case YE_SC_FSETXATTR:
        return ret == 0 ? ye_sc_setxattr(a0, a1, a2, a3, hf << 1 | 1) : 0;
    case YE_SC_SETXATTRAT:
        return ret == 0 ? ye_sc_setxattrat(a0, a1, a3, a4, hf) : 0;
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
        return (__u32)ret != (__u32)a0 ? ye_sc_cred(hf) : 0;    /* the id it had already: nothing to say */
    case YE_SC_BPF:
        /* bpf(2) has many commands. Only the load of a program is an event. */
        return ret >= 0 && (__u32)a0 == YE_BPF_PROG_LOAD ? ye_sc_bpf(ret, hf) : 0;
    case YE_SC_ACCEPT:
        return ret >= 0 ? ye_sc_accept(ret, hf) : 0;
    case YE_SC_BIND:
        return ret == 0 ? ye_sc_bind((int)a0, hf) : 0;
#if !defined(__TARGET_ARCH_arm64)
    case YE_SC_SOCKETCALL:
        return ye_socketcall(a0, a1, ret, hf);
#endif
    case YE_SC_RAWSOCK:
        a0 = (__u32)a0;
        if (ret >= 0 && (a0 == YE_AF_PACKET || ((a0 == YE_AF_INET || a0 == YE_AF_INET6) && (a1 & 0xf) == YE_SOCK_RAW)))
            return ye_sc_op(YE_CH(cls, hf), a0, a1, a2, a3);
        return 0;
    }
    if (cls >= YE_SC_OP_FIRST && ret >= 0)
        return ye_sc_op(YE_CH(cls, hf), a0, a1, a2, a3);
    return 0;
}

/* The syscall-exit program: one for the file module, the kernel module's memfd, ptrace,
 * credential, BPF-load and rare-call events, accepted connections and UDP binds. It finds the
 * class of the call, and most runs end there: this runs after every syscall on the host. */
static __always_inline int ye_exit_sys(YE_REGS *regs, long ret, int second)
{
    struct task_struct *cur = bpf_get_current_task_btf();
    __u32 nr = YE_NR(regs), compat;
    __u32 cls = ye_class(cur, 1, nr, &compat);

    if (!cls)
        return 0;
    if (ye_done_by_first(YE_T_SYS, second, 0))
        return 0;
    ye_exit_work(regs, ret, cur, 1, nr, cls, compat);
    ye_leave();
    return 0;
}
SEC("tp_btf/sys_exit")
int BPF_PROG(ye_sys_exit, YE_REGS *regs, long ret) { return ye_exit_sys(regs, ret, 0); }
SEC("tp_btf/sys_exit")
int BPF_PROG(ye_sys_exit_t, YE_REGS *regs, long ret) { return ye_exit_sys(regs, ret, 1); }

SEC("tp_btf/sys_exit")
int BPF_PROG(ye_sys_exit_c, YE_REGS *regs, long ret)
{
    struct task_struct *cur = (void *)bpf_get_current_task();
    __u32 nr = YE_NR(regs), compat;
    __u32 cls = ye_class(cur, 0, nr, &compat);

    if (!cls)
        return 0;
    ye_enter();
    ye_exit_work(regs, ret, cur, 0, nr, cls, compat);
    ye_leave();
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
static __always_inline int ye_tcp_change(struct sock *sk, int oldstate, int newstate)
{
    /* An active open normally goes SYN_SENT -> ESTABLISHED. A simultaneous open (both ends
     * connect to each other; a socket connecting to its own port is the one-host case) goes
     * SYN_SENT -> SYN_RECV -> ESTABLISHED, so that second step is looked at too. */
    int simopen = oldstate == YE_TCP_SYN_RECV && (newstate == YE_TCP_ESTABLISHED || newstate == YE_TCP_CLOSE);
    if (newstate != YE_TCP_SYN_SENT && newstate != YE_TCP_LISTEN && oldstate != YE_TCP_SYN_SENT && !simopen)
        return 0;
    if (BPF_CORE_READ_BITFIELD_PROBED(sk, sk_protocol) != YE_IPPROTO_TCP)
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
        o.start = ye_start(t);
        /* Asked here and not when the outcome arrives: this is the process that connects. */
        o.quiet = !ye_rate_ok(o.tgid, YE_K_TCP_CONNECT);
        bpf_map_update_elem(&ye_sock, &key, &o, BPF_ANY);
        return 0;
    }
    if (newstate == YE_TCP_LISTEN) {
        kind = YE_K_TCP_LISTEN;
        if (!ye_rate_ok(BPF_CORE_READ(t, tgid), kind))
            return 0;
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
        if (o->quiet) {
            bpf_map_delete_elem(&ye_sock, &key);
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

static __always_inline int ye_tcp_do(struct sock *sk, int oldstate, int newstate, int second)
{
    __u64 ev = 0;

    /* The address as a plain number: the verifier refuses to calculate with a pointer. */
    if (ye_c.flags & YE_CFG_NOPREEMPT)
        bpf_probe_read_kernel(&ev, sizeof(ev), &sk);
    if (ye_done_by_first(YE_T_TCP, second, ev ^ (__u64)newstate << 56 ^ (__u64)oldstate << 48))
        return 0;
    ye_tcp_change(sk, oldstate, newstate);
    ye_leave();
    return 0;
}
SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(ye_tcp_state, struct sock *sk, int oldstate, int newstate) { return ye_tcp_do(sk, oldstate, newstate, 0); }
SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(ye_tcp_state_t, struct sock *sk, int oldstate, int newstate) { return ye_tcp_do(sk, oldstate, newstate, 1); }

/* UDP. There is no connection to report, so the unit is a flow: one process sending to one
 * address and port, reported once a window (ye_seen_before). The programs sit on the entry of
 * the two kernel functions every UDP datagram goes through, whatever the process used to send it
 * (sendto, sendmsg, sendmmsg, write, io_uring), and cost nothing for anything that is not UDP.
 * They run before the datagram is sent: an attempt the network then refuses is reported as well.
 *
 * A query to port 53 is reported as such, with the start of the message, from which user space
 * reads the name and the type. Those are not flows and are not reported twice.
 *
 * Replies of a server look the same as requests of a client here. The sender is taken for a
 * server when the program chose its own port and that port is below the peer's: DNS, DHCP, NTP
 * and QUIC servers answer clients on high ports. The server itself was reported when it bound the
 * port (ye_sc_bind), and its clients would be a flood. But any program can choose a port to look
 * like that, so a sample is reported and marked (YE_FL_BOUND): up to YE_REPLY_PLACES peers a
 * window for a process and port. Which peers those are depends on a random number, so that a
 * program cannot hide one behind another. The rest is counted (YE_ST_REPLY). */
#define YE_REPLY_PLACES 8
#define YE_DNS_MAX 256          /* bytes of a query that are kept: the longest name is 255 */
struct ye_rec_dns { struct ye_hdr h; struct ye_tlv t1; struct ye_sock s; struct ye_tlv t2; __u8 m[YE_DNS_MAX]; } YE_REC;
struct { __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY); __uint(max_entries, 4); __type(key, __u32); __type(value, struct ye_rec_dns); } ye_dnsbuf SEC(".maps");

/* Where the first byte to send is, in the memory of the process. The data is one buffer or a
 * list of them; of a list only the first is looked at, which holds the whole of a DNS query
 * from every resolver library known to this project. */
static __always_inline void *ye_first_buf(struct msghdr *msg, __u64 *len)
{
    struct iov_iter *it = &msg->msg_iter;
    struct iov_iter___ubuf *u = (void *)it;
    const struct iovec *v;
    struct iovec first = {};

    if (bpf_core_field_exists(u->ubuf) && bpf_core_enum_value_exists(enum iter_type___ye, ITER_UBUF___ye) &&
        BPF_CORE_READ(u, iter_type) == bpf_core_enum_value(enum iter_type___ye, ITER_UBUF___ye)) {
        *len = BPF_CORE_READ(u, count);
        return BPF_CORE_READ(u, ubuf);
    }
    struct iov_iter___new *n = (void *)it;
    if (bpf_core_field_exists(n->__iov))
        v = BPF_CORE_READ(n, __iov);
    else
        v = BPF_CORE_READ((struct iov_iter___old *)it, iov);
    bpf_probe_read_kernel(&first, sizeof(first), v);
    *len = first.iov_len;
    return first.iov_base;
}

/* The report of a DNS query, for which the caller has put the addresses into this CPU's
 * ye_dnsbuf. buf, n: the data and its length. which: the buffer, one for each program and each
 * copy of it, because one can be preempted by another. When it was a query the record's kind says
 * so afterwards (YE_K_DNS); it is 0 when the data is something else that merely goes to port 53. The
 * answer does not travel as the return value because kernels of the 5.9 generation (RHEL 8.4)
 * insist that a global function in such a program returns 0. */
__noinline int ye_dns(__u64 buf, __u64 n, __u32 which)
{
    __u32 z = which & 3;
    struct ye_rec_dns *r = bpf_map_lookup_elem(&ye_dnsbuf, &z);

    if (!r || n < 17)                                   /* a header (12) and the shortest question (5) */
        return 0;
    __u32 len = n > YE_DNS_MAX - 1 ? YE_DNS_MAX - 1 : n;
    __builtin_memset(r->m, 0, sizeof(r->m));
    if (bpf_probe_read_user(r->m, len & (YE_DNS_MAX - 1), (void *)buf))
        return 0;
    /* A query (the top bit of the flags is 0) with one question, which is what resolvers send. */
    if ((r->m[2] & 0x80) || r->m[4] || r->m[5] != 1)
        return 0;
    struct task_struct *t = (void *)bpf_get_current_task();
    ye_fill_hdr(&r->h, YE_K_DNS, t);
    if (!ye_rate_ok(r->h.tgid, YE_K_DNS))
        return 0;
    r->h.len = sizeof(*r);
    r->t1.id = YE_F_SOCK;
    r->t1.len = sizeof(r->s);
    r->t2.id = YE_F_DNS;
    r->t2.len = sizeof(r->m);
    return ye_submit(r, sizeof(*r), YE_K_DNS);
}

static __always_inline int ye_udp_send(struct sock *sk, struct msghdr *msg, int v6, int second)
{
    struct task_struct *t = (void *)bpf_get_current_task();
    struct ye_rec_tcp r = {};
    void *to = BPF_CORE_READ(msg, msg_name);
    __u16 fam = v6 ? YE_AF_INET6 : YE_AF_INET;

    /* The local end from the socket. The remote end is what the caller named, or on a connected
     * socket the peer the socket keeps. */
    ye_tuple(sk, &r.s, fam);
    if (to) {
        struct { __u16 family; __be16 port; __u8 rest[24]; } a = {};   /* sockaddr_in or sockaddr_in6 */

        /* Shorter than an address: the send will fail, and what lies there is not the caller's. */
        if (BPF_CORE_READ(msg, msg_namelen) < (v6 ? 24 : 16) || bpf_probe_read_kernel(&a, v6 ? sizeof(a) : 16, to))
            return 0;
        if (v6 && a.family != YE_AF_INET6)
            return 0;                                   /* an IPv4 address: udp_sendmsg is called for it */
        r.s.rport = bpf_ntohs(a.port);
        __builtin_memset(r.s.raddr, 0, sizeof(r.s.raddr));
        if (v6)
            __builtin_memcpy(r.s.raddr, a.rest + 4, 16);
        else
            __builtin_memcpy(r.s.raddr, a.rest, 4);
    }
    __u64 hi, lo;
    __builtin_memcpy(&hi, r.s.raddr, 8);
    __builtin_memcpy(&lo, r.s.raddr + 8, 8);
    if (v6 && !hi && (lo & 0xffffffffULL) == 0xffff0000ULL)
        return 0;                                       /* ::ffff:a.b.c.d: udp_sendmsg is called for it */
    if (!r.s.rport)
        return 0;
    if (r.s.rport == 53 && YE_ON(YE_K_DNS)) {
        __u32 z = v6 | second << 1;
        struct ye_rec_dns *d = bpf_map_lookup_elem(&ye_dnsbuf, &z);
        __u64 n = 0;
        void *buf = ye_first_buf(msg, &n);

        if (d) {
            d->s = r.s;
            d->h.kind = 0;
            ye_dns((__u64)buf, n, z);
            if (d->h.kind == YE_K_DNS)
                return 0;
        }
    }
    if (!YE_ON(YE_K_UDP))
        return 0;
    int server = r.s.lport < r.s.rport && (BPF_CORE_READ_BITFIELD_PROBED(sk, sk_userlocks) & YE_BINDPORT_LOCK);
    if (server) {
        /* Every peer falls into one of a few places, and a place is reported once a window. The
         * window is there also when repeats are not suppressed otherwise: a server has no end of
         * peers. */
        __u32 place = ((hi ^ (lo << 1) ^ ye_c.seed) * 0x9e3779b97f4a7c15ULL) >> 32;

        if (ye_seen_before(t, YE_K_UDP | 1U << 9 | (__u32)r.s.lport << 16, place % YE_REPLY_PLACES, 0, ye_c.seen_s ? ye_c.seen_s : 60, YE_ST_REPLY))
            return 0;
    } else if (ye_seen_before(t, YE_K_UDP | (__u32)v6 << 8 | (__u32)r.s.rport << 16, hi, lo, ye_c.seen_s, YE_ST_SEEN)) {
        return 0;
    }
    if (!ye_rate_ok(BPF_CORE_READ(t, tgid), YE_K_UDP))
        return 0;
    ye_fill_hdr(&r.h, YE_K_UDP, t);
    if (server)
        r.h.flags |= YE_FL_BOUND;
    r.h.len = sizeof(r);
    r.t1.id = YE_F_SOCK;
    r.t1.len = sizeof(r.s);
    r.t2.id = YE_F_ERR;
    r.t2.len = sizeof(r.err);
    return ye_submit(&r, sizeof(r), YE_K_UDP);
}

static __always_inline int ye_udp_do(struct sock *sk, struct msghdr *msg, int v6, int second)
{
    if (ye_done_by_first(v6 ? YE_T_UDP6 : YE_T_UDP4, second, 0))
        return 0;
    ye_udp_send(sk, msg, v6, second);
    ye_leave();
    return 0;
}
SEC("fentry/udp_sendmsg")
int BPF_PROG(ye_udp4, struct sock *sk, struct msghdr *msg) { return ye_udp_do(sk, msg, 0, 0); }
SEC("fentry/udp_sendmsg")
int BPF_PROG(ye_udp4_t, struct sock *sk, struct msghdr *msg) { return ye_udp_do(sk, msg, 0, 1); }
SEC("fentry/udpv6_sendmsg")
int BPF_PROG(ye_udp6, struct sock *sk, struct msghdr *msg) { return ye_udp_do(sk, msg, 1, 0); }
SEC("fentry/udpv6_sendmsg")
int BPF_PROG(ye_udp6_t, struct sock *sk, struct msghdr *msg) { return ye_udp_do(sk, msg, 1, 1); }

/* The same two for a kernel that cannot attach a program to the entry of a function (arm64
 * before Linux 6.4): kprobes, which can sit on nearly any instruction and cost more for it. ye-kern
 * finds out which of the two this kernel takes. They run with preemption off and need no second copy. A kprobe program gets the saved registers; the
 * places of the first two arguments are part of the user interface (struct user_pt_regs). */
#if defined(__TARGET_ARCH_arm64)
#define YE_ARG1(ctx) ((void *)((__u64 *)(ctx))[0])
#define YE_ARG2(ctx) ((void *)((__u64 *)(ctx))[1])
#else
#define YE_ARG1(ctx) ((void *)((__u64 *)(ctx))[14])     /* rdi */
#define YE_ARG2(ctx) ((void *)((__u64 *)(ctx))[13])     /* rsi */
#endif

SEC("kprobe/udp_sendmsg")
int ye_udp4_k(void *ctx)
{
    ye_enter();
    ye_udp_send(YE_ARG1(ctx), YE_ARG2(ctx), 0, 0);
    ye_leave();
    return 0;
}

SEC("kprobe/udpv6_sendmsg")
int ye_udp6_k(void *ctx)
{
    ye_enter();
    ye_udp_send(YE_ARG1(ctx), YE_ARG2(ctx), 1, 0);
    ye_leave();
    return 0;
}

/* What programs report to the kernel's audit system: PAM, sshd, sudo and the account tools say who
 * logged on or failed to and what they changed. The kernel passes these messages on to whoever
 * listens (kern/audit.c), but only while auditing is switched on, and on many distributions
 * nothing switches it on: then it throws them away. The programs send them all the same, so they
 * are read here, where they come in, and nothing about the host has to change.
 * Anybody can send to that socket. The kernel looks at the sender's rights behind this point, so the
 * same is asked here: CAP_AUDIT_WRITE in the host's own user namespace, for the process that sends
 * and for the one that opened the socket (as in netlink_capable(); without the second, a set-uid
 * program could be made to write to a socket somebody else had opened). What a security module says
 * is not asked: a program of root's that AppArmor or SELinux forbids to send these messages is
 * reported here all the same. */
#define YE_CAP_AUDIT_WRITE 29
static __always_inline int ye_may_audit(const struct cred *c)
{
    __u64 caps = 0;

    BPF_CORE_READ_INTO(&caps, c, cap_effective);
    return ((caps >> YE_CAP_AUDIT_WRITE) & 1) && BPF_CORE_READ(c, user_ns) && BPF_CORE_READ(c, user_ns, level) == 0;
}

/* The types that say something about users: the same list as wanted_type() in kern/audit.c. */
static __always_inline int ye_audit_type(__u32 t)
{
    return (t >= 1100 && t <= 1102) || t == 1105 || t == 1106 || t == 1108 || t == 1109 || (t >= 1112 && t <= 1117) || t == 1123 || t == 1132 || t == 1133;
}

/* Read the message into the ring and submit it. room is a constant and a power of two: what is asked of the ring has to
 * be known when the program is loaded, so there are two sizes, and nearly every message is short. */
static __always_inline int ye_audit_put(struct task_struct *t, __u32 type, void *text, __u32 n, const __u32 room)
{
    struct ye_rec_audit *r;
    __u64 fl = 0;

    if (!ye_may_submit(YE_K_AUDIT, &fl))
        return 0;
    r = bpf_ringbuf_reserve(&ye_events, __builtin_offsetof(struct ye_rec_audit, text) + room, 0);
    if (!r) {
        ye_stat(YE_ST_DROP + YE_K_AUDIT);
        return 0;
    }
    ye_fill_hdr(&r->h, YE_K_AUDIT, t);
    r->type = type;
    r->loginuid = r->sessionid = 0xffffffff;
    if (bpf_core_field_exists(t->loginuid)) {
        r->loginuid = BPF_CORE_READ(t, loginuid.val);
        r->sessionid = BPF_CORE_READ(t, sessionid);
    }
    r->len = n < room ? n : room - 1;
    n = *(volatile __u32 *)&r->len & (room - 1);        /* why it is read back: see ye_len */
    if (bpf_probe_read_kernel(r->text, n, text))
        r->len = 0;
    bpf_ringbuf_submit(r, fl);
    ye_stat(YE_ST_SUBMIT + YE_K_AUDIT);
    return 0;
}

/* One packet can hold several messages, one behind the other, and the kernel takes them all. libaudit,
 * which PAM, sshd and the account tools send with, puts one into a packet; more than YE_AUDIT_MSGS
 * are not looked at. */
#define YE_AUDIT_MSGS 4
static __always_inline int ye_audit_msg(struct sk_buff *skb)
{
    struct task_struct *t = (void *)bpf_get_current_task();
    struct netlink_skb_parms *from = (void *)skb + bpf_core_field_offset(skb->cb);
    unsigned char *data = BPF_CORE_READ(skb, data);
    __u32 room = BPF_CORE_READ(skb, len);
    int may = 0;

    for (int i = 0; i < YE_AUDIT_MSGS; i++) {
        struct { __u32 len; __u16 type; __u16 flags; } m = {}; /* the start of a struct nlmsghdr, which is 16 bytes */
        __u32 n;

        if (room < 16 || bpf_probe_read_kernel(&m, sizeof(m), data) || m.len < 16 || m.len > room)
            return 0;
        if (ye_audit_type(m.type) && m.len >= 18) {
            if (!may && (!ye_may_audit(BPF_CORE_READ(t, cred)) || !ye_may_audit(BPF_CORE_READ(from, sk, sk_socket, file, f_cred))))
                return 0;
            may = 1;
            if (!ye_rate_ok(BPF_CORE_READ(t, tgid), YE_K_AUDIT))
                return 0;
            n = m.len - 16;
            if (n < YE_AUDIT_SHORT)
                ye_audit_put(t, m.type, data + 16, n, YE_AUDIT_SHORT);
            else
                ye_audit_put(t, m.type, data + 16, n, YE_AUDIT_TEXT);
        }
        n = (m.len + 3) & ~3U;                          /* each begins at a multiple of four */
        if (n >= room)
            return 0;
        data += n;
        room -= n;
    }
    return 0;
}

/* On the entry of the function that takes the messages, in the two ways of the UDP programs. Here
 * the first is worth more than its speed: Debian and Ubuntu let nobody but root use kprobes
 * (kernel.perf_event_paranoid above 2), and the sensor has an account of its own. */
SEC("fentry/audit_receive")
int BPF_PROG(ye_audit, struct sk_buff *skb)
{
    ye_enter();
    ye_audit_msg(skb);
    ye_leave();
    return 0;
}
SEC("kprobe/audit_receive")
int ye_audit_k(void *ctx)
{
    ye_enter();
    ye_audit_msg(YE_ARG1(ctx));
    ye_leave();
    return 0;
}

/* The kernel ties a new inode to a directory entry (see ye_created): d_instantiate(entry, inode),
 * and d_instantiate_new for the file systems that unlock the inode in the same step. Every new
 * object passes here: only a regular file with exactly one name is a new file (a hard link has two,
 * a memfd none). On overlayfs, which is what containers run on, the file is made in the upper
 * layer first and under the name the process sees last, so the last note is the right one. Loaded
 * only where it is needed. */
static __always_inline int ye_note_new(__u64 dentry, struct inode *ino)
{
    __u32 tid = (__u32)bpf_get_current_pid_tgid();

    if ((BPF_CORE_READ(ino, i_mode) & YE_S_IFMT) == YE_S_IFREG && BPF_CORE_READ(ino, i_nlink) == 1)
        bpf_map_update_elem(&ye_made, &tid, &dentry, BPF_ANY);
    return 0;
}
SEC("kprobe/d_instantiate")
int ye_create(void *ctx) { return ye_note_new((__u64)YE_ARG1(ctx), YE_ARG2(ctx)); }
SEC("kprobe/d_instantiate_new")
int ye_create_n(void *ctx) { return ye_note_new((__u64)YE_ARG1(ctx), YE_ARG2(ctx)); }

/* ---- kernel module ------------------------------------------------------------------- */

/* Only loadable on kernels built with module support; ye-kern checks BTF first. */
/* mod->name is the module's name as lsmod shows it. The record names the current task: the
 * process that asked for the load, or the kernel's helper when the kernel loaded it on demand. */
SEC("tp_btf/module_load")
int BPF_PROG(ye_kmod, struct module *mod)
{
    struct task_struct *t = (void *)bpf_get_current_task();
    struct ye_rec_kmod r = {};

    ye_enter();
    ye_fill_hdr(&r.h, YE_K_KMOD, t);
    r.h.len = sizeof(r);
    r.t.id = YE_F_NAME;
    r.t.len = sizeof(r.name);
    bpf_probe_read_kernel_str(r.name, sizeof(r.name), &mod->name);
    ye_submit(&r, sizeof(r), YE_K_KMOD);
    ye_leave();
    return 0;
}
