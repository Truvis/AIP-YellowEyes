// SPDX-License-Identifier: GPL-2.0
/* procrung.c: process events on a kernel that cannot run the BPF programs: one without type
 * information (RHEL 7, Debian 10) or without the BPF ring buffer (Ubuntu 20.04 with Linux 5.4).
 *
 * The source is the proc connector (CONFIG_PROC_EVENTS, in every distribution kernel seen so
 * far): the kernel sends a small message for every fork, exec, id change and exit. It names a
 * process id and nothing else. Everything that describes the process is then read from /proc, and
 * written in the same record format the BPF programs use, so that the daemon needs to know no
 * difference beyond the flag YE_FL_PROCFS.
 *
 * What this cannot do, compared with the BPF programs, and why it is the last resort:
 *   - It looks after the event, not at it. A process that is gone by then is reported without
 *     image and command line, and one that overwrote its command line at once is reported with
 *     the forgery. One that runs another program in its place within the same few milliseconds
 *     (timeout, env, sudo) is reported twice with the second program. The daemon marks all of
 *     these events (Source "procfs").
 *   - Processes, and changes of their user and group (CredentialsChanged, the one event type of the
 *     kernel module that is there): no files, no network. The logon module works.
 *   - The connector reports every thread, and nothing tells the last one: a process whose first
 *     thread ends before the others has the exit code of that thread.
 *
 * Privileges: CAP_NET_ADMIN to subscribe, given up right after; CAP_SYS_PTRACE for the image and
 * the current directory of other accounts' processes, kept as long as it runs. */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/capability.h>
#include <linux/cn_proc.h>
#include <linux/connector.h>
#include <linux/netlink.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#include "ye-kern.h"

static int effective(int capability)
{
    struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct d[2] = {};

    return !syscall(SYS_capget, &h, d) && (d[capability / 32].effective >> (capability % 32) & 1);
}

int proc_possible(char *why, size_t n)
{
    char ns[64] = "";

    int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_CONNECTOR);
    if (fd < 0) {
        snprintf(why, n, "and the kernel has no proc connector either (CONFIG_PROC_EVENTS)");
        return 0;
    }
    close(fd);
    if (!effective(CAP_NET_ADMIN)) {
        snprintf(why, n, "the proc connector, the way without BPF, needs CAP_NET_ADMIN (and CAP_SYS_PTRACE): see yelloweyed-fallback.conf");
        return 0;
    }
    /* The numbers in the messages belong to the first process id namespace, whose inode number is
     * fixed (PROC_PID_INIT_INO). In another one they would name the wrong processes. */
    if (readlink("/proc/self/ns/pid", ns, sizeof(ns) - 1) > 0 && strcmp(ns, "pid:[4026531836]")) {
        snprintf(why, n, "the proc connector works in the host's process id namespace only, and this is another one");
        return 0;
    }
    return 1;
}

/* ---- building records ---- */

static __u8 rec[YE_BUF];
static __u32 off;
static __u64 counts[YE_ST_MAX];
static __u64 *starts;                /* process id to start time as it was first seen, shared with the reader; one page is used only when touched */
static size_t nstarts;
static long hz;

static void put(__u16 id, const void *v, size_t n)
{
    struct ye_tlv t = { id, (__u16)n };

    if (off + sizeof(t) + n > sizeof(rec))
        return;
    memcpy(rec + off, &t, sizeof(t));
    memcpy(rec + off + sizeof(t), v, n);
    off += sizeof(t) + (__u32)n;
}

/* A path as text ("/usr/bin/id") in the form the BPF programs write: a byte of flags, then the
 * components from the last to the first, each behind its length. */
static void put_path(__u16 id, const char *path)
{
    __u8 b[4096];
    size_t n = 1, end = strlen(path);

    b[0] = 0;
    if (path[0] != '/')
        b[0] = YE_PF_PSEUDO;                          /* "pipe:[1]", "(unreachable)/x": not a place in the tree */
    while (end > 0) {
        size_t start = end;
        while (start > 0 && path[start - 1] != '/')
            start--;
        size_t l = end - start;
        if (l > 255 || n + 1 + l > sizeof(b)) {
            b[0] |= YE_PF_TRUNC;
            break;
        }
        if (l) {
            b[n++] = (__u8)l;
            memcpy(b + n, path + start, l);
            n += l;
        }
        end = start ? start - 1 : 0;
    }
    put(id, b, n);
}

static ssize_t slurp(int pid, const char *name, char *buf, size_t n)
{
    char p[64];
    size_t got = 0;

    snprintf(p, sizeof(p), "/proc/%d/%s", pid, name);
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    while (got < n - 1) {
        ssize_t r = read(fd, buf + got, n - 1 - got);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            break;
        got += (size_t)r;
    }
    close(fd);
    buf[got] = 0;
    return (ssize_t)got;
}

static __u64 clock_ns(clockid_t c)
{
    struct timespec ts;
    clock_gettime(c, &ts);
    return (__u64)ts.tv_sec * 1000000000ULL + (__u64)ts.tv_nsec;
}

/* The fields of /proc/PID/stat behind the name, which is in parentheses and may contain any
 * character: the last ')' ends it. v[0] is field 3 (state), so field N is v[N-3]. */
static int read_stat(int pid, char *comm, unsigned long long v[50], char *state)
{
    char b[2048];

    if (slurp(pid, "stat", b, sizeof(b)) <= 0)
        return -1;
    char *a = strchr(b, '('), *z = strrchr(b, ')');
    if (!a || !z || z < a || !z[1])
        return -1;
    size_t l = (size_t)(z - a - 1);
    memset(comm, 0, 16);
    memcpy(comm, a + 1, l > 15 ? 15 : l);
    *state = z[2];
    memset(v, 0, 50 * sizeof(v[0]));
    char *p = z + 3;
    for (int i = 1; i < 50 && *p; i++)
        v[i] = strtoull(p, &p, 10);
    return 0;
}

static __u64 start_ns(const unsigned long long v[50]) { return v[22 - 3] * (1000000000ULL / (__u64)hz); }

/* The start time of a process, from the table or from /proc. 0 when it is not known any more. */
static __u64 start_of(int pid)
{
    char comm[16], state;
    unsigned long long v[50];

    if (pid < 0 || (size_t)pid >= nstarts)
        return 0;
    if (!starts[pid] && !read_stat(pid, comm, v, &state))
        starts[pid] = start_ns(v);
    return starts[pid];
}

static void begin(__u8 kind, __u32 flags, __u64 ts, int tgid, int tid, __u64 start, __u32 uid)
{
    struct ye_hdr h = { .abi = YE_ABI_VERSION, .kind = kind, .flags = flags | YE_FL_PROCFS, .ts = ts, .tgid = (__u32)tgid, .tid = (__u32)tid, .start = start, .uid = uid };
    memcpy(rec, &h, sizeof(h));
    off = sizeof(h);
}

static void finish(__u8 kind)
{
    ((struct ye_hdr *)rec)->len = (__u16)off;
    out_frame(YE_FR_EVENT, rec, off);
    counts[YE_ST_SUBMIT + kind]++;
}

/* Credentials, parent, audit login id and session of a process, from /proc/PID/status. */
static int read_ids(int pid, struct ye_ids *ids)
{
    char b[4096], *p;
    unsigned r, e, s, f;

    memset(ids, 0, sizeof(*ids));
    ids->loginuid = ids->sessionid = 0xffffffff;
    if (slurp(pid, "status", b, sizeof(b)) <= 0)
        return -1;
    if ((p = strstr(b, "\nPPid:")))
        ids->ppid = (__u32)strtoul(p + 6, NULL, 10);
    if ((p = strstr(b, "\nUid:")) && sscanf(p + 5, "%u %u %u %u", &r, &e, &s, &f) == 4)
        ids->c.uid = r, ids->c.euid = e, ids->c.suid = s, ids->c.fsuid = f;
    if ((p = strstr(b, "\nGid:")) && sscanf(p + 5, "%u %u %u %u", &r, &e, &s, &f) == 4)
        ids->c.gid = r, ids->c.egid = e, ids->c.sgid = s, ids->c.fsgid = f;
    if (slurp(pid, "loginuid", b, 32) > 0)
        ids->loginuid = (__u32)strtoul(b, NULL, 10);
    if (slurp(pid, "sessionid", b, 32) > 0)
        ids->sessionid = (__u32)strtoul(b, NULL, 10);
    return 0;
}

/* The file behind /proc/PID/exe. The device number is the kernel's own form of it. */
static void put_exe(int pid)
{
    char p[64], t[4200];
    struct stat st;
    struct statfs sf;

    snprintf(p, sizeof(p), "/proc/%d/exe", pid);
    if (!stat(p, &st)) {
        struct ye_ino i = { .ino = st.st_ino, .size = (__u64)st.st_size, .dev = major(st.st_dev) << 20 | minor(st.st_dev), .nlink = (__u32)st.st_nlink,
                            .mode = st.st_mode, .uid = st.st_uid, .gid = st.st_gid };
        if (!statfs(p, &sf))
            i.magic = (__u32)sf.f_type;
        put(YE_F_EXE_INO, &i, sizeof(i));
    }
    ssize_t n = readlink(p, t, sizeof(t) - 1);
    if (n > 0) {
        t[n] = 0;
        if (n > 10 && !strcmp(t + n - 10, " (deleted)") && access(t, F_OK))
            t[n - 10] = 0;                            /* the daemon sees the link count, which says the same */
        put_path(YE_F_EXE_PATH, t);
    }
}

static void put_cgroup(int pid)
{
    char b[4096];

    if (slurp(pid, "cgroup", b, sizeof(b)) <= 0)
        return;
    const char *best = NULL;
    for (char *save = NULL, *l = strtok_r(b, "\n", &save); l; l = strtok_r(NULL, "\n", &save)) {
        char *c = strchr(l, ':'), *path = c ? strchr(c + 1, ':') : NULL;
        if (!path)
            continue;
        *path++ = 0;
        c++;
        /* the unified tree when it is in use, else the pids controller, else systemd's own */
        if ((!*c && strcmp(path, "/")) || !strcmp(c, "pids"))
            best = path;
        else if (!best && !strcmp(c, "name=systemd"))
            best = path;
    }
    if (best && best[0] == '/')
        put_path(YE_F_CGROUP, best);
}

/* One process as it is now: the record of an exec or of the startup snapshot, in rec. Returns 0
 * when there is none to write. */
static int build(__u8 kind, int pid, __u64 ts)
{
    static char args[1 << 16];
    char comm[16] = "", state = 0, t[4200], p[64];
    unsigned long long v[50] = {};
    struct ye_ids ids;
    __u32 flags = 0;
    int gone = read_stat(pid, comm, v, &state);

    if (gone && kind == YE_K_SNAP)
        return 0;
    if (!gone && (size_t)pid < nstarts)
        starts[pid] = start_ns(v);
    int known = !read_ids(pid, &ids);
    int kthread = !gone && (v[9 - 3] & 0x00200000);   /* PF_KTHREAD */
    if (kthread)
        flags |= YE_FL_KTHREAD;
    ssize_t n = slurp(pid, "cmdline", args, sizeof(args));
    if ((n <= 0 && !kthread) || gone)
        flags |= YE_FL_UFAULT;
    if (n > 4095)
        flags |= YE_FL_ARGV_TRUNC;
    begin(kind, flags, ts, pid, pid, start_of(pid), ids.c.uid);
    if (known)
        put(YE_F_IDS, &ids, sizeof(ids));
    if (!gone)
        put(YE_F_COMM, comm, sizeof(comm));
    unsigned maj = (unsigned)(v[7 - 3] >> 8) & 0xfff, min = (unsigned)((v[7 - 3] & 0xff) | ((v[7 - 3] >> 12) & 0xfff00));
    if (maj >= 136 && maj <= 143)
        snprintf(t, sizeof(t), "pts%u", (maj - 136) * 256 + min);
    else if (maj == 4)
        snprintf(t, sizeof(t), min < 64 ? "tty%u" : "ttyS%u", min < 64 ? min : min - 64);
    else
        t[0] = 0;
    put(YE_F_TTY, t, strlen(t));
    if (!kthread) {
        put_exe(pid);
        put_cgroup(pid);
        snprintf(p, sizeof(p), "/proc/%d/cwd", pid);
        ssize_t l = readlink(p, t, sizeof(t) - 1);
        if (l > 0) {
            t[l] = 0;
            put_path(YE_F_CWD, t);
        }
        __u32 full = n > 0 ? (__u32)n : 0;
        if (v[49 - 3] > v[48 - 3] && v[49 - 3] - v[48 - 3] < 1ULL << 32)
            full = (__u32)(v[49 - 3] - v[48 - 3]);    /* arg_end - arg_start: the length before anything was cut */
        put(YE_F_ARGV_LEN, &full, sizeof(full));
        put(YE_F_ARGV, args, n > 4095 ? 4095 : n > 0 ? (size_t)n : 0);
    }
    return 1;
}

/* ---- the reader ----
 *
 * Reading about a process can take as long as that process wants. Its command line is in its own
 * memory, and its image is a file: with either of them on a file system the process itself serves
 * (FUSE), or behind a lock it holds, the read does not return, and not even a signal ends it. So
 * a child process does the reading, and this one waits for the answer for a second at most. A
 * reader that does not answer is given up and the next one started; the event is written with
 * what is known, and the process that caused it is named. */
#define READ_MS 1000
#define MAX_STUCK 16                 /* readers given up: each holds a little memory for as long as its read hangs */

struct ask { __u64 ts; int pid; __u8 kind; };
static int to_reader = -1, from_reader = -1, reader, stuck;

static ssize_t full(int fd, void *b, size_t n, int out)
{
    size_t got = 0;

    while (got < n) {
        ssize_t r = out ? write(fd, (char *)b + got, n - got) : read(fd, (char *)b + got, n - got);
        if (r < 0 && errno == EINTR)
            continue;
        if (r <= 0)
            return -1;
        got += (size_t)r;
    }
    return (ssize_t)n;
}

static void start_reader(void)
{
    int a[2], b[2];
    pid_t me = getpid();

    if (to_reader >= 0) {
        close(to_reader);
        close(from_reader);
    }
    if (pipe2(a, O_CLOEXEC) || pipe2(b, O_CLOEXEC))
        die("cannot make a pipe: %s", strerror(errno));
    reader = fork();
    if (reader < 0)
        die("cannot start the reader: %s", strerror(errno));
    if (!reader) {
        struct ask q;

        prctl(PR_SET_PDEATHSIG, SIGKILL);
        if (getppid() != me)
            _exit(0);
        signal(SIGTERM, SIG_DFL);
        signal(SIGINT, SIG_DFL);
        signal(SIGHUP, SIG_DFL);
        /* Nothing but its own two ends: a reader that hangs would otherwise keep the daemon's pipe
         * open after this program has ended. */
        for (int fd = 0; fd < 1024; fd++)
            if (fd != a[0] && fd != b[1])
                close(fd);
        while (full(a[0], &q, sizeof(q), 0) > 0) {
            __u32 n = build(q.kind, q.pid, q.ts) ? off : 0;
            if (full(b[1], &n, sizeof(n), 1) < 0 || (n && full(b[1], rec, n, 1) < 0))
                break;
        }
        _exit(0);
    }
    close(a[0]);
    close(b[1]);
    to_reader = a[1];
    from_reader = b[0];
}

static void describe(__u8 kind, int pid, __u64 ts)
{
    struct ask q = { ts, pid, kind };
    struct pollfd p = { .fd = from_reader, .events = POLLIN };
    __u32 n = 0;
    int r = -1;
    __u64 until = now_ms() + READ_MS;

    if (stuck < MAX_STUCK && full(to_reader, &q, sizeof(q), 1) > 0)
        while ((r = poll(&p, 1, READ_MS)) < 0 && errno == EINTR && now_ms() < until)
            ;
    /* The answer is written in one go after everything was read: once its start is here, the rest follows. */
    if (r > 0 && full(from_reader, &n, sizeof(n), 0) > 0 && n <= sizeof(rec) && (!n || full(from_reader, rec, n, 0) > 0)) {
        off = n;
        if (n)
            finish(kind);
        return;
    }
    if (stuck < MAX_STUCK) {
        kill(reader, SIGKILL);
        if (++stuck == MAX_STUCK)
            fprintf(stderr, "ye-kern: %d reads in /proc did not come back: from now on processes are reported by number only\n", stuck);
        else
            start_reader();
    }
    begin(kind, YE_FL_UFAULT, ts, pid, pid, start_of(pid), 0);
    finish(kind);
    if (stuck < MAX_STUCK) {
        struct ye_notice no = { YE_N_BLOCKED, kind };
        begin(YE_K_NOTICE, 0, ts, pid, pid, start_of(pid), 0);
        put(YE_F_NOTICE, &no, sizeof(no));
        finish(YE_K_NOTICE);
    }
}

/* ---- the connector ---- */

static int subscribe(void)
{
    int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_CONNECTOR), room = 16 << 20;
    struct sockaddr_nl a = { .nl_family = AF_NETLINK, .nl_groups = CN_IDX_PROC };
    struct __attribute__((packed)) { struct nlmsghdr h; struct cn_msg m; enum proc_cn_mcast_op op; } q = {
        .h = { .nlmsg_len = sizeof(q), .nlmsg_type = NLMSG_DONE },
        .m = { .id = { CN_IDX_PROC, CN_VAL_PROC }, .len = sizeof(enum proc_cn_mcast_op) },
        .op = PROC_CN_MCAST_LISTEN,
    };

    if (fd < 0)
        return -1;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &room, sizeof(room)))
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &room, sizeof(room));
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) || send(fd, &q, sizeof(q), 0) != sizeof(q)) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    return fd;
}

static unsigned heard;               /* events since the last look (see proc_run) */

static void on_event(const struct proc_event *e, __u64 shift)
{
    heard++;
    __u64 ts = e->timestamp_ns + shift;               /* the connector's clock stops while the machine sleeps, the records' does not */
    struct ye_ids ids;

    switch ((unsigned)e->what) {
    case PROC_EVENT_FORK: {
        int child = e->event_data.fork.child_tgid, parent = e->event_data.fork.parent_tgid;
        if (e->event_data.fork.child_pid != child)
            return;                                   /* a thread */
        if (child > 0 && (size_t)child < nstarts)
            starts[child] = 0;
        __u64 st = start_of(child);
        if (!st && child > 0 && (size_t)child < nstarts)
            st = starts[child] = ts;                  /* gone already: a time of its own keeps it apart */
        struct ye_child c = { (__u32)child, (__u32)parent, (__u32)st, (__u32)(st >> 32) };
        begin(YE_K_FORK, 0, ts, parent, e->event_data.fork.parent_pid, start_of(parent), 0);
        put(YE_F_CHILD, &c, sizeof(c));
        finish(YE_K_FORK);
        return;
    }
    case PROC_EVENT_EXEC:
        describe(YE_K_EXEC, e->event_data.exec.process_tgid, ts);
        return;
    case PROC_EVENT_UID:
    case PROC_EVENT_GID: {
        int pid = e->event_data.id.process_tgid;
        int gone = read_ids(pid, &ids);
        /* The message has the real and the effective id, /proc has all of them, but as they are now: the
         * process may have changed them again, or be gone. Then what is not known is -1, and yelloweyed
         * goes by what it knew. A thread can have ids of its own, and /proc/PID has the first one's. */
        if (e->event_data.id.process_pid == pid) {
            __u32 *own = e->what == PROC_EVENT_GID ? &ids.c.gid : &ids.c.uid;        /* [0] real, [4] effective, [6] file system */
            if (gone)
                memset(&ids.c, 0xff, sizeof(ids.c));
            own[0] = e->event_data.id.r.ruid;
            if (own[4] != e->event_data.id.e.euid)
                own[4] = own[6] = e->event_data.id.e.euid;
        } else if (gone) {
            return;
        }
        begin(YE_K_CRED, 0, ts, pid, e->event_data.id.process_pid, start_of(pid), ids.c.uid);
        put(YE_F_CREDS, &ids.c, sizeof(ids.c));
        finish(YE_K_CRED);
        return;
    }
    case PROC_EVENT_EXIT: {
        int pid = e->event_data.exit.process_tgid;
        if (e->event_data.exit.process_pid != pid || pid <= 0 || (size_t)pid >= nstarts)
            return;
        __u32 code = e->event_data.exit.exit_code;
        begin(YE_K_EXIT, 0, ts, pid, pid, starts[pid], 0);
        put(YE_F_EXIT, &code, sizeof(code));
        finish(YE_K_EXIT);
        starts[pid] = 0;
        return;
    }
    }
}

static void drain(int fd)
{
    static char b[1 << 16] __attribute__((aligned(NLMSG_ALIGNTO)));
    __u64 shift = clock_ns(CLOCK_BOOTTIME) - clock_ns(CLOCK_MONOTONIC);

    for (int i = 0; i < 4096; i++) {
        struct sockaddr_nl from = {};
        socklen_t fl = sizeof(from);
        ssize_t r = recvfrom(fd, b, sizeof(b), 0, (struct sockaddr *)&from, &fl);

        if (r < 0) {
            if (errno == EINTR)
                continue;
            if (errno == ENOBUFS) {
                counts[YE_ST_DROP + YE_K_EXEC]++;     /* how many are gone the kernel does not say: at least one */
                continue;
            }
            return;
        }
        if (from.nl_pid)
            continue;                                 /* not from the kernel */
        size_t len = (size_t)r;
        for (struct nlmsghdr *h = (void *)b; NLMSG_OK(h, len); h = NLMSG_NEXT(h, len)) {
            const struct cn_msg *m = NLMSG_DATA(h);
            struct proc_event e = {};
            if (h->nlmsg_len < NLMSG_LENGTH(sizeof(*m)) || m->id.idx != CN_IDX_PROC || m->id.val != CN_VAL_PROC)
                continue;
            size_t n = h->nlmsg_len - NLMSG_LENGTH(sizeof(*m));
            memcpy(&e, m->data, n < sizeof(e) ? n : sizeof(e));
            on_event(&e, shift);
        }
    }
}

static void stats_frame(unsigned long long lost)
{
    struct ye_stats_frame f = {};

    memcpy(f.st, counts, sizeof(f.st));
    f.st[YE_ST_AUDITLOST] = lost;
    f.ring_size = 16 << 20;
    out_frame(YE_FR_STATS, &f, sizeof(f));
}

/* Keep CAP_SYS_PTRACE if it was given, drop everything else for good. */
static void keep_ptrace(void)
{
    struct __user_cap_header_struct h = { _LINUX_CAPABILITY_VERSION_3, 0 };
    struct __user_cap_data_struct d[2] = {};

    if (!effective(CAP_SYS_PTRACE)) {
        fprintf(stderr, "ye-kern: no CAP_SYS_PTRACE: images and directories of other accounts' processes will be missing\n");
        drop_privileges();
        return;
    }
    d[0].effective = d[0].permitted = 1U << CAP_SYS_PTRACE;
    prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
    if (syscall(SYS_capset, &h, d) || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))
        die("cannot give up capabilities: %s", strerror(errno));
}

static void on_stop(int sig) { (void)sig; stop = 1; }

int proc_run(const struct proc_opts *o)
{
    char hello[2048], rel[70], mach[70], reason[300];
    struct utsname un;
    unsigned long long lost = 0;

    hz = sysconf(_SC_CLK_TCK);
    nstarts = 4194304 + 1;                            /* the largest process id a 64-bit kernel gives out */
    starts = mmap(NULL, nstarts * sizeof(*starts), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (starts == MAP_FAILED || hz <= 0)
        die("cannot get memory for the process table: %s", strerror(errno));
    int fd = subscribe();
    if (fd < 0)
        fatal(EX_PRIV, "the unit needs yelloweyed-fallback.conf on such a kernel", "cannot subscribe to the proc connector: %s", strerror(errno));
    keep_ptrace();

    uname(&un);
    plain(rel, sizeof(rel), un.release);
    plain(mach, sizeof(mach), un.machine);
    plain(reason, sizeof(reason), o->reason);
    int n = snprintf(hello, sizeof(hello),
                     "{\"kern\":\"%s\",\"abi\":%d,\"release\":\"%s\",\"machine\":\"%s\",\"rung\":\"proc\",\"variant\":\"none\",\"kinds\":%llu,\"modules\":%d,\"active\":\"process%s%s\",\"audit\":\"%s\","
                     "\"programs\":[],\"skipped\":{},\"missing\":{\"bpf\":\"%.200s\"%s%.120s%s},\"snapshot\":\"%s\",\"ring_bytes\":%u,\"uid\":%u}",
                     o->version, YE_ABI_VERSION, rel, mach, 1ULL << YE_K_EXEC | 1ULL << YE_K_FORK | 1ULL << YE_K_EXIT | 1ULL << YE_K_CRED, o->mods,
                     o->mods & M_KERNEL ? ",kernel" : "", o->mods & M_LOGON ? ",logon" : "", (o->mods & M_LOGON) && o->audit_fd >= 0 ? "messages" : "none", reason,
                     (o->mods & M_LOGON) && o->audit_fd < 0 ? ",\"audit\":\"" : "", (o->mods & M_LOGON) && o->audit_fd < 0 ? o->logon : "",
                     (o->mods & M_LOGON) && o->audit_fd < 0 ? "\"" : "", o->snapshot ? "full" : "none", 16U << 20, (unsigned)geteuid());
    if (n < 0 || (size_t)n >= sizeof(hello))
        die("internal: hello message too long");
    if (o->hello_only) {
        puts(hello);
        return 0;
    }
    fprintf(stderr, "ye-kern: DEGRADED: the BPF programs cannot run on this kernel (%s): process events and logons only, read from /proc after each event\n", reason);
    out_frame(YE_FR_HELLO, hello, (size_t)n);
    flush_out();
    struct sigaction sa = { .sa_handler = on_stop };
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);
    signal(SIGCHLD, SIG_IGN);                         /* a reader that was given up leaves no zombie */
    start_reader();

    DIR *d = o->snapshot ? opendir("/proc") : NULL;
    for (struct dirent *de; d && (de = readdir(d));)
        if (isdigit((unsigned char)de->d_name[0]))
            describe(YE_K_SNAP, atoi(de->d_name), clock_ns(CLOCK_BOOTTIME));
    if (d)
        closedir(d);
    out_frame(YE_FR_SNAPDONE, "", 0);
    flush_out();

    /* The subscription cannot be taken back without the capability that made it. The kernel goes on
     * making the messages until the next boot; without a listener each costs it very little. */
    __u64 last = now_ms();
    unsigned silent = 0;
    struct pollfd p[2] = { { .fd = fd, .events = POLLIN }, { .fd = o->audit_fd, .events = POLLIN } };
    while (!stop) {
        if (poll(p, 2, (int)o->poll_ms) < 0 && errno != EINTR)
            break;
        drain(fd);
        if (o->audit_fd >= 0)
            lost += audit_read(o->audit_fd);
        if (now_ms() - last >= o->stats_ms) {
            stats_frame(lost);
            last = now_ms();
            /* Does the connector still send? On kernels before 6.6 or so there is one count of
             * listeners for the host, and anybody privileged who signs off once too often switches
             * it off for all: without an error, and a quiet host looks the same. Setting this
             * process's name, to what it is already, is an event of its own (from Linux 3.2 on),
             * so there has to be at least one between two looks. Signing on again takes a
             * capability this process has given up. The daemon starts it anew. */
            silent = heard ? 0 : silent + 1;
            if (silent >= 5)
                fatal(EX_FAIL, "another program that uses the proc connector may have switched it off", "the proc connector went silent");
            heard = 0;
            prctl(PR_SET_NAME, "ye-kern");
        }
        flush_out();
    }
    drain(fd);
    stats_frame(lost);
    flush_out();
    return 0;
}
