// acts.c: perform one small, harmless act and print what a correct sensor must have logged.
//
// Usage: ye-acts <workdir> <act>          (run.sh runs every act; workdir is private to root)
// Each output line is one expectation in JSON:
//   kind "expect"  exactly `count` (default 1) matching events must exist
//   kind "forbid"  no matching event may exist (the operation failed, or is out of scope)
//   kind "gap"     a known blind spot of the tracepoint rung: reported, not failed
//   kind "phantom" an event that must not exist but is known to appear on the tracepoint rung
//                  (a name or a result the process controlled): reported, not failed
//   kind "race"    an expected event the process tries to make the sensor miss by racing it;
//                  the scorer reports how many were lost
//   kind "bonus"   an event only a hardened configuration adds (reported as present or absent)
//   kind "skip"    could not be exercised on this host
// "by" is the pid the event must be attributed to. "match" compares columns; a key ending in
// ":hex" carries raw bytes (odd file names), ":suffix", ":prefix" and ":len" compare loosely.
// "af" compares keys inside AdditionalFields.
// Nothing here is offensive: files are created under workdir, sockets stay on loopback, the
// only process traced is a child of this one, and the BPF program loaded returns 0.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <fcntl.h>
#include <glob.h>
#include <sys/mount.h>     /* in front of linux/fs.h: in the other order glibc 2.35 and older do not compile */
#include <linux/audit.h>
#include <linux/bpf.h>
#include <linux/filter.h>
#include <linux/fs.h>
#include <linux/netlink.h>
#include <linux/openat2.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>
#ifndef NO_URING
#include <liburing.h>
#endif

/* ACT is the act being performed, W the work directory and SELF the path of this binary (some
 * acts run it again as another image). in_match, in_af and first are the state of the
 * expectation line that is being printed. */
static const char *ACT, *W, *SELF;
static int in_match, in_af, first;

/* jesc prints a string as a JSON string. Bytes of 0x80 and above are written as they are: names
 * with odd bytes go through mhex instead. */
static void jesc(const char *s)
{
    putchar('"');
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') printf("\\%c", c);
        else if (c < 0x20) printf("\\u%04x", c);
        else putchar(c);
    }
    putchar('"');
}

/* The printers of expectations. ex() starts a line: the act, the kind (the list at the top of
 * this file), the event type and the process the event has to be attributed to. ms, mi, mb,
 * mnull and mhex add one column to compare: text, a number, a boolean, "must be absent", and
 * raw bytes as hex. af() switches from columns to keys of AdditionalFields. end() closes a
 * line that expects exactly one event; end_n() closes one that expects another number, with a
 * sentence that says why. */
static void ex(const char *kind, const char *action, pid_t by)
{
    printf("{\"act\":\"%s\",\"kind\":\"%s\",\"ActionType\":\"%s\",\"by\":%d,\"match\":{", ACT, kind, action, (int)by);
    in_match = 1; in_af = 0; first = 1;
}
static void sep(void) { if (!first) putchar(','); first = 0; }
static void ms(const char *k, const char *v) { sep(); jesc(k); putchar(':'); jesc(v); }
static void mi(const char *k, long v) { sep(); jesc(k); printf(":%ld", v); }
static void mb(const char *k, int v) { sep(); jesc(k); printf(":%s", v ? "true" : "false"); }
static void mnull(const char *k) { sep(); jesc(k); printf(":null"); }   /* the key must be absent */
static void mhex(const char *k, const char *v)
{
    sep(); printf("\"%s:hex\":\"", k);
    for (; *v; v++) printf("%02x", (unsigned char)*v);
    putchar('"');
}
static void af(void) { printf("},\"af\":{"); in_match = 0; in_af = 1; first = 1; }
static void end_n(int count, const char *why)
{
    if (in_match) printf("},\"af\":{");
    printf("},\"count\":%d", count);
    if (why) { printf(",\"why\":"); jesc(why); }
    puts("}");
    fflush(stdout);
}
static void end(void) { end_n(1, NULL); }

/* skip prints a line that says an act could not be exercised on this host, and why. The scorer
 * lists these and does not count them as failures. die ends the act: something the act relies
 * on failed, and its expectations would mean nothing. */
static void skip(const char *action, const char *why) { ex("skip", action, getpid()); end_n(0, why); }
static void die(const char *what) { fprintf(stderr, "ye-acts %s: %s: %s\n", ACT, what, strerror(errno)); exit(1); }
static char *P(const char *fmt, ...)       /* a fresh path under the work directory */
{
    static char bufs[16][4600];
    static int n;
    char *b = bufs[n++ % 16], tail[4300];
    va_list ap;
    va_start(ap, fmt); vsnprintf(tail, sizeof tail, fmt, ap); va_end(ap);
    snprintf(b, 4600, "%s/%s", W, tail);
    return b;
}
/* touch creates a file that must not exist yet and closes it. base is the last component of a
 * path. expect_created is the most common expectation: one FileCreated with this path, by
 * this process. */
static void touch(const char *p, mode_t m) { int fd = open(p, O_CREAT | O_EXCL | O_WRONLY, m); if (fd < 0) die(p); close(fd); }
static const char *base(const char *p) { const char *s = strrchr(p, '/'); return s ? s + 1 : p; }
static void expect_created(const char *path, pid_t by)
{
    ex("expect", "FileCreated", by); ms("FolderPath", path); ms("FileName", base(path)); end();
}

/* ---- file ---------------------------------------------------------------------------- */

/* file_create: the four calls that create a file (open, creat, openat, openat2) each have to
 * give one FileCreated with the right path and mode. An open with O_CREAT of a file that
 * exists, a failed exclusive create and a create in a directory that does not exist give none. */
static void file_create(void)
{
    pid_t me = getpid();
    char *a = P("fc-%d-open.txt", me), *b = P("fc-%d-creat.txt", me), *c = P("fc-%d-openat.txt", me), *d = P("fc-%d-openat2.txt", me);

    umask(0);
    int fd = open(a, O_CREAT | O_EXCL | O_WRONLY, 0640);
    if (fd < 0) die("open");
    close(fd);
    ex("expect", "FileCreated", me); ms("FolderPath", a); ms("FileName", base(a)); ms("FileMode", "0640"); end();
    close(open(a, O_CREAT | O_WRONLY, 0640));       /* O_CREAT on an existing file creates nothing: still exactly one */
    if (open(a, O_CREAT | O_EXCL | O_WRONLY, 0640) >= 0) die("EEXIST expected");

    close(creat(b, 0600));
    ex("expect", "FileCreated", me); ms("FolderPath", b); ms("FileMode", "0600"); end();

    int dfd = open(W, O_DIRECTORY | O_RDONLY);
    close(openat(dfd, base(c), O_CREAT | O_EXCL | O_WRONLY, 0644));
    expect_created(c, me);

    struct open_how how = { .flags = O_CREAT | O_EXCL | O_WRONLY, .mode = 0644 };
    long r = syscall(SYS_openat2, dfd, base(d), &how, sizeof how);
    if (r >= 0) { close((int)r); expect_created(d, me); } else skip("FileCreated", "openat2 not available");
    close(dfd);

    if (open(P("no-such-dir-%d/x", me), O_CREAT | O_WRONLY, 0644) >= 0) die("ENOENT expected");
    ex("forbid", "FileCreated", me); ms("FileName", "x"); end_n(0, "open failed with ENOENT");
}

static void file_mount(void)        /* a file on a filesystem mounted below the work directory */
{
    pid_t me = getpid();
    char *m = P("mnt-%d", me);
    if (mkdir(m, 0755)) die("mkdir");
    if (mount("yetest", m, "tmpfs", 0, "mode=0755,size=1m")) { skip("FileCreated", "cannot mount tmpfs"); return; }
    char *f = P("mnt-%d/inside.txt", me);
    touch(f, 0644);
    ex("expect", "FileCreated", me); ms("FolderPath", f); end_n(1, "path must cross the mount point");
    char *sub = P("mnt-%d/sub", me);
    mkdir(sub, 0755);
    char *g = P("mnt-%d/sub/deeper.txt", me);
    touch(g, 0644);
    expect_created(g, me);
    umount2(m, MNT_DETACH);
}

static void file_names(void)        /* bytes a log pipeline tends to trip over */
{
    static const char *names[] = { "sp ace", "quo\"te", "new\nline", "tab\there", "back\\slash", "semi;colon",
                                   "\xc3\xbcn\xc3\xaf\xc2\xa9\xc3\xb8" "d\xc3\xa9-\xe6\x96\x87\xe4\xbb\xb6",
                                   "bad\xff\xfe-utf8", "ctl\x01\x1b[31mred", "sep\xe2\x80\xa8line", "{\"json\":1}", "<x>&amp;" };
    pid_t me = getpid();
    for (unsigned i = 0; i < sizeof names / sizeof names[0]; i++) {
        char *p = P("nm-%d-%s", me, names[i]);
        touch(p, 0644);
        ex("expect", "FileCreated", me); mhex("FolderPath", p); mhex("FileName", base(p)); end();
    }
    char longname[256];
    memset(longname, 'L', 255); longname[255] = 0;
    snprintf(longname, 12, "ln-%d", me); longname[strlen(longname)] = '-';
    char *p = P("%s", longname);
    touch(p, 0644);
    expect_created(p, me);
}

/* file_deep: two paths at the limits of the path walk in the kernel programs. The first is
 * close to PATH_MAX and has to arrive complete. The second has more components than the walk
 * follows and has to arrive with the truncation marker and its end intact. */
static void file_deep(void)
{
    pid_t me = getpid();
    char comp[201], *root = P("deep-%d", me), full[4600];
    int n;

    memset(comp, 'd', 200); comp[200] = 0;
    if (mkdir(root, 0755) || chdir(root)) die("deep root");
    n = snprintf(full, sizeof full, "%s", root);
    for (int i = 0; i < 18; i++) {                   /* 18 x 201 bytes: a path close to PATH_MAX */
        if (mkdir(comp, 0755) || chdir(comp)) die("deep mkdir");
        n += snprintf(full + n, sizeof full - n, "/%s", comp);
    }
    touch("leaf.txt", 0644);
    snprintf(full + n, sizeof full - n, "/leaf.txt");
    ex("expect", "FileCreated", me); ms("FolderPath", full); mi("FolderPath:len", (long)strlen(full)); end_n(1, "3.7 KB path, complete");

    root = P("nest-%d", me);
    if (mkdir(root, 0755) || chdir(root)) die("nest root");
    for (int i = 0; i < 80; i++)                     /* more components than the kernel walk follows */
        if (mkdir("n", 0755) || chdir("n")) die("nest mkdir");
    touch("leaf80.txt", 0644);
    ex("expect", "FileCreated", me); ms("FileName", "leaf80.txt"); ms("FolderPath:suffix", "/n/n/n/n/leaf80.txt");
    af(); mb("PathTruncated", 1); end_n(1, "80 levels: reported with the truncation flag, never silently wrong");
    if (chdir(W)) die("chdir");
}

/* as_nobody drops to the unprivileged account (uid and gid 65534), for the acts that need a
 * call to be refused. */
static void as_nobody(void) { if (setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534)) _exit(9); }

/* file_delete: an unlink by absolute name, by a name relative to the current directory and by
 * a name relative to a directory descriptor each give one FileDeleted with the absolute path.
 * A failed unlink, a removed directory and an unlink that was denied give none. */
static void file_delete(void)
{
    pid_t me = getpid();
    char *a = P("fd-%d-abs", me), *b = P("fd-%d-rel", me), *c = P("fd-%d-at", me), *d = P("fd-%d-dir", me), *keep = P("fd-%d-keep", me);

    touch(a, 0644); touch(b, 0644); touch(c, 0644); touch(keep, 0644);
    if (unlink(a)) die("unlink");
    ex("expect", "FileDeleted", me); ms("FolderPath", a); ms("FileName", base(a)); end();
    if (chdir(W) || unlink(base(b))) die("unlink rel");
    ex("expect", "FileDeleted", me); ms("FolderPath", b); end_n(1, "relative name made absolute from the cwd");
    int dfd = open(W, O_DIRECTORY | O_RDONLY);
    if (unlinkat(dfd, base(c), 0)) die("unlinkat");
    close(dfd);
    ex("expect", "FileDeleted", me); ms("FolderPath", c); end_n(1, "relative name made absolute from the dirfd");

    if (!unlink(P("fd-%d-missing", me))) die("ENOENT expected");
    ex("forbid", "FileDeleted", me); ms("FileName:suffix", "-missing"); end_n(0, "unlink failed with ENOENT");
    mkdir(d, 0755);
    if (rmdir(d)) die("rmdir");
    ex("forbid", "FileDeleted", me); ms("FolderPath", d); end_n(0, "directories are out of scope");

    pid_t kid = fork();
    if (!kid) { as_nobody(); _exit(unlink(keep) == 0 ? 1 : 0); }
    int st; waitpid(kid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) die("unprivileged unlink should fail");
    ex("forbid", "FileDeleted", kid); ms("FileName", base(keep)); end_n(0, "unlink denied (EACCES): nothing was deleted");
    unlink(keep);
    ex("expect", "FileDeleted", me); ms("FolderPath", keep); end();
}

/* file_rename: rename and renameat2, with absolute and with relative names, give FileRenamed
 * with both paths absolute. A failed rename gives none. */
static void file_rename(void)
{
    pid_t me = getpid();
    char *a = P("fr-%d-a", me), *b = P("fr-%d-b", me), *c = P("fr-%d-c", me), *d = P("fr-%d-d", me);

    touch(a, 0644);
    if (rename(a, b)) die("rename");
    ex("expect", "FileRenamed", me); ms("FolderPath", b); ms("FileName", base(b)); ms("PreviousFolderPath", a); ms("PreviousFileName", base(a)); end();
    if (syscall(SYS_renameat2, AT_FDCWD, b, AT_FDCWD, c, 1 /* RENAME_NOREPLACE */)) die("renameat2");
    ex("expect", "FileRenamed", me); ms("FolderPath", c); ms("PreviousFolderPath", b); end();
    if (chdir(W) || rename(base(c), base(d))) die("rename rel");
    ex("expect", "FileRenamed", me); ms("FolderPath", d); ms("PreviousFolderPath", c); end_n(1, "both names relative");
    if (!rename(P("fr-%d-missing", me), P("fr-%d-x", me))) die("ENOENT expected");
    ex("forbid", "FileRenamed", me); ms("FileName:suffix", "-x"); end_n(0, "rename failed with ENOENT");
    unlink(d);
}

/* file_chmod: chmod by path, fchmod on a descriptor and fchmodat each give FileModeChanged with
 * the new mode, special bits included. A failed and a denied chmod give none. */
static void file_chmod(void)
{
    pid_t me = getpid();
    char *a = P("fm-%d-a", me);

    touch(a, 0600);
    if (chmod(a, 0755)) die("chmod");
    ex("expect", "FileModeChanged", me); ms("FolderPath", a); ms("FileMode", "0755"); af(); ms("PathSource", "syscall_arg"); end();
    int fd = open(a, O_RDONLY);
    if (fchmod(fd, 0640)) die("fchmod");
    close(fd);
    ex("expect", "FileModeChanged", me); ms("FolderPath", a); ms("FileMode", "0640"); end_n(1, "fchmod: named from the open file");
    int dfd = open(W, O_DIRECTORY | O_RDONLY);
    if (fchmodat(dfd, base(a), 04711, 0)) die("fchmodat");
    close(dfd);
    ex("expect", "FileModeChanged", me); ms("FolderPath", a); ms("FileMode", "4711"); end_n(1, "setuid bit visible");
    if (!chmod(P("fm-%d-missing", me), 0777)) die("ENOENT expected");
    ex("forbid", "FileModeChanged", me); ms("FileMode", "0777"); end_n(0, "chmod failed with ENOENT");
    pid_t kid = fork();
    if (!kid) { as_nobody(); _exit(chmod(a, 0666) == 0 ? 1 : 0); }
    int st; waitpid(kid, &st, 0);
    ex("forbid", "FileModeChanged", kid); ms("FileMode", "0666"); end_n(0, "chmod denied: the mode did not change");
}

static void file_chroot(void)       /* names a chrooted process uses are relative to its root */
{
    pid_t me = getpid();
    char *jail = P("jail-%d", me), *x = P("jail-%d/x", me), *y = P("jail-%d/y", me);

    if (mkdir(jail, 0755)) die("mkdir");
    touch(x, 0644);
    pid_t kid = fork();
    if (!kid) {
        if (chroot(jail) || chdir("/")) _exit(2);
        int fd = open("/y", O_CREAT | O_EXCL | O_WRONLY, 0644);
        _exit(fd < 0 || unlink("/x") ? 3 : 0);
    }
    int st; waitpid(kid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) { skip("FileDeleted", "chroot not permitted"); return; }
    ex("expect", "FileCreated", kid); ms("FolderPath", y); end_n(1, "created as /y inside the chroot: the host path is reported");
    ex("expect", "FileDeleted", kid); ms("FolderPath", x); end_n(1, "deleted as /x inside the chroot: the root is prepended");
}

#ifdef __x86_64__
/* int80 issues a system call through the kernel's 32-bit entry from this 64-bit process. The
 * number is the 32-bit one, and pointers have to fit into 32 bits. */
static long int80(long nr, long a, long b, long c)
{
    long ret;
    __asm__ volatile("int $0x80" : "=a"(ret) : "a"(nr), "b"(a), "c"(b), "d"(c) : "memory", "r8", "r9", "r10", "r11");
    return ret;
}
#endif

static void file_compat(void)       /* 32-bit syscall numbers issued by a 64-bit process */
{
#ifdef __x86_64__
    pid_t me = getpid();
    char *low = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    if (low == MAP_FAILED) { skip("FileCreated", "no low memory for a 32-bit pointer"); return; }
    char *p = P("ia32-%d.txt", me);
    strcpy(low, p);
    long fd = int80(5 /* ia32 open */, (long)low, O_CREAT | O_EXCL | O_WRONLY, 0644);
    if (fd < 0) { skip("FileCreated", "int 0x80 not available (no IA32 emulation)"); return; }
    close((int)fd);
    ex("expect", "FileCreated", me); ms("FolderPath", p); af(); mb("Compat32", 1); end_n(1, "open via int 0x80");
    if (int80(10 /* ia32 unlink */, (long)low, 0, 0)) die("int80 unlink");
    ex("expect", "FileDeleted", me); ms("FolderPath", p); af(); mb("Compat32", 1); end_n(1, "unlink via int 0x80");
#else
    skip("FileCreated", "x86-64 only");
#endif
}

/* kern_socketcall: a raw socket through the one entry 32-bit programs have for all socket calls, right after a
 * call that was refused, on the same CPU: the one must not be taken for the other. */
static void pin(int which);
static void kern_socketcall(void)
{
#ifdef __x86_64__
    pid_t me = getpid();
    unsigned *arg = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT, -1, 0);
    if (arg == MAP_FAILED) { skip("RawSocketCreated", "no low memory for a 32-bit pointer"); return; }
    arg[0] = AF_PACKET; arg[1] = SOCK_DGRAM; arg[2] = 0;
    pin(0);
    if (!link(W, P("sl-%d", me))) die("a hard link to a directory");
    long fd = int80(102 /* ia32 socketcall */, 1 /* SYS_SOCKET */, (long)arg, 0);
    if (fd < 0) { skip("RawSocketCreated", "not possible here (no IA32 emulation, or not allowed)"); return; }
    close((int)fd);
    ex("expect", "RawSocketCreated", me); af(); ms("Family", "AF_PACKET"); mb("Compat32", 1); mnull("Error"); end();
    ex("forbid", "OperationDenied", me); end_n(0, "it was not refused");
#else
    skip("RawSocketCreated", "x86-64 only");
#endif
}

/* The racing acts put their two threads on different CPUs when the host has more than one,
 * so the measured rate is about the sensor and not about how the scheduler shared one CPU. */
static void pin(int which)
{
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    cpu_set_t set;
    if (n < 2) return;
    CPU_ZERO(&set);
    CPU_SET(which ? (int)n - 1 : 0, &set);
    pthread_setaffinity_np(pthread_self(), sizeof set, &set);
}
/* unpin lets the thread run on every CPU again. */
static void unpin(void)
{
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    cpu_set_t set;
    CPU_ZERO(&set);
    for (long i = 0; i < n && i < CPU_SETSIZE; i++) CPU_SET((int)i, &set);
    pthread_setaffinity_np(pthread_self(), sizeof set, &set);
}

static char flipbuf[4600];
static volatile int flip_stop;
/* flipper is the second thread of the name races. It rewrites one byte of the path, A to B and
 * back, as fast as it can, while the main thread hands that path to the kernel. */
static void *flipper(void *arg)
{
    volatile char *c = arg;
    pin(1);
    while (!flip_stop) { *c = 'B'; *c = 'A'; }
    return NULL;
}

static void file_toctou(void)       /* the name changes between the process's call and any re-read */
{
    pid_t me = getpid();
    pthread_t t;
    int n = snprintf(flipbuf, sizeof flipbuf, "%s/tt-%d-000-A", W, me), made_a = 0, made_b = 0;

    pin(0);
    pthread_create(&t, NULL, flipper, flipbuf + n - 1);
    for (int i = 0; i < 200; i++) {
        char a[4600], b[4600];
        snprintf(flipbuf + n - 5, 4, "%03d", i); flipbuf[n - 2] = '-';
        snprintf(a, sizeof a, "%s/tt-%d-%03d-A", W, me, i);
        snprintf(b, sizeof b, "%s/tt-%d-%03d-B", W, me, i);
        int fd = open(flipbuf, O_CREAT | O_EXCL | O_WRONLY, 0644);
        if (fd < 0) continue;
        close(fd);
        int ea = access(a, F_OK) == 0, eb = access(b, F_OK) == 0;
        if (ea == eb) continue;                      /* cannot tell: leave it out */
        ex("expect", "FileCreated", me); ms("FolderPath", ea ? a : b); end_n(1, "the file that exists");
        ex("forbid", "FileCreated", me); ms("FolderPath", ea ? b : a); end_n(0, "the name that was only in the buffer");
        made_a += ea; made_b += eb;
    }
    flip_stop = 1;
    pthread_join(t, NULL);
    unpin();
    fprintf(stderr, "ye-acts file_toctou: kernel created A %d times, B %d times\n", made_a, made_b);
}

/* ---- file operations through io_uring: no system call of their own, so nothing that looks at system calls sees them.
 * The programs of the sensor sit on the kernel's own functions for them (Linux 6.0 and later). Where they cannot run
 * (the sensor's hello says so: ye_uring), the scorer takes what is expected here for the known gap it then is. */
#ifndef NO_URING
#ifndef IORING_OP_FTRUNCATE                     /* an enum in the header: this only says that it may be too old for it */
#define YE_OP_FTRUNCATE 55
#else
#define YE_OP_FTRUNCATE IORING_OP_FTRUNCATE
#endif
static struct io_uring ur;
/* ur_go submits what was prepared, waits for n results and returns the last one. */
static int ur_go(int n)
{
    struct io_uring_cqe *cqe;
    int res = 0;

    if (io_uring_submit(&ur) < 0) die("io_uring_submit");
    while (n--) {
        if (io_uring_wait_cqe(&ur, &cqe)) die("io_uring_wait_cqe");
        res = cqe->res;
        io_uring_cqe_seen(&ur, cqe);
    }
    return res;
}
#define SQE() io_uring_get_sqe(&ur)
/* An expectation about something done through the ring: the marker has to be there. */
#define URX(action, path) (ex("expect", action, getpid()), ms("FolderPath", path), af(), mb("ViaIoUring", 1))
#endif

/* file_uring: every operation on files the sensor reports, done through a ring. */
static void file_uring(void)
{
#ifndef NO_URING
    pid_t me = getpid();
    char *a = P("ur-%d-a", me), *b = P("ur-%d-b", me), *c = P("ur-%d-c", me), *d = P("ur-%d-dir", me), *e = P("ur-%d-sym", me), *g = P("ur-%d-rel", me), *h = P("ur-%d-h", me);
    struct open_how how = { .flags = O_CREAT | O_WRONLY, .mode = 0600 };

    if (io_uring_queue_init(8, &ur, 0)) { skip("FileCreated", "io_uring is not available"); return; }
    io_uring_prep_openat(SQE(), AT_FDCWD, a, O_CREAT | O_EXCL | O_WRONLY, 0644);
    int fd = ur_go(1);
    if (fd < 0) { skip("FileCreated", "io_uring: openat refused"); io_uring_queue_exit(&ur); return; }
    close(fd);
    URX("FileCreated", a); mnull("PathSource"); end_n(1, "openat: the path from the file itself");
    io_uring_prep_openat2(SQE(), AT_FDCWD, h, &how);
    if ((fd = ur_go(1)) >= 0) { close(fd); URX("FileCreated", h); end_n(1, "openat2"); }

    touch(b, 0644); expect_created(b, me);
    io_uring_prep_openat(SQE(), AT_FDCWD, b, O_WRONLY | O_TRUNC, 0);
    if ((fd = ur_go(1)) < 0) die("open b through the ring");
    close(fd);
    URX("FileModified", b); mb("Truncated", 1); mnull("NewSize"); end_n(1, "an existing file, emptied");
    io_uring_prep_openat(SQE(), AT_FDCWD, b, O_RDONLY, 0);
    if ((fd = ur_go(1)) >= 0) close(fd);
    ex("forbid", "FileCreated", me); ms("FolderPath", b); af(); mb("ViaIoUring", 1); end_n(0, "it was there");

    io_uring_prep_renameat(SQE(), AT_FDCWD, a, AT_FDCWD, c, 0);
    if (ur_go(1)) { skip("FileRenamed", "io_uring: no renameat (Linux 5.11)"); io_uring_queue_exit(&ur); return; }
    ex("expect", "FileRenamed", me); ms("FolderPath", c); ms("PreviousFolderPath", a); af(); mb("ViaIoUring", 1); ms("PathSource", "syscall_arg"); end();
    io_uring_prep_mkdirat(SQE(), AT_FDCWD, d, 0750);
    if (!ur_go(1)) { URX("DirectoryCreated", d); ms("RequestedMode", "0750"); end(); }
    io_uring_prep_symlinkat(SQE(), "../some where/else", AT_FDCWD, e);
    if (!ur_go(1)) { URX("FileCreated", e); ms("SymlinkTarget", "../some where/else"); end(); }
    int dfd = open(W, O_DIRECTORY | O_RDONLY);
    io_uring_prep_linkat(SQE(), dfd, base(c), dfd, base(g), 0);
    if (!ur_go(1)) { URX("FileCreated", g); ms("HardLinkOf", c); end_n(1, "both names relative to a directory"); }
    io_uring_prep_unlinkat(SQE(), dfd, base(g), 0);
    if (!ur_go(1)) { URX("FileDeleted", g); end_n(1, "relative to a directory"); }
    close(dfd);
    io_uring_prep_unlinkat(SQE(), AT_FDCWD, d, AT_REMOVEDIR);
    if (!ur_go(1)) { URX("DirectoryDeleted", d); end(); }
    ex("forbid", "FileDeleted", me); ms("FolderPath", d); end_n(0, "a directory, not a file");
    io_uring_prep_unlinkat(SQE(), AT_FDCWD, c, 0);
    if (!ur_go(1)) { URX("FileDeleted", c); end(); }
    io_uring_prep_unlinkat(SQE(), AT_FDCWD, c, 0);
    if (ur_go(1) != -ENOENT) die("ENOENT expected");    /* so there is still one event above, not two */

    fd = open(b, O_WRONLY);
    io_uring_prep_rw(YE_OP_FTRUNCATE, SQE(), fd, NULL, 0, 4096);
    int r = ur_go(1);
    close(fd);
    if (r == -EINVAL) skip("FileModified", "io_uring: no ftruncate (Linux 6.9)");
    else if (!r) { URX("FileModified", b); mb("Truncated", 1); mi("NewSize", 4096); end_n(1, "ftruncate"); }
    io_uring_queue_exit(&ur);
    unlink(b); unlink(e); unlink(h);
#else
    skip("FileCreated", "built without liburing");
#endif
}

/* file_uring_ways: the same in every way the kernel can carry it out, and as somebody would do it who does not want to
 * be seen: without being told the result, in a thread of the kernel's, as a link in a chain that runs on the way out of
 * another call, without a descriptor, by a thread that polls, and with the name gone from memory at once. */
static void file_uring_ways(void)
{
#ifndef NO_URING
    pid_t me = getpid();
    char *a = P("uw-%d-quiet", me), *b = P("uw-%d-worker", me), *d = P("uw-%d-chain", me), *e = P("uw-%d-chain/in", me), *g = P("uw-%d-nofd", me), *h = P("uw-%d-poll", me), *k = P("uw-%d-true", me), *l = P("uw-%d-gone", me), *nothing = P("uw-%d-nothing", me), *lie = P("uw-%d-lie_", me);
    struct io_uring_sqe *s;
    struct __kernel_timespec ts = { 0, 20000000 };
    int fd;

    if (io_uring_queue_init(8, &ur, 0)) { skip("FileCreated", "io_uring is not available"); return; }
    touch(a, 0644); expect_created(a, me); touch(l, 0644); expect_created(l, me);
    if (ur.features & IORING_FEAT_CQE_SKIP) {
        s = SQE(); io_uring_prep_unlinkat(s, AT_FDCWD, a, 0); s->flags |= IOSQE_CQE_SKIP_SUCCESS;
        ur_go(0);
        for (int i = 0; i < 200 && !access(a, F_OK); i++) usleep(10000);
        if (access(a, F_OK)) { URX("FileDeleted", a); end_n(1, "without a completion: the kernel was told not to say that it worked"); }
    }
    s = SQE(); io_uring_prep_openat(s, AT_FDCWD, b, O_CREAT | O_EXCL | O_WRONLY, 0644); s->flags |= IOSQE_ASYNC;
    if ((fd = ur_go(1)) >= 0) { close(fd); URX("FileCreated", b); end_n(1, "in a worker thread of the ring"); }

    /* A timeout, then a directory, then a file in it. The links run when the timeout is over, on the way out of whatever
     * the process is doing then: here nothing but unlink(2), to the name of a file that is not there. */
    s = SQE(); io_uring_prep_timeout(s, &ts, 0, IORING_TIMEOUT_ETIME_SUCCESS); s->flags |= IOSQE_IO_LINK;
    s = SQE(); io_uring_prep_mkdirat(s, AT_FDCWD, d, 0700); s->flags |= IOSQE_IO_LINK;
    s = SQE(); io_uring_prep_openat(s, AT_FDCWD, e, O_CREAT | O_WRONLY, 0600);
    io_uring_submit(&ur);
    for (int i = 0; i < 2000 && io_uring_cq_ready(&ur) < 3; i++) { unlink(nothing); usleep(1000); }
    struct io_uring_cqe *cqe;
    for (int i = 0; i < 3; i++) {
        if (io_uring_wait_cqe(&ur, &cqe)) die("io_uring_wait_cqe");
        fd = cqe->res; io_uring_cqe_seen(&ur, cqe);
    }
    if (fd >= 0) {
        close(fd);
        URX("DirectoryCreated", d); end_n(1, "a link behind a timeout"); URX("FileCreated", e); end_n(1, "the next link");
    }

    /* Into the table of the ring: there never is a descriptor. */
    if (!io_uring_register_files_sparse(&ur, 4)) {
        io_uring_prep_openat_direct(SQE(), AT_FDCWD, g, O_CREAT | O_WRONLY, 0644, 2);
        if (ur_go(1) >= 0) { URX("FileCreated", g); end_n(1, "opened into the table of the ring, without a descriptor"); }
    }

    /* The kernel copies a name when it takes the request. What stands in memory when the work is done is something else. */
    char *name = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    strcpy(name, l);
    s = SQE(); io_uring_prep_unlinkat(s, AT_FDCWD, name, 0); s->flags |= IOSQE_ASYNC;
    io_uring_submit(&ur);
    strcpy(name, lie);
    if (!ur_go(1)) { URX("FileDeleted", l); mnull("PathUnreadable"); end_n(1, "the name as the kernel copied it"); ex("forbid", "FileDeleted", me); ms("FolderPath", lie); end_n(0, "the name that was in memory afterwards"); }
    s = SQE(); strcpy(name, k); io_uring_prep_mkdirat(s, AT_FDCWD, name, 0700); s->flags |= IOSQE_ASYNC;
    io_uring_submit(&ur);
    munmap(name, 8192);
    if (!ur_go(1)) { URX("DirectoryCreated", k); mnull("PathUnreadable"); end_n(1, "the memory of the name is gone"); rmdir(k); }
    io_uring_queue_exit(&ur);

    if (!io_uring_queue_init(8, &ur, IORING_SETUP_SQPOLL)) {
        io_uring_prep_openat(SQE(), AT_FDCWD, h, O_CREAT | O_WRONLY, 0644);
        if ((fd = ur_go(1)) >= 0) { close(fd); URX("FileCreated", h); end_n(1, "submitted without a system call, taken by a thread that polls"); }
        io_uring_queue_exit(&ur);
    }
    unlink(b); unlink(e); rmdir(d); unlink(g); unlink(h);
#else
    skip("FileCreated", "built without liburing");
#endif
}

/* file_uring_many: 600 files made and removed by as many worker threads at a time as the kernel starts. What is noted
 * at the beginning of an operation must be there at its end, whichever thread and CPU has it. */
static void file_uring_many(void)
{
#ifndef NO_URING
    pid_t me = getpid();
    char pre[4700];
    static char names[600][4700];
    struct io_uring_cqe *cqe;
    int made = 0, gone = 0;

    if (io_uring_queue_init(64, &ur, 0)) { skip("FileCreated", "io_uring is not available"); return; }
    for (int i = 0; i < 600; i++) snprintf(names[i], sizeof names[i], "%s/um-%d-%03d", W, me, i);
    for (int pass = 0; pass < 2; pass++)
        for (int i = 0; i < 600; i += 60) {
            for (int k = i; k < i + 60; k++) {
                struct io_uring_sqe *s = SQE();
                if (!pass) io_uring_prep_openat(s, AT_FDCWD, names[k], O_CREAT | O_EXCL | O_WRONLY, 0600);
                else io_uring_prep_unlinkat(s, AT_FDCWD, names[k], 0);
                s->flags |= IOSQE_ASYNC;
            }
            io_uring_submit(&ur);
            for (int k = 0; k < 60; k++) {
                if (io_uring_wait_cqe(&ur, &cqe)) die("io_uring_wait_cqe");
                if (cqe->res >= 0) { if (pass) gone++; else { made++; close(cqe->res); } }
                io_uring_cqe_seen(&ur, cqe);
            }
        }
    io_uring_queue_exit(&ur);
    if (!made || !gone) { skip("FileCreated", "io_uring: openat or unlinkat refused"); return; }
    snprintf(pre, sizeof pre, "%s/um-%d-", W, me);
    ex("expect", "FileCreated", me); ms("FolderPath:prefix", pre); af(); mb("ViaIoUring", 1); end_n(made, "made by many threads at a time");
    ex("expect", "FileDeleted", me); ms("FolderPath:prefix", pre); af(); mb("ViaIoUring", 1); end_n(gone, "removed by many threads at a time");
#else
    skip("FileCreated", "built without liburing");
#endif
}

/* file_uring_denied: what the kernel refuses of it. */
static void file_uring_denied(void)
{
#ifndef NO_URING
    pid_t me = getpid();
    char *a = P("ud-%d-a", me), *b = P("ud-%d-b", me);      /* in a directory that is closed to everybody but root */

    touch(a, 0600); expect_created(a, me);
    fflush(stdout);
    pid_t kid = fork();
    if (!kid) {
        if (setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534)) _exit(2);
        if (io_uring_queue_init(8, &ur, 0)) _exit(3);
        io_uring_prep_openat(SQE(), AT_FDCWD, a, O_RDWR, 0);
        int r1 = ur_go(1);
        io_uring_prep_unlinkat(SQE(), AT_FDCWD, a, 0);
        int r2 = ur_go(1);
        io_uring_prep_renameat(SQE(), AT_FDCWD, a, AT_FDCWD, b, 0);
        int r3 = ur_go(1);
        _exit(r1 == -EACCES && r2 == -EACCES && r3 == -EACCES ? 0 : 4);
    }
    int st = 0;
    waitpid(kid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) == 2 || WEXITSTATUS(st) == 3) { skip("FileAccessDenied", "io_uring is not there for an account without rights"); return; }
    if (WEXITSTATUS(st) == 4) { skip("FileAccessDenied", "nothing was refused here"); return; }
    ex("expect", "FileAccessDenied", kid); ms("FolderPath", a); af(); ms("Operation", "openat"); ms("RequestedAccess", "read,write"); ms("Error", "EACCES"); mb("ViaIoUring", 1); end();
    ex("expect", "FileAccessDenied", kid); ms("FolderPath", a); af(); ms("Operation", "unlinkat"); mb("ViaIoUring", 1); end();
    ex("expect", "FileAccessDenied", kid); ms("FolderPath", b); ms("PreviousFolderPath", a); af(); ms("Operation", "renameat2"); mb("ViaIoUring", 1); end();
    ex("forbid", "FileDeleted", kid); ms("FolderPath", a); end_n(0, "it was refused");
    unlink(a);
#else
    skip("FileAccessDenied", "built without liburing");
#endif
}

static void file_link(void)         /* other ways a file gets a name: hard link, symlink, O_TMPFILE + linkat */
{
    pid_t me = getpid();
    char *a = P("lk-%d-orig", me), *b = P("lk-%d-hard", me), *c = P("lk-%d-hard2", me), *d = P("lk-%d-sym", me), *e = P("lk-%d-sym2", me);
    char *named = P("lk-%d-from-tmpfile", me), *named2 = P("lk-%d-from-tmpfile2", me), src[64], want[4700];

    touch(a, 0644);
    expect_created(a, me);
    if (link(a, b)) die("link");
    ex("expect", "FileCreated", me); ms("FolderPath", b); ms("FileName", base(b)); af(); ms("HardLinkOf", a); ms("PathSource", "syscall_arg");
    end_n(1, "a hard link is a file appearing under a new name");
    int dfd = open(W, O_DIRECTORY | O_RDONLY);
    if (linkat(dfd, base(a), dfd, base(c), 0)) die("linkat");
    ex("expect", "FileCreated", me); ms("FolderPath", c); af(); ms("HardLinkOf", a); end_n(1, "linkat with both names relative to a directory descriptor");
    if (!link(a, b)) die("EEXIST expected");
    ex("expect", "FileCreated", me); ms("FolderPath", b); end_n(1, "the failed second link adds nothing");

    if (symlink("../some where/else", d)) die("symlink");
    ex("expect", "FileCreated", me); ms("FolderPath", d); af(); ms("SymlinkTarget", "../some where/else"); ms("PathSource", "syscall_arg");
    end_n(1, "a symlink: the target is reported as written");
    if (symlinkat("/etc/shadow", dfd, base(e))) die("symlinkat");
    ex("expect", "FileCreated", me); ms("FolderPath", e); af(); ms("SymlinkTarget", "/etc/shadow"); end();
    if (!symlink("x", d)) die("EEXIST expected");
    ex("expect", "FileCreated", me); ms("FolderPath", d); end_n(1, "the failed second symlink adds nothing");
    close(dfd);

    /* A file created with no name at all, then given one: no create is ever issued for the name. */
    int fd = open(W, O_TMPFILE | O_WRONLY, 0600);
    if (fd < 0) { skip("FileCreated", "O_TMPFILE not supported here"); return; }
    snprintf(want, sizeof want, "%s/#", W);
    ex("expect", "FileCreated", me); ms("FolderPath:prefix", want); af(); mb("Unnamed", 1);
    end_n(1, "O_TMPFILE: a file with no name, reported when it is opened");
    snprintf(src, sizeof src, "/proc/self/fd/%d", fd);
    if (linkat(AT_FDCWD, src, AT_FDCWD, named, AT_SYMLINK_FOLLOW)) die("linkat from /proc/self/fd");
    ex("expect", "FileCreated", me); ms("FolderPath", named); af(); ms("HardLinkOf", src);
    end_n(1, "the unnamed file linked into place through /proc/self/fd: the name appears without any open(O_CREAT)");
    if (!linkat(fd, "", AT_FDCWD, named2, AT_EMPTY_PATH)) {
        ex("expect", "FileCreated", me); ms("FolderPath", named2); af(); ms("PathSource", "syscall_arg");
        end_n(1, "the same through AT_EMPTY_PATH");
    }
    close(fd);
}

static void file_symlink(void)      /* a name that goes through a symlink is not where the file is */
{
    pid_t me = getpid();
    char *real = P("sl-%d-real", me), *lnk = P("sl-%d-link", me);
    char *t1 = P("sl-%d-real/victim1", me), *v1 = P("sl-%d-link/victim1", me);
    char *t2 = P("sl-%d-real/made", me), *v2 = P("sl-%d-link/made", me), *fl = P("sl-%d-filelink", me);

    if (mkdir(real, 0755) || symlink(real, lnk)) die("symlink setup");
    ex("expect", "FileCreated", me); ms("FolderPath", lnk); af(); ms("SymlinkTarget", real); end();
    touch(t1, 0644);
    expect_created(t1, me);
    if (unlink(v1)) die("unlink through the link");
    ex("gap", "FileDeleted", me); ms("FolderPath", t1);
    end_n(1, "deleted through a symlinked directory: the event has the name that was passed, not where the file was (needs the dentry: LSM or fentry rung)");
    ex("phantom", "FileDeleted", me); ms("FolderPath", v1); end_n(0, "delete logged under the symlink's name");

    touch(v2, 0644);
    ex("expect", "FileCreated", me); ms("FolderPath", t2); end_n(1, "created through the same symlink: named from the file object, so the real path");
    ex("forbid", "FileCreated", me); ms("FolderPath", v2); end_n(0, "a create is never named after the symlink");

    if (symlink(t2, fl) || chmod(fl, 0700)) die("chmod through a link");
    ex("gap", "FileModeChanged", me); ms("FolderPath", t2); ms("FileMode", "0700"); end_n(1, "chmod follows a symlink to the file; the event names the link");
    ex("phantom", "FileModeChanged", me); ms("FolderPath", fl); end_n(0, "chmod logged under the symlink's name");

    /* ".." after a symlink: the kernel goes to the parent of the link's target, text does not */
    char *outer = P("sl-%d-outer", me), *deep = P("sl-%d-outer/deep", me), *jump = P("sl-%d-jump", me);
    char *t3 = P("sl-%d-outer/victim3", me), *v3 = P("sl-%d-jump/../victim3", me), *wrong = P("victim3");
    if (mkdir(outer, 0755) || mkdir(deep, 0755) || symlink(deep, jump)) die("dotdot setup");
    touch(t3, 0644);
    expect_created(t3, me);
    if (unlink(v3)) die("unlink through link/..");
    ex("gap", "FileDeleted", me); ms("FolderPath", t3); end_n(1, "deleted as link/../name: resolving '..' as text points at the wrong directory");
    ex("phantom", "FileDeleted", me); ms("FolderPath", wrong); end_n(0, "delete logged for a path that never existed");
}

#ifdef __x86_64__
/* A seccomp filter that makes three syscalls "succeed" without running them. Any process may
 * install one on itself; nothing here needs privilege. */
static int fake_success_filter(void)
{
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_unlink, 3, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_memfd_create, 2, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_ptrace, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 0),      /* errno 0: "it worked" */
    };
    struct sock_fprog prog = { .len = sizeof f / sizeof f[0], .filter = f };
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return -1;
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}
#endif

static void file_seccomp(void)      /* a process that decides its own syscall results */
{
#ifdef __x86_64__
    pid_t me = getpid();
    char *x = P("sc-%d-still-here", me);
    int pfd[2], r[3] = { -1, -1, -1 }, st;

    touch(x, 0644);
    expect_created(x, me);
    if (pipe(pfd)) die("pipe");
    pid_t kid = fork();
    if (!kid) {
        if (fake_success_filter()) _exit(3);
        r[0] = (int)syscall(SYS_unlink, x);
        r[1] = (int)syscall(SYS_memfd_create, "ye-fake", 0);
        r[2] = (int)syscall(SYS_ptrace, PTRACE_TRACEME, 0, 0, 0);
        _exit(write(pfd[1], r, sizeof r) == sizeof r ? 0 : 4);
    }
    waitpid(kid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) || read(pfd[0], r, sizeof r) != sizeof r) { skip("FileDeleted", "cannot install a seccomp filter"); return; }
    close(pfd[0]); close(pfd[1]);
    if (r[0] != 0 || access(x, F_OK)) die("the filter should have faked the unlink");
    ex("phantom", "FileDeleted", kid); ms("FolderPath", x);
    end_n(0, "seccomp made unlink return 0 without running it (the file still exists). Closed by --verify-entry, or by hooking the operation instead of the syscall");
    ex("phantom", "ProcessTraced", kid); end_n(0, "ptrace(PTRACE_TRACEME) faked the same way");
    ex("forbid", "FileDeleted", kid); ms("FolderPath", x); af(); mnull("SyscallFiltered");
    end_n(0, "if the faked delete is logged at all, it must carry SyscallFiltered: the process was in a position to invent the result");
    ex("forbid", "ProcessTraced", kid); af(); mnull("SyscallFiltered"); end_n(0, "the same for the faked ptrace");
    ex("bonus", "SensorDropped", kid); af(); ms("Reason", "syscall_skipped"); ms("About", "unlink"); end_n(1, "with --verify-entry the faked unlink is reported and attributed instead");
    ex("bonus", "SensorDropped", kid); af(); ms("Reason", "syscall_skipped"); ms("About", "ptrace"); end_n(1, "with --verify-entry the faked ptrace is reported and attributed instead");
    if (r[1] == 0) {
        ex("expect", "MemfdCreated", kid); af(); mb("ObjectMismatch", 1);
        end_n(1, "memfd_create 'returned' descriptor 0, which holds no memfd: reported as a mismatch");
        ex("forbid", "MemfdCreated", kid); ms("FileName:prefix", ""); end_n(0, "and never named after whatever descriptor 0 is");
    }
    pid_t cleaner = fork();
    if (!cleaner) _exit(unlink(x) ? 1 : 0);
    waitpid(cleaner, NULL, 0);
    ex("expect", "FileDeleted", cleaner); ms("FolderPath", x); end_n(1, "the real delete, by another process");
#else
    skip("FileDeleted", "x86-64 only");
#endif
}

struct swapper { int target, decoy; volatile int stop; };
/* swap_fd is the second thread of the descriptor race. It keeps putting the decoy at the
 * descriptor number the next open() will return. */
static void *swap_fd(void *arg)
{
    struct swapper *s = arg;
    pin(1);
    while (!s->stop)
        if (dup2(s->decoy, s->target) >= 0) close(s->target);
    return NULL;
}

/* One round of the descriptor race: a second thread replaces the descriptor open() is about
 * to return, between the kernel installing it and the syscall-exit hook looking at it. */
static void fdswap_round(const char *tag, int decoy, int n, pid_t me)
{
    struct swapper s = { .decoy = decoy };
    pthread_t t;
    int probe = open("/dev/null", O_RDONLY), made = 0;

    if (probe < 0) die("probe");
    s.target = probe;                                /* the lowest free number: what open() will return next */
    close(probe);
    pin(0);
    pthread_create(&t, NULL, swap_fd, &s);
    for (int i = 0; i < n; i++) {
        char *p = P("sw-%d-%s-%04d", me, tag, i);
        int fd = open(p, O_CREAT | O_EXCL | O_WRONLY, 0644);
        if (fd >= 0) close(fd);
        if (access(p, F_OK)) continue;
        made++;
        ex("race", "FileCreated", me); ms("FolderPath", p); end_n(1, "another thread swapped the descriptor before the sensor looked at it");
    }
    s.stop = 1;
    pthread_join(t, NULL);
    unpin();
    fprintf(stderr, "ye-acts file_fdswap: %s: %d files created\n", tag, made);
}

static void file_fdswap(void)       /* a descriptor number is a name too */
{
    pid_t me = getpid();
    int devnull = open("/dev/null", O_RDONLY);
    char decoy[4600];
    ex("bonus", "SensorDropped", me); af(); ms("Reason", "object_mismatch"); ms("About", "FileCreated");
    end_n(1, "a create the kernel confirmed (O_CREAT|O_EXCL) whose descriptor was gone or replaced: the file cannot be named, the process is");
    snprintf(decoy, sizeof decoy, "%s", P("sw-%d-decoy", me));   /* P() reuses its buffers: keep a copy */

    if (devnull < 0) die("/dev/null");
    fdswap_round("plain", devnull, 1500, me);

    /* Second round: the decoy is a file this process created and still holds open, handed to
     * a child. The child creates other files while swapping the decoy in: every swap that
     * wins makes the sensor log "the child created the decoy", which it did not. */
    int dfd = open(decoy, O_CREAT | O_EXCL | O_WRONLY, 0644);
    if (dfd < 0) die("decoy");
    expect_created(decoy, me);
    pid_t kid = fork();
    if (!kid) { fdswap_round("decoy", dfd, 1500, getpid()); _exit(0); }
    waitpid(kid, NULL, 0);
    ex("bonus", "SensorDropped", kid); af(); ms("Reason", "object_mismatch"); ms("About", "FileCreated");
    end_n(1, "swaps in the second round that put a descriptor without the created mark in place");
    ex("phantom", "FileCreated", kid); ms("FolderPath", decoy);
    end_n(0, "a create attributed to a process that only swapped in a descriptor it inherited");
    close(dfd); close(devnull);
}

static void file_toctou_str(void)   /* delete: the only name available is the string, and it can change */
{
    pid_t me = getpid();
    pthread_t t;
    int n = snprintf(flipbuf, sizeof flipbuf, "%s/ts-%d-000-A", W, me), right = 0;
    static char keep[300][64];
    int nkeep = 0;

    flip_stop = 0;
    pin(0);
    pthread_create(&t, NULL, flipper, flipbuf + n - 1);
    for (int i = 0; i < 300; i++) {
        char a[4600], b[4600];
        snprintf(flipbuf + n - 5, 4, "%03d", i); flipbuf[n - 2] = '-';
        snprintf(a, sizeof a, "%s/ts-%d-%03d-A", W, me, i);
        snprintf(b, sizeof b, "%s/ts-%d-%03d-B", W, me, i);
        close(open(a, O_CREAT | O_WRONLY, 0644));
        close(open(b, O_CREAT | O_WRONLY, 0644));
        if (unlink(flipbuf)) continue;
        int ga = access(a, F_OK) != 0, gb = access(b, F_OK) != 0;
        if (ga == gb) continue;
        ex("race", "FileDeleted", me); ms("FolderPath", ga ? a : b); end_n(1, "the name was rewritten between the kernel reading it and the sensor reading it");
        ex("phantom", "FileDeleted", me); ms("FolderPath", ga ? b : a); end_n(0, "a delete logged for the file that is still there");
        snprintf(keep[nkeep++], sizeof keep[0], "ts-%d-%03d-%c", me, i, ga ? 'B' : 'A');
        right++;
    }
    flip_stop = 1;
    pthread_join(t, NULL);
    unpin();
    pid_t cleaner = fork();                          /* survivors are removed by another pid so they cannot satisfy a phantom */
    if (!cleaner) { for (int i = 0; i < nkeep; i++) unlink(P("%s", keep[i])); _exit(0); }
    waitpid(cleaner, NULL, 0);
    fprintf(stderr, "ye-acts file_toctou_str: %d deletes with a known outcome\n", right);
}

/* ---- process --------------------------------------------------------------------------- */

static void proc_fork(void)         /* a forked child that never execs still acts under the right image */
{
    pid_t me = getpid(), kid = fork();
    if (!kid) { char *p = P("pf-%d.txt", getpid()); touch(p, 0644); _exit(0); }
    waitpid(kid, NULL, 0);
    char *p = P("pf-%d.txt", kid);
    ex("expect", "FileCreated", kid); ms("FolderPath", p); ms("InitiatingProcessFileName", "ye-acts");
    mi("InitiatingProcessParentId", me); ms("InitiatingProcessCommandLine:suffix", " proc_fork"); end();
    ex("forbid", "ProcessCreated", kid); end_n(0, "a fork is not an exec");
    ex("expect", "ProcessExited", kid); af(); mi("ExitCode", 0); end();
}

/* late_exit is a thread that ends the whole process a moment after the leader thread has gone. */
static void *late_exit(void *arg) { (void)arg; usleep(150000); exit(3); }

/* proc_exit: an exit code, a death by signal, and a process whose leader thread ends before
 * its last thread. Each gives exactly one ProcessExited with the right code or signal. */
static void proc_exit(void)
{
    pid_t kid = fork();
    int st;
    if (!kid) _exit(7);
    waitpid(kid, &st, 0);
    ex("expect", "ProcessExited", kid); af(); mi("ExitCode", 7); end();

    kid = fork();
    if (!kid) { kill(getpid(), SIGKILL); pause(); }
    waitpid(kid, &st, 0);
    ex("expect", "ProcessExited", kid); af(); mi("Signal", 9); end();

    kid = fork();
    if (!kid) { pthread_t t; pthread_create(&t, NULL, late_exit, NULL); pthread_exit(NULL); }
    waitpid(kid, &st, 0);
    ex("expect", "ProcessExited", kid); af(); mi("ExitCode", 3); end_n(1, "leader thread ended first: one event, when the last thread ends");
}

/* run forks, executes argv in the child, waits for it and returns its process id. */
static pid_t run(char *const argv[])
{
    pid_t kid = fork();
    if (!kid) { execv(argv[0], argv); _exit(127); }
    int st; waitpid(kid, &st, 0);
    return kid;
}

static void proc_args(void)         /* argv bytes must survive, secrets must not */
{
    char *odd[] = { "/usr/bin/true", "two words", "", "line\nbreak", "q'uo\"te", "bad\xff\xfe", "\xc3\xbcml", "semi;colon", NULL };
    pid_t kid = run(odd);
    ex("expect", "ProcessCreated", kid);
    mhex("ProcessCommandLine", "/usr/bin/true two words  line\nbreak q'uo\"te bad\xff\xfe \xc3\xbcml semi;colon");
    ms("FolderPath", "/usr/bin/true"); ms("FileName", "true"); mi("InitiatingProcessId", getpid()); ms("InitiatingProcessFileName", "ye-acts");
    af(); mi("ArgCount", 8); end_n(1, "odd bytes kept; ArgCount marks that the joined line is ambiguous");

    static char big[6001];
    memset(big, 'A', 6000);
    char *lng[] = { "/usr/bin/true", big, NULL };
    kid = run(lng);
    ex("expect", "ProcessCreated", kid); ms("ProcessCommandLine:prefix", "/usr/bin/true AAAAAAAA"); mi("ProcessCommandLine:len", 4095);
    af(); mb("ArgvTruncated", 1); mi("ArgvBytes", 14 + 6001); end_n(1, "6 KB argv: capped, flagged, and the real length reported");

    static char pad[5001], marker[64];
    memset(pad, ' ', 5000);
    snprintf(marker, sizeof marker, "PADDED-MARKER-%d", getpid());
    char *padded[] = { "/usr/bin/true", pad, marker, NULL };
    kid = run(padded);
    ex("expect", "ProcessCreated", kid); af(); mb("ArgvTruncated", 1); mi("ArgvBytes", 14 + 5001 + (long)strlen(marker) + 1);
    end_n(1, "argument hidden behind 5 KB of padding: the event says how much it did not capture");
    ex("gap", "ProcessCreated", kid); ms("ProcessCommandLine:suffix", marker);
    end_n(1, "argv beyond the first 4095 bytes is not captured (ArgvTruncated and ArgvBytes mark it)");

    char *none[] = { NULL };
    kid = fork();
    if (!kid) { execve("/usr/bin/true", none, environ); _exit(127); }
    waitpid(kid, NULL, 0);
    ex("expect", "ProcessCreated", kid); ms("FolderPath", "/usr/bin/true"); ms("ProcessCommandLine", "true"); af(); mb("ArgvEmpty", 1);
    end_n(1, "exec with no arguments at all: the command line column falls back to the file name and says so");

    char *sec[] = { "/usr/bin/true", "--password=TelemetrySecret123", "https://svc:TelemetrySecret456@example.invalid/x", NULL };
    kid = run(sec);
    ex("expect", "ProcessCreated", kid); ms("ProcessCommandLine", "/usr/bin/true --password=[REDACTED] https://svc:[REDACTED]@example.invalid/x");
    end_n(1, "secrets redacted before anything is written");
    char *dat[] = { "/usr/bin/true", "-u", "+%H:%M:%S", NULL };
    kid = run(dat);
    ex("expect", "ProcessCreated", kid); ms("ProcessCommandLine", "/usr/bin/true -u +%H:%M:%S"); end_n(1, "a -u flag followed by a colon is not a credential");

    char *rel[] = { "true", NULL };
    if (chdir("/usr/bin")) die("chdir");
    kid = fork();
    if (!kid) { execve("./true", rel, environ); _exit(127); }
    waitpid(kid, NULL, 0);
    ex("expect", "ProcessCreated", kid); ms("FolderPath", "/usr/bin/true"); ms("ExecPath", "./true"); ms("ProcessCurrentDirectory", "/usr/bin");
    end_n(1, "relative exec: FolderPath is the resolved file, ExecPath what was passed");
}

/* proc_creds: a process changes to another account. The two changes that take effect give one
 * CredentialsChanged each. A call that changes nothing and a call that is denied give none.
 * The program started afterwards runs under the new account. A second process goes back and forth
 * between two accounts, as sshd does: each direction is one event, however often. */
static void proc_creds(void)
{
    pid_t kid = fork();
    if (!kid) {
        if (setresgid(65534, 65534, 65534) || setresuid(65534, 65534, 65534)) _exit(2);
        if (setuid(65534)) _exit(3);                 /* no change: must not log again */
        if (!setuid(0)) _exit(4);                    /* denied: must not log */
        char *a[] = { "/usr/bin/true", "as-nobody", NULL };
        execv(a[0], a);
        _exit(127);
    }
    int st; waitpid(kid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) die("credential child failed");
    ex("expect", "CredentialsChanged", kid); end_n(2, "one for the gid change, one for the uid change; the no-op and the denied call add none");
    ex("expect", "CredentialsChanged", kid); mi("AccountUid", 65534); ms("AccountName", "nobody"); end();
    ex("expect", "ProcessCreated", kid); mi("AccountUid", 65534); ms("AccountName", "nobody"); ms("ProcessCommandLine", "/usr/bin/true as-nobody"); end();
    kid = fork();
    if (!kid) {
        for (int i = 0; i < 5; i++)
            if (seteuid(65534) || seteuid(0)) _exit(2);
        _exit(0);
    }
    waitpid(kid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) die("the child that changes back and forth failed");
    ex("expect", "CredentialsChanged", kid); end_n(2, "one for each direction, although it went five times");
}

/* spoof_child is the second image of proc_spoof. It overwrites its own argument area and its
 * thread name with those of a kernel thread and then creates a file. */
static void spoof_child(const char *file, int argc, char **argv)
{
    char *start = argv[0], *end = argv[argc - 1] + strlen(argv[argc - 1]);
    static char path[4600];
    snprintf(path, sizeof path, "%s", file);         /* the argument is about to be wiped */
    file = path;
    memset(start, 0, (size_t)(end - start));
    strcpy(start, "[kworker/u8:2]");
    prctl(PR_SET_NAME, "kworker/u8:2", 0, 0, 0);
    close(open(file, O_CREAT | O_EXCL | O_WRONLY, 0644));
    _exit(0);
}

static void proc_spoof(void)        /* ATT&CK T1036.011: overwrite argv and comm after exec */
{
    char *f = P("spoof-%d.txt", getpid());
    char *a[] = { (char *)SELF, (char *)W, "spoof_child", f, NULL };
    pid_t kid = run(a);
    char cmd[9300];
    snprintf(cmd, sizeof cmd, "%s %s spoof_child %s", SELF, W, f);
    ex("expect", "FileCreated", kid); ms("FolderPath", f); ms("InitiatingProcessFileName", "ye-acts"); ms("InitiatingProcessCommandLine", cmd);
    end_n(1, "the process renamed itself kworker; the event keeps the identity captured at exec");
}

/* proc_pidns: a process that is pid 1 in a new PID namespace creates a file. The event has to
 * carry its process id on the host. */
static void proc_pidns(void)
{
    if (unshare(CLONE_NEWPID)) { skip("FileCreated", "cannot create a PID namespace"); return; }
    pid_t kid = fork();
    if (!kid) { char *p = P("ns-%d.txt", getppid()); touch(p, 0644); _exit(getpid() == 1 ? 0 : 5); }
    int st; waitpid(kid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) die("pidns child");
    ex("expect", "FileCreated", kid); ms("FileName:prefix", "ns-"); end_n(1, "pid 1 inside the namespace: the host pid is reported");
}

/* ---- network --------------------------------------------------------------------------- */

/* listen_on opens a listening TCP socket on the loopback address of the family, on a port the
 * kernel picks, and returns it with its address. port_of, after it, reads the port from such
 * an address. */
static int listen_on(int fam, struct sockaddr_storage *ss, socklen_t *len)
{
    int s = socket(fam, SOCK_STREAM, 0), one = 1;
    if (s < 0) return -1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    memset(ss, 0, sizeof *ss);
    if (fam == AF_INET) {
        struct sockaddr_in *a = (void *)ss;
        a->sin_family = AF_INET; a->sin_addr.s_addr = htonl(INADDR_LOOPBACK); *len = sizeof *a;
    } else {
        struct sockaddr_in6 *a = (void *)ss;
        a->sin6_family = AF_INET6; a->sin6_addr = in6addr_loopback; *len = sizeof *a;
    }
    if (bind(s, (void *)ss, *len) || listen(s, 8) || getsockname(s, (void *)ss, len)) { close(s); return -1; }
    return s;
}
static int port_of(struct sockaddr_storage *ss)
{
    return ntohs(ss->ss_family == AF_INET ? ((struct sockaddr_in *)ss)->sin_port : ((struct sockaddr_in6 *)ss)->sin6_port);
}

/* net_pair is one connection over loopback: this process listens and accepts, a child
 * connects. Expected are the listener, the child's ConnectionSuccess with all four address
 * columns, and this process's InboundConnectionAccepted. nonblock makes the connect finish
 * outside the caller's context. mapped connects an IPv6 socket to an IPv4-mapped address. */
static void net_pair(int fam, const char *ip, int nonblock, int mapped)
{
    struct sockaddr_storage srv, cli;
    socklen_t sl, cl = sizeof cli;
    pid_t me = getpid();
    int pfd[2], ls = listen_on(fam, &srv, &sl);

    if (ls < 0) { skip("ConnectionSuccess", fam == AF_INET6 ? "no IPv6 loopback" : "cannot listen"); return; }
    ex("expect", "ListeningConnectionCreated", me); ms("LocalIP", ip); mi("LocalPort", port_of(&srv)); ms("Protocol", "Tcp"); end();
    if (pipe(pfd)) die("pipe");
    pid_t kid = fork();
    if (!kid) {
        int c;
        struct sockaddr_storage dst = srv;
        socklen_t dl = sl;
        if (mapped) {                                 /* IPv6 socket, IPv4-mapped destination */
            struct sockaddr_in6 *a = (void *)&dst;
            memset(a, 0, sizeof *a);
            a->sin6_family = AF_INET6; a->sin6_port = htons((unsigned short)port_of(&srv));
            inet_pton(AF_INET6, "::ffff:127.0.0.1", &a->sin6_addr);
            dl = sizeof *a;
            c = socket(AF_INET6, SOCK_STREAM, 0);
        } else {
            c = socket(fam, SOCK_STREAM | (nonblock ? SOCK_NONBLOCK : 0), 0);
        }
        int r = connect(c, (void *)&dst, dl);
        if (r && errno == EINPROGRESS) { struct pollfd p = { c, POLLOUT, 0 }; poll(&p, 1, 3000); r = 0; }
        struct sockaddr_storage me_ss; socklen_t ml = sizeof me_ss; int lp = 0;
        if (!r && !getsockname(c, (void *)&me_ss, &ml)) lp = port_of(&me_ss);
        if (write(pfd[1], &lp, sizeof lp) != sizeof lp) _exit(2);
        usleep(100000);
        _exit(r ? 1 : 0);
    }
    int a = accept4(ls, (void *)&cli, &cl, SOCK_CLOEXEC), lport = 0;
    if (read(pfd[0], &lport, sizeof lport) != sizeof lport || a < 0 || !lport) die("connect/accept");
    waitpid(kid, NULL, 0);
    ex("expect", "ConnectionSuccess", kid); ms("RemoteIP", ip); mi("RemotePort", port_of(&srv)); ms("LocalIP", ip); mi("LocalPort", lport); ms("Protocol", "Tcp");
    ms("InitiatingProcessFileName", "ye-acts");
    end_n(1, nonblock ? "non-blocking connect: completed in softirq, still attributed to the caller" : mapped ? "IPv4-mapped IPv6 reported as IPv4" : NULL);
    ex("expect", "InboundConnectionAccepted", me); ms("RemoteIP", ip); mi("RemotePort", lport); ms("LocalIP", ip); mi("LocalPort", port_of(&srv)); end();
    close(a); close(ls); close(pfd[0]); close(pfd[1]);
}

/* net_tcp: IPv4 blocking, IPv4 non-blocking, IPv6. net_mapped, after it: a dual-stack listener
 * and a connect to the IPv4-mapped form of the loopback address, which has to be reported as
 * IPv4. */
static void net_tcp(void)
{
    net_pair(AF_INET, "127.0.0.1", 0, 0);
    net_pair(AF_INET, "127.0.0.1", 1, 0);
    net_pair(AF_INET6, "::1", 0, 0);
}
static void net_mapped(void)
{
    /* the listener must be dual-stack for a mapped connect: listen on :: */
    struct sockaddr_in6 a = { .sin6_family = AF_INET6, .sin6_addr = in6addr_any };
    socklen_t al = sizeof a;
    int ls = socket(AF_INET6, SOCK_STREAM, 0), zero = 0;
    pid_t me = getpid();
    if (ls < 0 || setsockopt(ls, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero) || bind(ls, (void *)&a, al) || listen(ls, 4) || getsockname(ls, (void *)&a, &al)) {
        skip("ConnectionSuccess", "no dual-stack listener"); return;
    }
    int port = ntohs(a.sin6_port);
    ex("expect", "ListeningConnectionCreated", me); ms("LocalIP", "::"); mi("LocalPort", port); end();
    struct sockaddr_in6 d = { .sin6_family = AF_INET6, .sin6_port = htons((unsigned short)port) };
    inet_pton(AF_INET6, "::ffff:127.0.0.1", &d.sin6_addr);
    int c = socket(AF_INET6, SOCK_STREAM, 0);
    if (connect(c, (void *)&d, sizeof d)) die("mapped connect");
    ex("expect", "ConnectionSuccess", me); ms("RemoteIP", "127.0.0.1"); mi("RemotePort", port); end_n(1, "IPv4-mapped IPv6 destination reported as IPv4");
    close(c); close(ls);
}

/* net_fail: a connect to a port nobody listens on gives ConnectionFailed with the reason, and
 * no ConnectionSuccess. A connect on a unix socket is out of
 * scope and must not disturb anything. */
static void net_fail(void)
{
    struct sockaddr_storage ss; socklen_t sl;
    pid_t me = getpid();
    int ls = listen_on(AF_INET, &ss, &sl), port;
    if (ls < 0) die("listen");
    port = port_of(&ss);
    ex("expect", "ListeningConnectionCreated", me); mi("LocalPort", port); end();
    close(ls);                                        /* nobody listens there now */
    int c = socket(AF_INET, SOCK_STREAM, 0);
    if (!connect(c, (void *)&ss, sl)) die("refusal expected");
    ex("expect", "ConnectionFailed", me); ms("RemoteIP", "127.0.0.1"); mi("RemotePort", port); af(); ms("Error", "ECONNREFUSED"); end();
    ex("forbid", "ConnectionSuccess", me); mi("RemotePort", port); end_n(0, "the connection was refused");
    close(c);

    int x = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un un = { .sun_family = AF_UNIX };
    snprintf(un.sun_path, sizeof un.sun_path, "%s/no-such-socket", W);
    connect(x, (void *)&un, sizeof un);
    close(x);
}

static void net_selfconnect(void)   /* simultaneous open: SYN_SENT -> SYN_RECV -> ESTABLISHED */
{
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    socklen_t al = sizeof a;
    pid_t me = getpid();
    int s = socket(AF_INET, SOCK_STREAM, 0);

    if (s < 0 || bind(s, (void *)&a, sizeof a) || getsockname(s, (void *)&a, &al)) die("bind");
    if (connect(s, (void *)&a, sizeof a)) { skip("ConnectionSuccess", "self-connect refused"); close(s); return; }
    ex("expect", "ConnectionSuccess", me); ms("RemoteIP", "127.0.0.1"); mi("RemotePort", ntohs(a.sin_port)); mi("LocalPort", ntohs(a.sin_port));
    end_n(1, "a socket connected to its own port: a simultaneous open, which never passes SYN_SENT -> ESTABLISHED directly");
    close(s);
}

/* net_uring: a connect issued through io_uring is still seen, because the network module
 * hooks the change of TCP state and not the system call. */
static void net_uring(void)
{
#ifndef NO_URING
    struct sockaddr_storage ss; socklen_t sl;
    struct io_uring ring;
    struct io_uring_cqe *cqe;
    pid_t me = getpid();
    int ls = listen_on(AF_INET, &ss, &sl);
    if (ls < 0 || io_uring_queue_init(4, &ring, 0)) { skip("ConnectionSuccess", "io_uring not available"); return; }
    ex("expect", "ListeningConnectionCreated", me); mi("LocalPort", port_of(&ss)); end();
    int c = socket(AF_INET, SOCK_STREAM, 0);
    io_uring_prep_connect(io_uring_get_sqe(&ring), c, (void *)&ss, sl);
    io_uring_submit_and_wait(&ring, 1);
    io_uring_wait_cqe(&ring, &cqe);
    int res = cqe->res;
    io_uring_cqe_seen(&ring, cqe);
    if (res) { skip("ConnectionSuccess", "io_uring connect refused"); return; }
    ex("expect", "ConnectionSuccess", me); ms("RemoteIP", "127.0.0.1"); mi("RemotePort", port_of(&ss));
    end_n(1, "io_uring CONNECT: no connect() syscall, still seen at the TCP layer");
    close(c); close(ls);
    io_uring_queue_exit(&ring);
#else
    skip("ConnectionSuccess", "built without liburing");
#endif
}

/* ---- kernel ---------------------------------------------------------------------------- */

/* kern_memfd: memfd_create gives MemfdCreated with the name the kernel gives the object. */
static void kern_memfd(void)
{
    char name[64];
    snprintf(name, sizeof name, "yetest-%d", getpid());
    int fd = memfd_create(name, MFD_CLOEXEC);
    if (fd < 0) { skip("MemfdCreated", "memfd_create refused"); return; }
    char want[80];
    snprintf(want, sizeof want, "memfd:%s", name);
    ex("expect", "MemfdCreated", getpid()); ms("FileName", want); end();
    close(fd);
}

/* kern_ptrace: a tracer that seizes a child, a failed attach to a process that does not exist,
 * and a child that asks to be traced. Tracer and target have to be the right way round in each. */
static void kern_ptrace(void)
{
    pid_t me = getpid(), kid = fork();
    if (!kid) { pause(); _exit(0); }
    if (ptrace(PTRACE_SEIZE, kid, 0, 0)) { skip("ProcessTraced", "ptrace refused (Yama?)"); kill(kid, SIGKILL); return; }
    ex("expect", "ProcessTraced", me); af(); ms("Request", "PTRACE_SEIZE"); mi("TargetPid", kid); ms("TargetFileName", "ye-acts"); mi("TracerPid", me); end();
    kill(kid, SIGKILL);
    waitpid(kid, NULL, 0);
    if (!ptrace(PTRACE_ATTACH, 0x3ffffff0, 0, 0)) die("ESRCH expected");
    ex("expect", "ProcessTraced", me); end_n(1, "the failed attach to a missing pid adds nothing");

    kid = fork();
    if (!kid) { ptrace(PTRACE_TRACEME, 0, 0, 0); _exit(0); }
    waitpid(kid, NULL, 0);
    ex("expect", "ProcessTraced", kid); af(); ms("Request", "PTRACE_TRACEME"); mi("TargetPid", kid); mi("TracerPid", me);
    end_n(1, "TRACEME: the caller is the one being traced, its parent the tracer");
}

static void kern_ptrace_ns(void)    /* the pid passed to ptrace is a number in the caller's pid namespace */
{
    int go[2], st;
    if (unshare(CLONE_NEWPID)) { skip("ProcessTraced", "cannot create a PID namespace"); return; }
    if (pipe(go)) die("pipe");
    pid_t init = fork();                             /* pid 1 inside the namespace: just keeps it alive */
    if (!init) { pause(); _exit(0); }
    pid_t tracer = fork();                           /* pid 2 */
    if (!tracer) {
        char c;
        if (read(go[0], &c, 1) != 1) _exit(2);
        _exit(ptrace(PTRACE_SEIZE, 3, 0, 0) ? 3 : 0); /* "3" is the sibling, as seen from in here */
    }
    pid_t target = fork();                           /* pid 3 */
    if (!target) { pause(); _exit(0); }
    if (write(go[1], "x", 1) != 1) die("go");
    waitpid(tracer, &st, 0);
    kill(target, SIGKILL);
    waitpid(target, NULL, 0);
    kill(init, SIGKILL);
    waitpid(init, NULL, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) { skip("ProcessTraced", "ptrace inside the namespace refused"); return; }
    ex("expect", "ProcessTraced", tracer); af(); ms("Request", "PTRACE_SEIZE"); mi("TargetPid", target); ms("TargetFileName", "ye-acts"); mi("TracerPid", tracer);
    end_n(1, "the caller passed pid 3; the event carries the host pid of the process that was attached");
    ex("forbid", "ProcessTraced", tracer); af(); mi("TargetPid", 3); end_n(0, "never the namespace-local number");
}

/* load_prog asks the kernel to load a socket filter of n instructions that returns 0. With n
 * equal to 2 the program is valid, with 0 it is rejected. */
static long load_prog(unsigned n)
{
    struct bpf_insn insns[] = { { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = 0, .imm = 0 }, { .code = BPF_JMP | BPF_EXIT } };
    union bpf_attr a;
    memset(&a, 0, sizeof a);
    a.prog_type = BPF_PROG_TYPE_SOCKET_FILTER;
    a.insns = (unsigned long)insns;
    a.insn_cnt = n;
    a.license = (unsigned long)"GPL";
    strcpy(a.prog_name, "yetest");
    return syscall(SYS_bpf, BPF_PROG_LOAD, &a, sizeof a);
}

/* kern_bpf: a program that was loaded gives BpfProgramLoaded with its name and type. A load
 * the kernel rejects gives none. */
static void kern_bpf(void)
{
    long fd = load_prog(2);
    if (fd < 0) { skip("BpfProgramLoaded", "BPF_PROG_LOAD refused"); return; }
    ex("expect", "BpfProgramLoaded", getpid()); af(); ms("ProgName", "yetest"); ms("ProgType", "socket_filter"); end();
    if (load_prog(0) >= 0) die("rejection expected");
    ex("expect", "BpfProgramLoaded", getpid()); end_n(1, "the rejected load adds nothing");
    close((int)fd);
}

/* kern_kmod: loading a kernel module is not something a test should do to a host unasked. The
 * act only says how to check it by hand. */
static void kern_kmod(void)
{
    if (access("/proc/modules", F_OK)) { skip("KernelModuleLoaded", "this kernel has no loadable-module support"); return; }
    skip("KernelModuleLoaded", "not exercised automatically; on a lab VM run: modprobe dummy && rmmod dummy, then look for ModuleName dummy");
}

/* ---- identity: who is behind a pid ------------------------------------------------------ */

/* A second image for the identity acts: leaves one file and one exit code. */
static void id_child(const char *tag, const char *code)
{
    char name[96];
    snprintf(name, sizeof name, "id-%s.txt", tag);
    if (chdir(W)) _exit(8);
    int fd = open(name, O_CREAT | O_EXCL | O_WRONLY, 0644);
    if (fd < 0) _exit(8);
    close(fd);
    _exit(atoi(code));
}

/* run_id_child starts this binary again as the id_child image and returns its process id
 * without waiting for it. */
static pid_t run_id_child(const char *tag, const char *code)
{
    pid_t k = fork();
    if (!k) { execl(SELF, "ye-acts", W, "id_child", tag, code, (char *)NULL); _exit(9); }
    return k;
}

static void proc_pidreuse(void)     /* the same pid twice in a row: each holder keeps its own identity */
{
    pid_t a = 0, b = -1;
    char t1[32], t2[32], cl1[80], cl2[80];

    for (int round = 0; round < 20 && a != b; round++) {
        snprintf(t1, sizeof t1, "first%d", round);
        snprintf(t2, sizeof t2, "second%d", round);
        a = run_id_child(t1, "11");
        waitpid(a, NULL, 0);
        int fd = open("/proc/sys/kernel/ns_last_pid", O_WRONLY);    /* the next fork gets a again */
        if (fd < 0 || dprintf(fd, "%d", a - 1) < 0) {
            if (fd >= 0) close(fd);
            skip("ProcessCreated", "cannot set ns_last_pid (needs CAP_SYS_ADMIN and CONFIG_CHECKPOINT_RESTORE)");
            return;
        }
        close(fd);
        b = run_id_child(t2, "12");
        waitpid(b, NULL, 0);
    }
    if (a != b) { skip("ProcessCreated", "could not get the same pid twice: a busy host took it"); return; }
    snprintf(cl1, sizeof cl1, " id_child %s 11", t1);
    snprintf(cl2, sizeof cl2, " id_child %s 12", t2);
    ex("expect", "ProcessCreated", a); ms("ProcessCommandLine:suffix", cl1); end_n(1, "first holder of the pid");
    ex("expect", "ProcessCreated", a); ms("ProcessCommandLine:suffix", cl2); end_n(1, "second holder of the same pid");
    ex("expect", "FileCreated", a); ms("FolderPath", P("id-%s.txt", t1)); ms("InitiatingProcessCommandLine:suffix", cl1);
    end_n(1, "the first holder's file carries the first holder's command line");
    ex("expect", "FileCreated", a); ms("FolderPath", P("id-%s.txt", t2)); ms("InitiatingProcessCommandLine:suffix", cl2);
    end_n(1, "the second holder's file is not attributed to the first");
    ex("expect", "ProcessExited", a); af(); mi("ExitCode", 11); end_n(1, "the first holder's exit");
    ex("expect", "ProcessExited", a); af(); mi("ExitCode", 12); end_n(1, "the second holder's exit, a separate event");
}

/* exec_from_thread is run by a second thread, which then replaces the whole process. */
static void *exec_from_thread(void *arg)
{
    (void)arg;
    execl(SELF, "ye-acts", W, "id_child", "thread", "13", (char *)NULL);
    _exit(9);
}

static void proc_thread_exec(void)  /* exec called by a thread that is not the leader */
{
    int st;
    pid_t kid = fork();
    if (!kid) { pthread_t t; pthread_create(&t, NULL, exec_from_thread, NULL); for (;;) pause(); }
    waitpid(kid, &st, 0);
    ex("expect", "ProcessCreated", kid); ms("ProcessCommandLine:suffix", " id_child thread 13");
    end_n(1, "exec from a second thread: the new image under the process's pid");
    ex("expect", "FileCreated", kid); ms("FolderPath", P("id-thread.txt")); ms("InitiatingProcessCommandLine:suffix", " id_child thread 13"); end();
    ex("expect", "ProcessExited", kid); end_n(1, "one exit for the process: the old leader dying inside exec is not one");
    ex("expect", "ProcessExited", kid); af(); mi("ExitCode", 13); end();
}

static void proc_setuid_exec(void)  /* an unprivileged user runs a setuid-root program */
{
    static const char *cand[] = { "/usr/bin/passwd", "/usr/bin/su", "/usr/bin/mount", "/usr/bin/chfn", "/usr/bin/newgrp", "/bin/su", NULL };
    static char real[PATH_MAX];
    struct stat sb;
    const char *bin = NULL;
    char mode[8];

    for (int i = 0; cand[i] && !bin; i++)
        if (!stat(cand[i], &sb) && (sb.st_mode & S_ISUID) && sb.st_uid == 0 && realpath(cand[i], real)) bin = real;
    if (!bin) { skip("ProcessCreated", "no setuid-root program found"); return; }
    pid_t kid = fork();
    if (!kid) {
        as_nobody();
        int n = open("/dev/null", O_RDWR);
        dup2(n, 0); dup2(n, 1); dup2(n, 2);
        execl(bin, base(bin), "--help", (char *)NULL);
        _exit(9);
    }
    waitpid(kid, NULL, 0);
    snprintf(mode, sizeof mode, "%04o", (unsigned)(sb.st_mode & 07777));
    ex("expect", "ProcessCreated", kid); ms("FolderPath", bin); mi("AccountUid", 65534); ms("FileMode", mode);
    af(); mi("EffectiveUid", 0); end_n(1, "the caller's real uid, effective uid 0, and the setuid bit in FileMode");
}

/* ---- what version 10 of the kit added ---------------------------------------------------- */

/* file_modify: an existing file opened for writing is one FileModified for each process and file
 * in a window of time, whatever number of opens follows. Creating a file is not modifying it, and
 * neither is reading it. */
static void file_modify(void)
{
    pid_t me = getpid();
    char *a = P("fm-%d-a.conf", me), *b = P("fm-%d-b.conf", me), *c = P("fm-%d-c.conf", me), *d = P("fm-%d-d.conf", me);
    int fd;

    touch(a, 0644); touch(b, 0644); touch(c, 0644); touch(d, 0644);
    for (int i = 0; i < 3; i++) {
        if ((fd = open(a, O_WRONLY | O_APPEND)) < 0 || write(fd, "x\n", 2) != 2) die("append");
        close(fd);
    }
    ex("expect", "FileModified", me); ms("FolderPath", a); ms("FileName", base(a)); end_n(1, "three appends by one process within the window");
    if ((fd = open(b, O_RDWR | O_TRUNC)) < 0) die("truncate");
    close(fd);
    ex("expect", "FileModified", me); ms("FolderPath", b); af(); mb("Truncated", 1); end();
    if ((fd = creat(c, 0600)) < 0) die("creat");
    close(fd);
    ex("expect", "FileModified", me); ms("FolderPath", c); end_n(1, "creat of a file that exists");
    if ((fd = open(d, O_RDONLY)) < 0) die("open");
    close(fd);
    ex("forbid", "FileModified", me); ms("FolderPath", d); end_n(0, "created and then only read");
    pid_t kid = fork();
    if (!kid) { as_nobody(); _exit(open(a, O_WRONLY) >= 0); }
    int st;
    waitpid(kid, &st, 0);
    if (st) die("EACCES expected");
    ex("forbid", "FileModified", kid); end_n(0, "the open failed");
}

/* file_control: the files the kernel is told things through are reported from a list. Opened for
 * writing is enough for the event, so nothing is written to them here. */
static void file_control(void)
{
    pid_t me = getpid();
    char mem[64];
    int fd = open("/proc/sys/kernel/randomize_va_space", O_WRONLY);
    if (fd < 0) skip("FileModified", "/proc/sys is read-only here");
    else {
        close(fd);
        ex("expect", "FileModified", me); ms("FolderPath", "/proc/sys/kernel/randomize_va_space"); af(); mb("KernelControl", 1); end();
    }
    if ((fd = open("/proc/self/mem", O_RDWR)) >= 0) {
        close(fd);
        snprintf(mem, sizeof mem, "/proc/%d/mem", me);
        ex("expect", "FileModified", me); ms("FolderPath", mem); end_n(1, "the way into a process's memory without ptrace");
    }
    if ((fd = open("/proc/self/oom_score_adj", O_RDWR)) >= 0) {
        close(fd);
        ex("forbid", "FileModified", me); ms("FileName", "oom_score_adj"); end_n(0, "a control that is not on the list");
    }
}

static void file_chown(void)
{
    pid_t me = getpid();
    char *a = P("fo-%d-a", me), *b = P("fo-%d-b", me), *c = P("fo-%d-c", me), *l = P("fo-%d-l", me);
    int fd;

    touch(a, 0644); touch(b, 0644); touch(c, 0644);
    if (chown(a, 65534, 65534) || (fd = open(b, O_RDONLY)) < 0 || fchown(fd, 65534, -1) || symlink(c, l) || lchown(l, 65534, 65534)) die("chown");
    close(fd);
    ex("expect", "FileOwnerChanged", me); ms("FolderPath", a); af(); mi("NewOwnerUid", 65534); mi("NewOwnerGid", 65534); end();
    ex("expect", "FileOwnerChanged", me); ms("FolderPath", b); af(); mi("NewOwnerUid", 65534); mnull("NewOwnerGid"); end_n(1, "fchown, the group left as it is");
    ex("expect", "FileOwnerChanged", me); ms("FolderPath", l); end_n(1, "lchown: the link and not the file behind it");
    pid_t kid = fork();
    if (!kid) { as_nobody(); _exit(chown(c, 65534, 65534) == 0); }
    waitpid(kid, NULL, 0);
    ex("forbid", "FileOwnerChanged", kid); end_n(0, "EPERM");
}

/* file_caps: a capability on a file is a setuid bit by another name (ATT&CK T1548.001). The
 * value is what setcap writes for cap_net_raw+ep. */
static void file_caps(void)
{
    pid_t me = getpid();
    char *a = P("fx-%d-a", me), *b = P("fx-%d-b", me);
    struct { unsigned int magic, permitted, inheritable, permitted2, inheritable2; } v = { 0x02000001, 1u << 13, 0, 0, 0 };
    int fd;

    touch(a, 0755); touch(b, 0755);
    if (setxattr(a, "security.capability", &v, sizeof v, 0)) { skip("FileCapabilitiesChanged", "no file capabilities on this filesystem"); return; }
    ex("expect", "FileCapabilitiesChanged", me); ms("FolderPath", a); af(); ms("Permitted", "cap_net_raw"); mb("Effective", 1); end();
    if ((fd = open(b, O_RDONLY)) < 0 || fsetxattr(fd, "security.capability", &v, sizeof v, 0)) die("fsetxattr");
    close(fd);
    ex("expect", "FileCapabilitiesChanged", me); ms("FolderPath", b); end_n(1, "fsetxattr");
    setxattr(b, "trusted.yetest", "x", 1, 0);
    /* setxattrat (Linux 6.13): the same with a directory and a structure of arguments */
    char *c = P("fx-%d-c", me);
    struct { unsigned long long value; unsigned int size, flags; } at = { (unsigned long)&v, sizeof v, 0 };
    touch(c, 0755);
    if (!syscall(463, AT_FDCWD, c, 0, "security.capability", &at, sizeof at)) {
        ex("expect", "FileCapabilitiesChanged", me); ms("FolderPath", c); af(); ms("Permitted", "cap_net_raw"); end_n(1, "setxattrat");
    }
    ex("forbid", "FileCapabilitiesChanged", me); mnull("FolderPath"); end_n(0, "another attribute");
}

/* file_sensitive: reading a file with secrets in it. The names are looked at in the kernel and the
 * whole path in the daemon, so a file that only shares the name is not reported. */
static void file_sensitive(void)
{
    pid_t me = getpid();
    char *dir = P("fs-%d", me), *ssh = P("fs-%d/.ssh", me), *etc = P("fs-%d/etc", me), *key = P("fs-%d/.ssh/id_ed25519", me),
         *pub = P("fs-%d/.ssh/id_ed25519.pub", me), *shadow = P("fs-%d/etc/shadow", me), *name = P("fs-%d/shadow", me), *cloud = P("fs-%d/gcloud", me),
         *adc = P("fs-%d/gcloud/application_default_credentials.json", me), *all[] = { key, pub, shadow, name, adc };
    char buf[8];

    if (mkdir(dir, 0755) || mkdir(ssh, 0700) || mkdir(etc, 0755) || mkdir(cloud, 0755)) die("mkdir");
    for (int i = 0; i < 5; i++) touch(all[i], 0600);
    for (int n = 0; n < 2; n++)
        for (int i = 0; i < 5; i++) {
            int fd = open(all[i], O_RDONLY);
            if (fd < 0 || read(fd, buf, sizeof buf) < 0) die("read");
            close(fd);
        }
    ex("expect", "SensitiveFileRead", me); ms("FolderPath", key); ms("FileName", "id_ed25519"); end_n(1, "read twice within the window");
    ex("expect", "SensitiveFileRead", me); ms("FolderPath", shadow); end_n(1, "the shadow file of a container or a chroot");
    ex("expect", "SensitiveFileRead", me); ms("FolderPath", adc); end_n(1, "a name longer than the kernel's table keeps");
    ex("forbid", "SensitiveFileRead", me); ms("FolderPath", pub); end_n(0, "an exception of the list");
    ex("forbid", "SensitiveFileRead", me); ms("FolderPath", name); end_n(0, "the name and not the path");

    /* The environment of another process, which is where many services have their passwords. */
    int pfd[2];
    if (pipe(pfd)) die("pipe");
    pid_t kid = fork();
    if (!kid) { char x; close(pfd[1]); while (read(pfd[0], &x, 1) > 0) { } _exit(0); }
    char env[64], own[64];
    snprintf(env, sizeof env, "/proc/%d/environ", kid);
    snprintf(own, sizeof own, "/proc/%d/environ", me);
    int fd = open(env, O_RDONLY), of = open("/proc/self/environ", O_RDONLY);
    if (fd < 0 || of < 0) die("environ");
    close(fd); close(of); close(pfd[1]); close(pfd[0]);
    waitpid(kid, NULL, 0);
    ex("expect", "SensitiveFileRead", me); ms("FolderPath", env); end();
    ex("forbid", "SensitiveFileRead", me); ms("FolderPath", own); end_n(0, "its own");
}

/* udp_bound gives a UDP socket on a loopback port. With fixed set the program chooses the port
 * itself, the way a server does, another one for each value of fixed; otherwise the kernel does, as for a client that binds. */
static int udp_bound(int fam, int fixed, int *port)
{
    struct sockaddr_storage ss; socklen_t sl = sizeof ss;
    for (int try = 0; try < 20; try++) {
        int s = socket(fam, SOCK_DGRAM, 0);
        memset(&ss, 0, sizeof ss);
        ss.ss_family = (sa_family_t)fam;
        unsigned short want = fixed ? (unsigned short)(20000 + (getpid() * 7 + fixed * 53 + try * 131) % 9000) : 0;
        if (fam == AF_INET) { ((struct sockaddr_in *)&ss)->sin_addr.s_addr = htonl(INADDR_LOOPBACK); ((struct sockaddr_in *)&ss)->sin_port = htons(want); }
        else { ((struct sockaddr_in6 *)&ss)->sin6_addr = in6addr_loopback; ((struct sockaddr_in6 *)&ss)->sin6_port = htons(want); }
        if (s < 0) return -1;
        sl = fam == AF_INET ? sizeof(struct sockaddr_in) : sizeof(struct sockaddr_in6);
        if (!bind(s, (void *)&ss, sl) && !getsockname(s, (void *)&ss, &sl)) { *port = port_of(&ss); return s; }
        close(s);
    }
    return -1;
}

/* net_udp: a flow is reported once for each process and remote end in a window. Of the peers a
 * server answers a sample is, with a mark (FromBoundPort). */
static void net_udp(void)
{
    pid_t me = getpid();
    static const int fams[] = { AF_INET, AF_INET6 };
    for (int f = 0; f < 2; f++) {
        const char *ip = fams[f] == AF_INET ? "127.0.0.1" : "::1";
        int port, s = udp_bound(fams[f], 1 + f, &port), cp, any;     /* a port of its own for each family: the sample of peers is one for each port */
        char b[8];
        if (s < 0) { skip("ConnectionSuccess", "no UDP on this address family"); continue; }
        ex("expect", "ListeningConnectionCreated", me); ms("LocalIP", ip); mi("LocalPort", port); ms("Protocol", "Udp"); end();
        any = udp_bound(fams[f], 0, &cp);
        ex("forbid", "ListeningConnectionCreated", me); mi("LocalPort", cp); end_n(0, "the kernel chose the port: a client");
        struct sockaddr_storage to = { 0 }, from; socklen_t tl = sizeof to, fl = sizeof from;
        getsockname(s, (void *)&to, &tl);
        for (int i = 0; i < 3; i++) if (sendto(any, "hi", 2, 0, (void *)&to, tl) != 2) die("sendto");
        ex("expect", "ConnectionSuccess", me); ms("RemoteIP", ip); mi("RemotePort", port); ms("Protocol", "Udp"); end_n(1, "three datagrams, one flow");
        if (recvfrom(s, b, sizeof b, 0, (void *)&from, &fl) != 2 || sendto(s, "yo", 2, 0, (void *)&from, fl) != 2) die("answer");
        /* A server answers from the port it chose, to a higher one. Any program can look like that, so
         * a sample of the peers is reported, and marked. */
        /* With the address: the client's port of the other half, which is for the other kind of address, can be the same. */
        ex("expect", "ConnectionSuccess", me); ms("RemoteIP", ip); mi("RemotePort", cp); ms("Protocol", "Udp"); af(); mb("FromBoundPort", 1); end_n(1, "the server's answer");
        pid_t kid = fork();
        if (!kid) {     /* a connected socket: the address is not an argument of the send */
            int c = socket(fams[f], SOCK_DGRAM, 0);
            _exit(connect(c, (void *)&to, tl) || write(c, "x", 1) != 1);
        }
        waitpid(kid, NULL, 0);
        ex("expect", "ConnectionSuccess", kid); ms("RemoteIP", ip); mi("RemotePort", port); ms("Protocol", "Udp"); end_n(1, "write on a connected UDP socket");
        close(s); close(any);
    }
}

/* dns_ask makes a query for name with the given type. */
static int dns_ask(unsigned char *b, const char *name, int type)
{
    static const unsigned char head[12] = { 0x12, 0x34, 1, 0, 0, 1 };
    int n = 12;
    memcpy(b, head, 12);
    while (*name) {
        const char *dot = strchrnul(name, '.');
        b[n++] = (unsigned char)(dot - name);
        memcpy(b + n, name, (size_t)(dot - name));
        n += (int)(dot - name);
        name = *dot ? dot + 1 : dot;
    }
    b[n++] = 0; b[n++] = 0; b[n++] = (unsigned char)type; b[n++] = 0; b[n++] = 1;
    return n;
}

/* net_dns: a query to port 53 is a DnsQuery with the name, however it is sent. Nobody listens on
 * the loopback address used here, and nobody has to. */
static void net_dns(void)
{
    pid_t me = getpid();
    unsigned char q[300];
    char name[64];
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(53), .sin_addr.s_addr = htonl(0x7f0000f3) };     /* 127.0.0.243 */
    int s = socket(AF_INET, SOCK_DGRAM, 0), c = socket(AF_INET, SOCK_DGRAM, 0), n;

    snprintf(name, sizeof name, "a%d.Lab.Example", me);
    n = dns_ask(q, name, 1);
    if (sendto(s, q, (size_t)n, 0, (void *)&to, sizeof to) != n) { skip("DnsQuery", "cannot send to loopback"); return; }
    snprintf(name, sizeof name, "a%d.lab.example", me);
    ex("expect", "DnsQuery", me); ms("RemoteUrl", name); ms("RemoteIP", "127.0.0.243"); mi("RemotePort", 53); af(); ms("QueryType", "A"); end_n(1, "sendto; the name in lower case");
    snprintf(name, sizeof name, "b%d.lab.example", me);
    n = dns_ask(q, name, 16);
    struct iovec io = { q, (size_t)n };
    struct msghdr mh = { .msg_name = &to, .msg_namelen = sizeof to, .msg_iov = &io, .msg_iovlen = 1 };
    if (sendmsg(s, &mh, 0) != n) die("sendmsg");
    ex("expect", "DnsQuery", me); ms("RemoteUrl", name); af(); ms("QueryType", "TXT"); end_n(1, "sendmsg");
    /* glibc sends the two queries for A and AAAA with one call */
    unsigned char q2[300];
    char other[64];
    snprintf(name, sizeof name, "c%d.lab.example", me);
    snprintf(other, sizeof other, "d%d.lab.example", me);
    struct iovec i1 = { q, (size_t)dns_ask(q, name, 1) }, i2 = { q2, (size_t)dns_ask(q2, other, 28) };
    struct mmsghdr mm[2] = { { .msg_hdr = { .msg_iov = &i1, .msg_iovlen = 1 } }, { .msg_hdr = { .msg_iov = &i2, .msg_iovlen = 1 } } };
    if (connect(c, (void *)&to, sizeof to)) die("connect");
    if (sendmmsg(c, mm, 2, 0) < 1) die("sendmmsg");
    ex("expect", "DnsQuery", me); ms("RemoteUrl", name); end_n(1, "sendmmsg on a connected socket, as glibc does it");
    /* The first message may already have come back as "port unreachable", which ends the second. */
    ex("bonus", "DnsQuery", me); ms("RemoteUrl", other); end_n(1, "the second message of the same call");
    /* A query whose name is no name: a pointer to itself. Something was sent to a name server, and
     * a way to hide it would be one worth knowing. */
    n = dns_ask(q, "e.lab.example", 1);
    q[12] = 0xc0; q[13] = 12;
    sendto(s, q, (size_t)n, 0, (void *)&to, sizeof to);
    ex("expect", "DnsQuery", me); ms("RemoteIP", "127.0.0.243"); af(); mb("MalformedName", 1); end_n(1, "a name that cannot be read");
    sendto(s, "not a query", 11, 0, (void *)&to, sizeof to);
    ex("expect", "ConnectionSuccess", me); ms("RemoteIP", "127.0.0.243"); mi("RemotePort", 53); ms("Protocol", "Udp"); end_n(1, "something else that goes to port 53");
    n = dns_ask(q, "f.lab.example", 1);
    struct iovec crumbs[6] = { { q, 1 }, { q + 1, 1 }, { q + 2, 1 }, { q + 3, 1 }, { q + 4, 1 }, { q + 5, (size_t)n - 5 } };
    mh.msg_iov = crumbs; mh.msg_iovlen = 6;
    if (sendmsg(s, &mh, 0) < 0 && errno != ECONNREFUSED) die("sendmsg");
    ex("expect", "DnsQuery", me); ms("RemoteIP", "127.0.0.243"); af(); mb("NameUnreadable", 1); end_n(1, "a query in crumbs");
    close(s); close(c);
}

static void kern_mount(void)
{
    pid_t me = getpid();
    char *m = P("km-%d", me), *b = P("km-%d-bind", me), *h = P("km-%d-high", me), *none = P("km-%d-none", me);
    if (mkdir(m, 0755) || mkdir(b, 0755) || mkdir(h, 0755)) die("mkdir");
    if (mount("yetest", m, "tmpfs", MS_NOSUID | MS_NODEV, "size=1m")) { skip("FileSystemMounted", "cannot mount"); return; }
    ex("expect", "FileSystemMounted", me); ms("FolderPath", m); af(); ms("MountSource", "yetest"); ms("FileSystemType", "tmpfs"); ms("MountFlags", "nosuid,nodev"); end();
    mount("none", m, NULL, MS_PRIVATE, NULL);
    if (mount(m, b, NULL, MS_BIND, NULL)) die("bind mount");
    ex("expect", "FileSystemMounted", me); ms("FolderPath", b); af(); ms("MountSource", m); ms("MountFlags", "bind"); end();
    /* The kernel ignores the upper half of the flags, so the event must not be led astray by it. */
    if (sizeof(long) == 8 && !syscall(SYS_mount, m, h, NULL, MS_BIND | (unsigned long)0x77 << 32, NULL)) {
        ex("expect", "FileSystemMounted", me); ms("FolderPath", h); af(); ms("MountSource", m); ms("MountFlags", "bind"); end_n(1, "bits the kernel does not look at");
        umount2(h, 0);
    }
    ex("expect", "FileSystemMounted", me); ms("FolderPath", m); end_n(1, "a call that only sets the propagation is not a mount");
    if (!mount("yetest", none, "tmpfs", 0, NULL)) die("ENOENT expected");
    ex("forbid", "FileSystemMounted", me); ms("FolderPath", none); end_n(0, "the mount failed");
    /* The interface mount(8) uses today, from Linux 5.2: fsopen, fsconfig, fsmount, move_mount, and
     * open_tree for a directory that is mounted a second time. */
    char *n = P("km-%d-new", me), *t = P("km-%d-tree", me);
    if (mkdir(n, 0755) || mkdir(t, 0755)) die("mkdir");
    int fs = (int)syscall(430, "tmpfs", 1), mfd = -1, tfd = -1;
    if (fs >= 0 && !syscall(431, fs, 1, "source", "yetest2", 0) && !syscall(431, fs, 6, NULL, NULL, 0)) mfd = (int)syscall(432, fs, 1, 0);
    if (mfd < 0 || syscall(429, mfd, "", AT_FDCWD, n, 4)) skip("FileSystemMounted", "no move_mount on this kernel");
    else {
        ex("expect", "FileSystemMounted", me); ms("FolderPath", n); af(); ms("MountApi", "move_mount"); ms("MountSource", "yetest2"); ms("FileSystemType", "tmpfs"); mnull("MountFlags"); end();
        tfd = (int)syscall(428, AT_FDCWD, n, 1);
        if (tfd < 0 || syscall(429, tfd, "", AT_FDCWD, t, 4)) die("open_tree");
        ex("expect", "FileSystemMounted", me); ms("FolderPath", t); af(); ms("MountApi", "move_mount"); ms("MountSource", "yetest2"); ms("FileSystemType", "tmpfs"); end_n(1, "a second mount of a directory has the source of the first");
        umount2(t, MNT_DETACH); umount2(n, MNT_DETACH);
    }
    close(fs); close(mfd); close(tfd);
    umount2(b, 0); umount2(m, MNT_DETACH);
    ex("expect", "FileSystemUnmounted", me); ms("FolderPath", b); end();
    ex("expect", "FileSystemUnmounted", me); ms("FolderPath", m); af(); mb("Lazy", 1); end();
}

/* kern_ns: a new UTS namespace, a host name in it (the host's own does not change), the way back
 * into the first one, and a chroot. */
static void kern_ns(void)
{
    char *root = P("kn-%d", getpid());
    int st;
    if (mkdir(root, 0755)) die("mkdir");
    pid_t kid = fork();
    if (!kid) {
        int ns = open("/proc/self/ns/uts", O_RDONLY);
        if (unshare(CLONE_NEWUTS)) _exit(7);
        if (sethostname("ye-lab-name", 11) || setns(ns, CLONE_NEWUTS)) _exit(8);
        _exit(chroot(root) ? 9 : 0);
    }
    waitpid(kid, &st, 0);
    if (st) { skip("NamespaceChanged", "unshare is not allowed here"); return; }
    ex("expect", "NamespaceChanged", kid); af(); ms("Operation", "unshare"); ms("Namespaces", "uts"); end();
    ex("expect", "HostnameChanged", kid); af(); ms("NewHostname", "ye-lab-name"); end();
    ex("expect", "NamespaceChanged", kid); af(); ms("Operation", "setns"); ms("Namespaces", "uts"); end();
    ex("expect", "RootDirectoryChanged", kid); ms("FolderPath", root); af(); ms("Operation", "chroot"); end();
}

static void kern_rawsock(void)
{
    pid_t me = getpid();
    int a = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMP), b = socket(AF_PACKET, SOCK_RAW, htons(3)), c = socket(AF_INET, SOCK_DGRAM, 0);
    if (a < 0) skip("RawSocketCreated", "raw sockets are not allowed here");
    else { ex("expect", "RawSocketCreated", me); af(); ms("Family", "AF_INET"); mi("SocketProtocol", 1); end(); }
    if (b < 0) skip("RawSocketCreated", "this kernel has no packet sockets loaded");
    else { ex("expect", "RawSocketCreated", me); af(); ms("Family", "AF_PACKET"); mi("SocketProtocol", 3); end(); }
    ex("forbid", "RawSocketCreated", me); af(); mi("Type", 2); end_n(0, "an ordinary UDP socket");
    close(a); close(b); close(c);
    /* The arguments are int: the kernel does not see the upper half of the registers. */
    if (sizeof(long) == 8 && a >= 0 && (a = (int)syscall(SYS_socket, AF_INET | (unsigned long)5 << 32, SOCK_RAW | (unsigned long)5 << 32, IPPROTO_UDP)) >= 0) {
        ex("expect", "RawSocketCreated", me); af(); ms("Family", "AF_INET"); mi("SocketProtocol", 17); end_n(1, "bits the kernel does not look at");
        close(a);
    }
}

static void kern_uring(void)
{
    char params[256] = { 0 };       /* struct io_uring_params, 120 bytes: all zero asks for the defaults */
    long fd = syscall(425, 4, params);
    if (fd < 0) { skip("IoUringCreated", "io_uring is not available"); return; }
    close((int)fd);
    ex("expect", "IoUringCreated", getpid()); af(); mi("Entries", 4); end();
}

static void kern_vmwrite(void)      /* writing into another process without ptrace */
{
    static volatile int cell;
    int one = 1, pfd[2];
    pid_t me = getpid();
    if (pipe(pfd)) die("pipe");
    pid_t kid = fork();
    if (!kid) { char x; close(pfd[1]); while (read(pfd[0], &x, 1) > 0) { } _exit(cell); }
    struct iovec l = { &one, sizeof one }, r = { (void *)&cell, sizeof one };
    ssize_t n = process_vm_writev(kid, &l, 1, &r, 1, 0);
    close(pfd[1]); close(pfd[0]);
    waitpid(kid, NULL, 0);
    if (n != sizeof one) { skip("ProcessMemoryWritten", "not allowed here"); return; }
    ex("expect", "ProcessMemoryWritten", me); af(); mi("TargetPidArgument", kid); end();
}

/* kern_time sets the clock to the time it has, which is a step of some microseconds. Only on a
 * machine that says it is there for tests. */
static void kern_time(void)
{
    struct timespec ts;
    if (!getenv("YE_ACTS_LAB")) { skip("SystemTimeChanged", "only with YE_ACTS_LAB=1: it sets the clock"); return; }
    clock_gettime(CLOCK_REALTIME, &ts);
    if (clock_settime(CLOCK_REALTIME, &ts)) { skip("SystemTimeChanged", "not allowed here"); return; }
    ex("expect", "SystemTimeChanged", getpid()); af(); ms("Clock", "CLOCK_REALTIME"); end();
}

/* audit_open gives a socket to the kernel's audit system, and in enabled whether it is on: the
 * kernel passes messages of programs on only then. */
static int audit_open(int *enabled)
{
    struct { struct nlmsghdr h; char b[1024]; } m = { .h = { .nlmsg_len = NLMSG_LENGTH(0), .nlmsg_type = AUDIT_GET, .nlmsg_flags = NLM_F_REQUEST, .nlmsg_seq = 1 } };
    struct timeval tv = { 2, 0 };
    int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_AUDIT);
    *enabled = 0;
    if (s < 0) return -1;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    if (send(s, &m, m.h.nlmsg_len, 0) < 0) { close(s); return -1; }
    for (int i = 0; i < 4 && recv(s, &m, sizeof m, 0) > 0; i++)
        if (m.h.nlmsg_type == AUDIT_GET) { *enabled = ((struct audit_status *)NLMSG_DATA(&m.h))->enabled != 0; break; }
    return s;
}

static int audit_say(int s, int type, const char *text)
{
    struct { struct nlmsghdr h; char b[1024]; } m = { .h = { .nlmsg_type = (unsigned short)type, .nlmsg_flags = NLM_F_REQUEST, .nlmsg_seq = 2 } };
    size_t n = strlen(text) + 1;
    memcpy(m.b, text, n);
    m.h.nlmsg_len = (unsigned)NLMSG_LENGTH(n);
    return send(s, &m, m.h.nlmsg_len, 0) < 0;
}

/* Two messages in one packet, one behind the other: the kernel takes both. */
static int audit_say_two(int s, int type1, const char *text1, int type2, const char *text2)
{
    _Alignas(4) char m[2048] = { 0 };
    size_t at = 0;
    for (int i = 0; i < 2; i++) {
        const char *text = i ? text2 : text1;
        size_t n = strlen(text) + 1;
        struct nlmsghdr h = { .nlmsg_len = (unsigned)NLMSG_LENGTH(n), .nlmsg_type = (unsigned short)(i ? type2 : type1), .nlmsg_flags = NLM_F_REQUEST, .nlmsg_seq = 3 };
        memcpy(m + at, &h, sizeof h);
        memcpy(m + at + NLMSG_HDRLEN, text, n);
        at += NLMSG_ALIGN(h.nlmsg_len);
    }
    return send(s, m, at, 0) < 0;
}

/* logon_audit says to the audit system what sshd, sudo and useradd say there. No account is made
 * and nobody logs on: the messages are the test. While auditing is off on the host the kernel drops
 * them, and only a sensor that reads them before that has them ("hooked"). */
static void logon_audit(void)
{
    pid_t me = getpid();
    int on, s = audit_open(&on);
    if (s < 0) { skip("LogonSuccess", "no audit system on this kernel"); return; }
    const char *kind = on ? "expect" : "hooked";
    if (audit_say(s, 1105, "op=PAM:session_open grantors=pam_unix acct=\"root\" exe=\"/usr/sbin/sshd\" hostname=192.0.2.7 addr=192.0.2.7 terminal=ssh res=success")) {
        skip("LogonSuccess", "CAP_AUDIT_WRITE is missing"); close(s); return;
    }
    audit_say(s, 1100, "op=PAM:authentication grantors=? acct=\"admin\" exe=\"/usr/sbin/sshd\" hostname=203.0.113.9 addr=203.0.113.9 terminal=ssh res=failed");
    audit_say_two(s, 1114, "op=add-user acct=\"yelabuser\" exe=\"/usr/sbin/useradd\" hostname=? addr=? terminal=pts/0 res=success",
                  1108, "op=PAM:chauthtok grantors=pam_unix acct=\"yelabuser\" exe=\"/usr/bin/passwd\" hostname=? addr=? terminal=pts/0 res=success");
    ex(kind, "LogonSuccess", me); ms("AccountName", "root"); mi("AccountUid", 0); ms("RemoteIP", "192.0.2.7"); ms("InitiatingProcessFileName", "ye-acts");
    af(); ms("Source", "audit"); ms("ClaimedExe", "/usr/sbin/sshd"); end_n(1, "the message is from this program, whatever it says");
    ex(kind, "LogonFailed", me); ms("AccountName", "admin"); ms("RemoteIP", "203.0.113.9"); af(); ms("FailureReason", "authentication"); end();
    ex(kind, "UserAccountCreated", me); ms("AccountName", "yelabuser"); end();
    ex(kind, "PasswordChangeAttempt", me); ms("AccountName", "yelabuser"); end();
    close(s);
}

/* logon_noright: the same socket takes messages from everybody, and the kernel refuses those of a
 * sender without the right to write them. So must a sensor that reads them earlier. The first
 * process has no rights at all; the second has them when it sends, and had none when it opened the
 * socket, which is how a set-uid program could be used to send what somebody else chose. */
static void logon_noright(void)
{
    static const char *const said[] = {
        "op=PAM:authentication grantors=? acct=\"noright\" exe=\"/usr/sbin/sshd\" hostname=203.0.113.8 addr=203.0.113.8 terminal=ssh res=failed",
        "op=PAM:session_open grantors=pam_unix acct=\"noright\" exe=\"/usr/sbin/sshd\" hostname=203.0.113.8 addr=203.0.113.8 terminal=ssh res=success" };
    for (int later = 0; later < 2; later++) {
        pid_t kid = fork();
        if (!kid) {
            if (later ? seteuid(65534) : setuid(65534)) _exit(77);
            int s = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_AUDIT);
            if (later && seteuid(0)) _exit(77);
            audit_say(s, 1100, said[0]);
            audit_say(s, 1105, said[1]);
            _exit(0);
        }
        int st;
        waitpid(kid, &st, 0);
        if (WIFEXITED(st) && WEXITSTATUS(st) == 77) { skip("LogonFailed", "cannot give up the uid here"); return; }
        ex("forbid", "LogonFailed", kid); end_n(0, later ? "the socket was opened without the right to send" : "sent without the right to");
        ex("forbid", "LogonSuccess", kid); end_n(0, later ? "the socket was opened without the right to send" : "sent without the right to");
    }
}

/* logon_session: a login program gives its child a login uid, and the kernel gives it a session
 * number. The kernel's audit message says that root did it: a logon. Where there is no such message
 * the number is all there is, and no login program of the system is behind it. */
static void logon_session(void)
{
    int st, on, s = audit_open(&on);
    if (s >= 0) close(s);
    pid_t kid = fork();
    if (!kid) {
        int fd = open("/proc/self/loginuid", O_WRONLY);
        if (fd < 0 || write(fd, "65534", 5) != 5) _exit(77);
        close(fd);
        execl("/bin/sleep", "sleep", "1", (char *)NULL);    /* long enough for the fallback, which looks into /proc */
        _exit(9);
    }
    waitpid(kid, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 77) { skip("LogonSuccess", "the login uid cannot be set here (no audit support, or it is immutable)"); return; }
    ex("expect", on ? "LogonSuccess" : "LoginUidSet", kid); mi("AccountUid", 65534); mi("LoginUid", 65534); end_n(1, "a new session number");
}

/* logon_forged: the kernel lets a process without any rights choose its login uid, as long as
 * nobody has set one before, which is so for every service. That is not a logon. */
static void logon_forged(void)
{
    int st;
    pid_t kid = fork();
    if (!kid) {
        /* /proc/self belongs to root again after the change of the uid, until the process may be dumped */
        if (setgid(65534) || setuid(65534) || prctl(PR_SET_DUMPABLE, 1)) _exit(77);
        int fd = open("/proc/self/loginuid", O_WRONLY);
        if (fd < 0 || write(fd, "4711", 4) != 4) _exit(77);
        close(fd);
        /* The directory of the test may not be open to this uid, so a program of the host. It lives long
         * enough for the fallback, which has to look into /proc. */
        execl("/bin/sleep", "sleep", "1", (char *)NULL);
        _exit(0);
    }
    waitpid(kid, &st, 0);
    if (WIFEXITED(st) && WEXITSTATUS(st) == 77) { skip("LoginUidSet", "the login uid cannot be set here (it is set, or immutable, or there is no audit support)"); return; }
    ex("expect", "LoginUidSet", kid); mi("AccountUid", 4711); end_n(1, "a login uid of the process's own making");
    ex("forbid", "LogonSuccess", kid); end_n(0, "nobody logged on");
}

/* ---- what auditd was needed for (wire format 4) ---------------------------------------- */

/* child_of runs f in a process of its own, as nobody when asked to, and returns its number. */
static pid_t child_of(void (*f)(const void *), const void *arg, int nobody)
{
    int st;
    pid_t kid = fork();
    if (!kid) { if (nobody) as_nobody(); f(arg); _exit(0); }
    waitpid(kid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st)) die("a child");
    return kid;
}

/* file_dirs: directories, by name and relative to a descriptor. One that exists already gives none. */
static void file_dirs(void)
{
    pid_t me = getpid();
    char *a = P("dd-%d-a", me), *b = P("dd-%d-b", me);
    int dfd = open(W, O_DIRECTORY | O_RDONLY);

    if (mkdir(a, 0750) || mkdirat(dfd, base(b), 0700)) die("mkdir");
    ex("expect", "DirectoryCreated", me); ms("FolderPath", a); ms("FileName", base(a)); af(); ms("RequestedMode", "0750"); end();
    ex("expect", "DirectoryCreated", me); ms("FolderPath", b); af(); ms("RequestedMode", "0700"); end_n(1, "mkdirat");
    if (!mkdir(a, 0750)) die("EEXIST expected");
    ex("expect", "DirectoryCreated", me); ms("FolderPath", a); end_n(1, "still one: it exists");
    if (rmdir(a) || unlinkat(dfd, base(b), AT_REMOVEDIR)) die("rmdir");
    ex("expect", "DirectoryDeleted", me); ms("FolderPath", a); end();
    ex("expect", "DirectoryDeleted", me); ms("FolderPath", b); end_n(1, "unlinkat with AT_REMOVEDIR");
    ex("forbid", "FileDeleted", me); end_n(0, "they were directories");
    close(dfd);
}

/* file_node: a fifo, and a device node, which is a way to a disk past the rights of its files. */
static void file_node(void)
{
    char *f = P("no-%d-fifo", getpid()), *d = P("no-%d-null", getpid());

    if (mkfifo(f, 0600)) die("mkfifo");
    ex("expect", "FileCreated", getpid()); ms("FolderPath", f); af(); ms("FileType", "fifo"); mnull("Device"); end();
    if (mknod(d, S_IFCHR | 0600, makedev(1, 3))) { skip("FileCreated", "mknod of a device is not allowed here"); return; }
    ex("expect", "FileCreated", getpid()); ms("FolderPath", d); af(); ms("FileType", "character_device"); ms("Device", "1:3"); end();
}

/* file_rawdev: a disk and the memory of the machine, opened by names of our own: the number is what
 * counts, and an ordinary device is none of them. Nothing is read. */
static void file_rawdev(void)
{
    pid_t me = getpid();
    char *m = P("rd-%d-mem", me), *n = P("rd-%d-null", me), *b = P("rd-%d-disk", me), num[32];
    unsigned maj, min;
    glob_t g;
    int fd;

    if (mknod(m, S_IFCHR | 0600, makedev(1, 1)) || mknod(n, S_IFCHR | 0600, makedev(1, 3))) { skip("RawDeviceOpened", "mknod of a device is not allowed here"); return; }
    if ((fd = open(n, O_RDWR)) >= 0) close(fd);
    ex("forbid", "RawDeviceOpened", me); ms("FolderPath", n); end_n(0, "a device like /dev/null");
    if ((fd = open(m, O_RDONLY)) < 0) skip("RawDeviceOpened", "/dev/mem cannot be opened here");
    else { close(fd); ex("expect", "RawDeviceOpened", me); ms("FolderPath", m); af(); ms("Device", "1:1"); ms("FileType", "character_device"); ms("OpenFlags", "O_RDONLY"); end(); }
    /* The ways to a disk or a keyboard whose number is given when the host starts. */
    static const char *const other[] = { "/dev/bsg/*", "/dev/nvme[0-9]", "/dev/hidraw*" };
    for (unsigned k = 0; k < sizeof other / sizeof other[0]; k++) {
        if (glob(other[k], 0, NULL, &g)) continue;
        if ((fd = open(g.gl_pathv[0], O_RDONLY | O_NONBLOCK)) < 0) continue;
        close(fd);
        ex("expect", "RawDeviceOpened", me); ms("FolderPath", g.gl_pathv[0]); af(); ms("FileType", "character_device"); end();
    }
    if (glob("/sys/block/*/dev", 0, NULL, &g)) { skip("RawDeviceOpened", "no disk here"); return; }
    for (size_t i = 0; i < g.gl_pathc; i++) {
        FILE *f = fopen(g.gl_pathv[i], "r");
        int ok = f && fscanf(f, "%u:%u", &maj, &min) == 2;
        if (f) fclose(f);
        if (!ok || mknod(b, S_IFBLK | 0600, makedev(maj, min))) continue;
        if ((fd = open(b, O_RDONLY | O_NONBLOCK)) < 0) { unlink(b); continue; }     /* a drive without a disk in it */
        close(fd);
        if ((fd = open(b, O_RDONLY | O_NONBLOCK)) >= 0) close(fd);
        snprintf(num, sizeof num, "%u:%u", maj, min);
        ex("expect", "RawDeviceOpened", me); ms("FolderPath", b); af(); ms("Device", num); ms("FileType", "block_device"); end_n(1, "opened twice, reported once");
        return;
    }
    skip("RawDeviceOpened", "no disk that can be opened here");
}

/* file_truncate: a file emptied by its path and by a descriptor, which is how logs are wiped. */
static void file_truncate(void)
{
    pid_t me = getpid();
    char *a = P("tr-%d-a", me), *b = P("tr-%d-b", me);
    int fd;

    touch(a, 0644);
    if ((fd = open(b, O_CREAT | O_EXCL | O_RDWR, 0644)) < 0 || write(fd, "abc", 3) != 3 || ftruncate(fd, 1) || truncate(a, 0)) die("truncate");
    close(fd);
    ex("expect", "FileModified", me); ms("FolderPath", a); af(); mb("Truncated", 1); mi("NewSize", 0); end();
    ex("expect", "FileModified", me); ms("FolderPath", b); af(); mb("Truncated", 1); mi("NewSize", 1); end_n(1, "ftruncate");
}

/* file_empty: a file emptied by the way it is opened, also where something harmless went before: a second
 * event about the same file within the window is left out only when it says the same. */
static void file_empty(void)
{
    pid_t me = getpid();
    char *a = P("em-%d-a", me), *b = P("em-%d-b", me), *c = P("em-%d-c", me), *d = P("em-%d-d", me), *n = P("em-%d-n", me);
    struct open_how how = { .flags = O_WRONLY | O_TRUNC };
    int fd;

    touch(a, 0644); touch(b, 0644); touch(c, 0644); touch(d, 0644);
    if ((fd = open(a, O_RDONLY | O_TRUNC)) < 0) die("open");
    close(fd);
    ex("expect", "FileModified", me); ms("FolderPath", a); af(); mb("Truncated", 1); end_n(1, "O_TRUNC with a descriptor that can only read");
    if ((fd = open(b, O_WRONLY | O_APPEND)) < 0 || write(fd, "x", 1) != 1) die("open");
    close(fd);
    if ((fd = open(b, O_WRONLY | O_TRUNC)) < 0) die("open");
    close(fd);
    ex("expect", "FileModified", me); ms("FolderPath", b); af(); mnull("Truncated"); end_n(1, "a line added");
    ex("expect", "FileModified", me); ms("FolderPath", b); af(); mb("Truncated", 1); end_n(1, "and then emptied");
    if ((fd = open(c, O_RDWR)) < 0 || ftruncate(fd, 5) || ftruncate(fd, 0)) die("ftruncate");
    close(fd);
    ex("expect", "FileModified", me); ms("FolderPath", c); af(); mi("NewSize", 5); end_n(1, "ftruncate to some length");
    ex("expect", "FileModified", me); ms("FolderPath", c); af(); mb("Truncated", 1); mi("NewSize", 0); end_n(1, "and to nothing");
    if ((fd = (int)syscall(SYS_openat2, AT_FDCWD, d, &how, sizeof how)) < 0) skip("FileModified", "openat2 not available");
    else { close(fd); ex("expect", "FileModified", me); ms("FolderPath", d); af(); mb("Truncated", 1); end_n(1, "openat2"); }
    /* Together these two make a file and give its descriptor before Linux 5.7, make one and fail up to 6.3, and
     * only fail since. */
    fd = open(n, O_CREAT | O_DIRECTORY | O_WRONLY, 0644);
    if (fd >= 0) { close(fd); expect_created(n, me); }
    else if (!access(n, F_OK)) { ex("gap", "FileCreated", me); ms("FolderPath", n); end_n(1, "a call that failed made the file"); }
}

/* file_times: a file made to look old. A time that stays as it is, is not named. */
static void file_times(void)
{
    pid_t me = getpid();
    char *a = P("ti-%d-a", me), *b = P("ti-%d-b", me);
    struct timespec old[2] = { { 0, UTIME_OMIT }, { 1000000000, 500000000 } };
    int fd;

    touch(a, 0644); touch(b, 0644);
    if (utimensat(AT_FDCWD, a, old, 0) || (fd = open(b, O_RDONLY)) < 0 || futimens(fd, old)) die("utimensat");
    close(fd);
    ex("expect", "FileTimesChanged", me); ms("FolderPath", a); af(); mnull("AccessTime"); ms("ModificationTime", "2001-09-09T01:46:40.500Z"); end();
    ex("expect", "FileTimesChanged", me); ms("FolderPath", b); af(); ms("ModificationTime", "2001-09-09T01:46:40.500Z"); end_n(1, "futimens");
    char *c = P("ti-%d-c", me), *d = P("ti-%d-d", me);
    struct timespec now[2] = { { 0, UTIME_NOW }, { 0, UTIME_NOW } };
    touch(c, 0644); touch(d, 0644);
    if (utimensat(AT_FDCWD, c, now, 0) || utimensat(AT_FDCWD, d, NULL, 0)) die("utimensat");
    ex("expect", "FileTimesChanged", me); ms("FolderPath", c); af(); ms("ModificationTime", "now"); ms("AccessTime", "now"); end_n(1, "what stands in memory may have been something else during the call");
    ex("forbid", "FileTimesChanged", me); ms("FolderPath", d); end_n(0, "what touch does");
}

/* file_attr: extended attributes, and the flags of chattr. */
static void file_attr(void)
{
    pid_t me = getpid();
    char *a = P("at-%d-a", me);
    int fd, fl;

    touch(a, 0644);
    if (setxattr(a, "user.ye", "hello", 5, 0)) skip("FileAttributesChanged", "this file system has no extended attributes for users");
    else {
        if (removexattr(a, "user.ye")) die("removexattr");
        ex("expect", "FileAttributesChanged", me); ms("FolderPath", a); af(); ms("Operation", "set"); ms("Attribute", "user.ye"); ms("Value", "hello"); mi("ValueSize", 5); end();
        ex("expect", "FileAttributesChanged", me); ms("FolderPath", a); af(); ms("Operation", "remove"); ms("Attribute", "user.ye"); end();
    }
    if ((fd = open(a, O_RDONLY)) < 0) die("open");
    if (ioctl(fd, FS_IOC_GETFLAGS, &fl)) { skip("FileAttributesChanged", "this file system has no inode flags"); close(fd); return; }
    fl |= FS_APPEND_FL;
    if (ioctl(fd, FS_IOC_SETFLAGS, &fl)) { skip("FileAttributesChanged", "inode flags cannot be set here"); close(fd); return; }
    ex("expect", "FileAttributesChanged", me); ms("FolderPath", a); af(); ms("Operation", "set_flags"); mb("AppendOnly", 1); mnull("Immutable"); end_n(1, "chattr +a");
    fl &= ~FS_APPEND_FL;
    if (ioctl(fd, FS_IOC_SETFLAGS, &fl)) die("the flags cannot be taken back");
    ex("expect", "FileAttributesChanged", me); ms("FolderPath", a); af(); ms("Operation", "set_flags"); mnull("AppendOnly"); end();
    close(fd);
}

/* file_denied: what an account without rights tried on files. One event for each try, with the name of
 * the call; an error that is no refusal gives none. */
static void denied_files(const void *arg)
{
    const char *f = arg;
    char *none = P("de-none");
    if (open(f, O_RDONLY) >= 0 || open(f, O_WRONLY | O_APPEND) >= 0 || !unlink(f) || !chmod(f, 0777) || !chown(f, 65534, 65534) || !truncate(f, 0) ||
        !rename(f, none) || !mkdir(none, 0700) || open(none, O_RDONLY) >= 0)
        _exit(1);
    execl(f, f, (char *)NULL);
}
static void file_denied(void)
{
    char *d = P("de-%d", getpid()), *f = P("de-%d/f", getpid());
    static const struct { const char *what, *op, *op2; } T[] = { { "read", "open", "openat" }, { "write", "open", "openat" } };

    if (mkdir(d, 0755)) die("mkdir");
    touch(f, 0600);
    pid_t kid = child_of(denied_files, f, 1);
    for (int i = 0; i < 2; i++) {
        ex("expect", "FileAccessDenied", kid); ms("FolderPath", f); af(); ms("RequestedAccess", T[i].what); ms("Error", "EACCES"); ms("PathSource", "syscall_arg"); end();
    }
    static const char *ops[][2] = { { "unlink", "unlinkat" }, { "chmod", "fchmodat" }, { "chown", "fchownat" }, { "truncate", "truncate" }, { "execve", "execve" } };
    for (unsigned i = 0; i < sizeof ops / sizeof ops[0]; i++) {
#ifdef __aarch64__
        const char *op = ops[i][1];
#else
        const char *op = ops[i][0];
#endif
        ex("expect", "FileAccessDenied", kid); ms("FolderPath", f); af(); ms("Operation", op); end();
    }
    ex("expect", "FileAccessDenied", kid); ms("PreviousFolderPath", f); end_n(1, "a rename has two names");
    ex("forbid", "FileDeleted", kid); end_n(0, "nothing was deleted");
    ex("forbid", "ProcessCreated", kid); end_n(0, "nothing was started");
    kid = fork();
    if (!kid) { as_nobody(); _exit(open("/ye-not-there/x", O_RDONLY) >= 0); }
    waitpid(kid, NULL, 0);
    ex("forbid", "FileAccessDenied", kid); end_n(0, "ENOENT is no refusal");
}

/* kern_denied: operations refused for want of a right. */
static void denied_ops(const void *arg)
{
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(81), .sin_addr = { htonl(INADDR_LOOPBACK) } };
    int s = socket(AF_INET, SOCK_STREAM, 0);
    (void)arg;
    if (!setuid(0) || !chroot("/") || !sethostname("x", 1) || !kill(1, SIGKILL) || !mount("none", "/mnt", "tmpfs", MS_NOSUID, NULL)) _exit(1);
    if (!bind(s, (void *)&sa, sizeof sa)) _exit(2);
}
static void kern_denied(void)
{
    int fd = open("/proc/sys/net/ipv4/ip_unprivileged_port_start", O_RDONLY), low = 1024;
    char b[16] = "";
    if (fd >= 0 && read(fd, b, sizeof b - 1) > 0) low = atoi(b);
    if (low <= 81) { skip("OperationDenied", "every account may use port 81 here"); return; }
    pid_t kid = child_of(denied_ops, NULL, 1);
    ex("expect", "OperationDenied", kid); af(); ms("Operation", "setuid"); ms("Error", "EPERM"); mi("RequestedUid", 0); end();
    ex("expect", "OperationDenied", kid); ms("FolderPath", "/"); af(); ms("Operation", "chroot"); end();
    ex("expect", "OperationDenied", kid); af(); ms("Operation", "sethostname"); end();
    ex("expect", "OperationDenied", kid); af(); ms("Operation", "kill"); ms("SignalName", "SIGKILL"); mi("TargetPidArgument", 1); end();
    ex("expect", "OperationDenied", kid); ms("FolderPath", "/mnt"); af(); ms("Operation", "mount"); ms("FileSystemType", "tmpfs"); ms("MountFlags", "nosuid"); end();
    ex("expect", "OperationDenied", kid); ms("LocalIP", "127.0.0.1"); mi("LocalPort", 81); af(); ms("Operation", "bind"); ms("Error", "EACCES"); end();
    ex("forbid", "ProcessSignaled", kid); end_n(0, "init was not hit");
}

/* kern_signal: a signal to another process, by each call. The question whether one is there (signal
 * 0) and a signal to oneself give none. */
static void kern_signal(void)
{
    pid_t me = getpid(), kid = fork();
    if (!kid) { execl("/bin/sleep", "sleep", "20", (char *)NULL); _exit(9); }
    usleep(300000);     /* long enough for it to become sleep */
    signal(SIGUSR1, SIG_IGN);
    if (kill(kid, 0) || kill(me, SIGUSR1) || kill(kid, SIGSTOP) || syscall(SYS_tgkill, kid, kid, SIGCONT) || syscall(SYS_tkill, kid, SIGWINCH)) die("kill");
#ifdef SYS_pidfd_open
    int fd = syscall(SYS_pidfd_open, kid, 0);
    if (fd >= 0 && !syscall(SYS_pidfd_send_signal, fd, SIGURG, NULL, 0)) {
        ex("expect", "ProcessSignaled", me); af(); ms("SignalName", "SIGURG"); mi("TargetPid", kid); end_n(1, "pidfd_send_signal");
    }
#endif
    if (syscall(SYS_tgkill, kid, kid, SIGCHLD)) die("tgkill");
    ex("expect", "ProcessSignaled", me); af(); ms("SignalName", "SIGCHLD"); mi("TargetPid", kid); end_n(1, "another signal by the same call");
#ifdef SYS_pidfd_open
    pid_t kid2 = fork();
    if (!kid2) { pause(); _exit(9); }
    if (fd >= 0) close(fd);
    int fd2 = syscall(SYS_pidfd_open, kid2, 0);
    if (fd2 >= 0 && fd2 == fd && !syscall(SYS_pidfd_send_signal, fd2, SIGURG, NULL, 0)) {
        ex("expect", "ProcessSignaled", me); af(); ms("SignalName", "SIGURG"); mi("TargetPid", kid2); end_n(1, "another process behind a descriptor of the same number");
    }
    kill(kid2, SIGKILL);
    waitpid(kid2, NULL, 0);
    ex("expect", "ProcessSignaled", me); af(); ms("SignalName", "SIGKILL"); mi("TargetPid", kid2); end();
#endif
    kill(kid, SIGKILL);
    waitpid(kid, NULL, 0);
    ex("expect", "ProcessSignaled", me); af(); ms("SignalName", "SIGSTOP"); mi("Signal", SIGSTOP); mi("TargetPid", kid); mnull("TargetUnresolved"); end();
    ex("expect", "ProcessSignaled", me); af(); ms("SignalName", "SIGCONT"); mi("TargetPid", kid); end_n(1, "tgkill");
    ex("expect", "ProcessSignaled", me); af(); ms("SignalName", "SIGWINCH"); end_n(1, "tkill");
    ex("expect", "ProcessSignaled", me); af(); ms("SignalName", "SIGKILL"); mi("TargetPid", kid); end();
    ex("forbid", "ProcessSignaled", me); af(); mi("Signal", 0); end_n(0, "only a question");
    ex("forbid", "ProcessSignaled", me); af(); ms("SignalName", "SIGUSR1"); end_n(0, "to itself");
}

/* kern_vmread: another process's memory, read without ptrace. */
static void kern_vmread(void)
{
    static int cell = 7;
    int got = 0, pfd[2];
    if (pipe(pfd)) die("pipe");
    pid_t kid = fork();
    if (!kid) { char x; close(pfd[1]); while (read(pfd[0], &x, 1) > 0) { } _exit(0); }
    struct iovec l = { &got, sizeof got }, r = { &cell, sizeof got };
    ssize_t n = process_vm_readv(kid, &l, 1, &r, 1, 0);
    close(pfd[1]); close(pfd[0]);
    waitpid(kid, NULL, 0);
    if (n != sizeof got) { skip("ProcessMemoryRead", "not allowed here"); return; }
    ex("expect", "ProcessMemoryRead", getpid()); af(); mi("TargetPidArgument", kid); mi("TargetPid", kid); end();
}

/* kern_clone: a process begun in a namespace of its own, without unshare; and a thread. */
static int thread_nothing(void *arg) { (void)arg; return 0; }
static void kern_clone(void)
{
    int st = 0;
    pid_t kid = syscall(SYS_clone, CLONE_NEWUTS | SIGCHLD, NULL, NULL, NULL, 0);
    if (!kid) _exit(0);
    if (kid < 0) { skip("NamespaceChanged", "not allowed here"); return; }
    waitpid(kid, &st, 0);
    ex("expect", "NamespaceChanged", getpid()); af(); ms("Operation", "clone"); ms("Namespaces", "uts"); mi("TargetPid", kid); mnull("TargetTid"); end();
    static char stack[65536] __attribute__((aligned(16)));
    int tid = clone(thread_nothing, stack + sizeof stack, CLONE_VM | CLONE_FS | CLONE_FILES | CLONE_SIGHAND | CLONE_THREAD | CLONE_NEWUTS, NULL);
    if (tid < 0) { skip("NamespaceChanged", "no thread with a namespace of its own here"); return; }
    usleep(100000);
    ex("expect", "NamespaceChanged", getpid()); af(); ms("Operation", "clone"); ms("Namespaces", "uts"); mi("TargetTid", tid); end_n(1, "only a thread");
}

static void denied_sock(const void *arg)
{
    const char *name = arg;
    struct sockaddr_un a = { .sun_family = AF_UNIX };
    size_t n = strlen(name);
    int c = socket(AF_UNIX, SOCK_STREAM, 0);
    memcpy(a.sun_path, name, n);
    memcpy(a.sun_path + n, "JUNK", 4);
    if (!connect(c, (void *)&a, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + n))) _exit(1);
}

/* kern_unixsock: a connection to a socket with the name of a container engine's, and to another. */
static void kern_unixsock(void)
{
    const char *names[2] = { "docker.sock", "other.sock" };
    char *dir = P("us-%d", getpid());
    if (mkdir(dir, 0700) || chdir(dir)) die("mkdir");
    for (int i = 0; i < 2; i++) {
        struct sockaddr_un a = { .sun_family = AF_UNIX };
        int s = socket(AF_UNIX, SOCK_STREAM, 0), c = socket(AF_UNIX, SOCK_STREAM, 0);
        strcpy(a.sun_path, names[i]);
        if (bind(s, (void *)&a, sizeof a) || listen(s, 1) || connect(c, (void *)&a, sizeof a)) die("unix socket");
        close(c); close(s);
    }
    ex("expect", "UnixSocketConnected", getpid()); ms("FolderPath", P("us-%d/docker.sock", getpid())); ms("FileName", "docker.sock"); end();
    ex("expect", "UnixSocketConnected", getpid()); end_n(1, "and none for a socket that is not watched");
    /* A name that does not end in a zero: it ends where the address does. */
    char *name = P("us-%d/docker.sock", getpid());
    if (strlen(name) + 5 > sizeof ((struct sockaddr_un *)0)->sun_path) { skip("FileAccessDenied", "the path is too long for a socket"); return; }
    if (chmod(dir, 0755) || chmod(name, 0600)) die("chmod");
    pid_t kid = child_of(denied_sock, name, 1);
    ex("expect", "FileAccessDenied", kid); ms("FolderPath", name); af(); ms("Operation", "connect"); ms("Error", "EACCES"); end_n(1, "without what lies behind the name");
}

/* kern_syscall: calls written down as they are, with their arguments and how they ended. */
static void kern_syscall(void)
{
    if (syscall(SYS_personality, 0xffffffffUL) < 0) die("personality");
    ex("expect", "SystemCall", getpid()); af(); ms("SystemCall", "personality"); mi("SystemCallNumber", SYS_personality); ms("Arg0", "0xffffffff"); mnull("Arg1"); mnull("Error"); end();
    if (syscall(SYS_perf_event_open, NULL, -1, -1, -1, 8UL) >= 0) die("perf_event_open");
    ex("expect", "SystemCall", getpid()); af(); ms("SystemCall", "perf_event_open"); ms("Arg4", "0x8"); mnull("Result"); end_n(1, "it failed, and is there with its error");
}

/* kern_handle: a file opened by its number and not by a name, past every directory above it. */
static void kern_handle(void)
{
    union { struct file_handle h; char room[sizeof(struct file_handle) + MAX_HANDLE_SZ]; } u;
    char *a = P("ha-%d", getpid());
    int mnt, dfd = open(W, O_RDONLY | O_DIRECTORY), fd;
    touch(a, 0644);
    u.h.handle_bytes = MAX_HANDLE_SZ;
    if (name_to_handle_at(AT_FDCWD, a, &u.h, &mnt, 0) || (fd = open_by_handle_at(dfd, &u.h, O_RDONLY)) < 0) { skip("FileOpenedByHandle", "not possible on this file system"); return; }
    close(fd);
    ex("expect", "FileOpenedByHandle", getpid()); ms("FileName", base(a)); af(); ms("OpenFlags", "O_RDONLY"); end();
}

/* file_detail: the raw details of an event, compared with what stat(2) says. */
static void file_detail(void)
{
    char *a = P("rd-%d", getpid()), ino[32], dev[32];
    struct stat st;
    int fd = open(a, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0640);
    if (fd < 0 || fstat(fd, &st)) die(a);
    close(fd);
    snprintf(ino, sizeof ino, "%lu", (unsigned long)st.st_ino);
    snprintf(dev, sizeof dev, "%u:%u", major(st.st_dev), minor(st.st_dev));
    ex("expect", "FileCreated", getpid()); ms("FolderPath", a); af();
    if (!getenv("YE_ACTS_BASIC")) { ms("FileInode", ino); ms("FileDevice", dev); mi("FileOwnerUid", st.st_uid); mi("ActorUid", getuid()); mi("ActorGid", getgid()); }
    end();
}

/* The acts by name, in the order "ye-acts --list" prints them and run.sh performs them. */
static const struct { const char *name; void (*fn)(void); } ACTS[] = {
    { "file_create", file_create }, { "file_mount", file_mount }, { "file_names", file_names }, { "file_deep", file_deep },
    { "file_delete", file_delete }, { "file_rename", file_rename }, { "file_chmod", file_chmod }, { "file_chroot", file_chroot },
    { "file_compat", file_compat }, { "file_toctou", file_toctou }, { "file_uring", file_uring },
    { "file_uring_ways", file_uring_ways }, { "file_uring_denied", file_uring_denied }, { "file_uring_many", file_uring_many },
    { "file_link", file_link }, { "file_symlink", file_symlink }, { "file_seccomp", file_seccomp }, { "file_fdswap", file_fdswap },
    { "file_toctou_str", file_toctou_str },
    { "proc_fork", proc_fork }, { "proc_exit", proc_exit }, { "proc_args", proc_args }, { "proc_creds", proc_creds },
    { "proc_spoof", proc_spoof }, { "proc_pidns", proc_pidns },
    { "proc_pidreuse", proc_pidreuse }, { "proc_thread_exec", proc_thread_exec }, { "proc_setuid_exec", proc_setuid_exec },
    { "net_tcp", net_tcp }, { "net_mapped", net_mapped }, { "net_fail", net_fail }, { "net_selfconnect", net_selfconnect },
    { "net_uring", net_uring },
    { "kern_memfd", kern_memfd }, { "kern_ptrace", kern_ptrace }, { "kern_ptrace_ns", kern_ptrace_ns }, { "kern_bpf", kern_bpf },
    { "kern_kmod", kern_kmod },
    { "file_modify", file_modify }, { "file_control", file_control }, { "file_chown", file_chown }, { "file_caps", file_caps },
    { "file_sensitive", file_sensitive }, { "net_udp", net_udp }, { "net_dns", net_dns }, { "kern_mount", kern_mount }, { "kern_ns", kern_ns },
    { "kern_rawsock", kern_rawsock }, { "kern_uring", kern_uring }, { "kern_vmwrite", kern_vmwrite }, { "kern_time", kern_time },
    { "logon_audit", logon_audit }, { "logon_noright", logon_noright }, { "logon_session", logon_session }, { "logon_forged", logon_forged },
    { "file_dirs", file_dirs }, { "file_node", file_node }, { "file_rawdev", file_rawdev }, { "file_truncate", file_truncate }, { "file_empty", file_empty }, { "kern_socketcall", kern_socketcall }, { "file_times", file_times }, { "file_attr", file_attr },
    { "file_denied", file_denied }, { "file_detail", file_detail }, { "kern_denied", kern_denied }, { "kern_signal", kern_signal }, { "kern_vmread", kern_vmread },
    { "kern_clone", kern_clone }, { "kern_unixsock", kern_unixsock }, { "kern_syscall", kern_syscall }, { "kern_handle", kern_handle },
};

/* main. With --list it prints the names of the acts. Otherwise the first argument is the work
 * directory and the second the act. Some second arguments are not acts of the table: the two
 * helper images (spoof_child, id_child), and the load generators of stress.sh (flood_files,
 * flood_swarm, flood_exec), which print one JSON line that says what they did. */
int main(int argc, char **argv)
{
    static char self[4096];
    if (argc == 2 && !strcmp(argv[1], "--list")) {
        for (unsigned i = 0; i < sizeof ACTS / sizeof ACTS[0]; i++) puts(ACTS[i].name);
        return 0;
    }
    if (argc < 3) { fprintf(stderr, "usage: ye-acts <workdir> <act> | --list\n"); return 2; }
    W = argv[1]; ACT = argv[2];
    ssize_t n = readlink("/proc/self/exe", self, sizeof self - 1);
    SELF = n > 0 ? self : argv[0];
    if (!strcmp(ACT, "spoof_child") && argc == 4) spoof_child(argv[3], argc, argv);
    if (!strcmp(ACT, "id_child") && argc == 5) id_child(argv[3], argv[4]);
    if (chdir(W)) die("workdir");
    if (!strcmp(ACT, "flood_files") && argc == 4) {   /* load for stress.sh: N create + delete pairs, counted */
        long n = atol(argv[3]), made = 0, gone = 0;
        for (long i = 0; i < n; i++) {
            char *p = P("fl-%d-%ld", getpid(), i);
            int fd = open(p, O_CREAT | O_EXCL | O_WRONLY, 0644);
            if (fd < 0) continue;
            close(fd); made++;
            if (!unlink(p)) gone++;
        }
        printf("{\"load\":\"files\",\"pid\":%d,\"created\":%ld,\"deleted\":%ld}\n", getpid(), made, gone);
        return 0;
    }
    if (!strcmp(ACT, "flood_swarm") && argc == 5) {   /* P forked children, N create + delete pairs each */
        long procs = atol(argv[3]), n = atol(argv[4]), made = 0, gone = 0, kids = 0;
        int pfd[2];
        if (pipe(pfd)) die("pipe");
        for (long c = 0; c < procs; c++) {
            pid_t k = fork();
            if (k < 0) break;
            if (!k) {
                long m = 0, g = 0, pair[2];
                close(pfd[0]);
                for (long i = 0; i < n; i++) {
                    char *p = P("sw-%d-%ld", getpid(), i);
                    int fd = open(p, O_CREAT | O_EXCL | O_WRONLY, 0644);
                    if (fd < 0) continue;
                    close(fd); m++;
                    if (!unlink(p)) g++;
                }
                pair[0] = m; pair[1] = g;
                if (write(pfd[1], pair, sizeof pair) != sizeof pair) _exit(1);
                _exit(0);
            }
            kids++;
        }
        close(pfd[1]);
        for (long pair[2]; read(pfd[0], pair, sizeof pair) == sizeof pair; ) { made += pair[0]; gone += pair[1]; }
        while (wait(NULL) > 0) { }
        printf("{\"load\":\"swarm\",\"pid\":%d,\"procs\":%ld,\"created\":%ld,\"deleted\":%ld}\n", getpid(), kids, made, gone);
        return 0;
    }
    if (!strcmp(ACT, "flood_exec") && argc == 4) {    /* N fork + exec of /usr/bin/true, counted */
        long n = atol(argv[3]), ok = 0;
        for (long i = 0; i < n; i++) {
            pid_t k = fork();
            if (!k) { char *a[] = { "/usr/bin/true", "FLOOD", NULL }; execv(a[0], a); _exit(127); }
            int st;
            if (k > 0 && waitpid(k, &st, 0) == k && WIFEXITED(st) && !WEXITSTATUS(st)) ok++;
            usleep(2000);
        }
        printf("{\"load\":\"exec\",\"pid\":%d,\"execs\":%ld}\n", getpid(), ok);
        return 0;
    }
    for (unsigned i = 0; i < sizeof ACTS / sizeof ACTS[0]; i++)
        if (!strcmp(ACT, ACTS[i].name)) {
            /* the act itself must have been logged as a process, with this exact command line */
            ex("expect", "ProcessCreated", getpid()); ms("FileName", "ye-acts"); ms("FolderPath", SELF); ms("ProcessCommandLine:suffix", ACT); end();
            ACTS[i].fn();
            return 0;
        }
    fprintf(stderr, "ye-acts: unknown act %s\n", ACT);
    return 2;
}
