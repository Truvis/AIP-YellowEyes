// sysbench.c: small, single-purpose workloads for measuring what a sensor costs.
// Each prints one JSON line: operations, elapsed seconds, ns per operation, own CPU seconds.
//   sysbench null N              getpid(): the cheapest syscall; shows the per-syscall tax
//   sysbench read N              read(/dev/zero, 1 byte)
//   sysbench open N FILE         open(O_RDONLY) + close of an existing file
//   sysbench opencreat N FILE    open(O_WRONLY|O_CREAT) + close of an existing file (creates nothing)
//   sysbench create N DIR        create + close + unlink of N unique files (2 events each)
//   sysbench connect N           TCP connect + accept + close on loopback (2 events each)
//   sysbench fork N              fork + _exit + wait
//   sysbench exec N TARGET       fork + execv(TARGET) + wait
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

// now: the monotonic clock in seconds. tv: a timeval in seconds. die: print the error, exit 1.
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (double)t.tv_sec + (double)t.tv_nsec / 1e9; }
static double tv(struct timeval t) { return (double)t.tv_sec + (double)t.tv_usec / 1e6; }
static void die(const char *m) { perror(m); exit(1); }

int main(int argc, char **argv)
{
    if (argc < 3) { fprintf(stderr, "usage: %s null|read|open|opencreat|create|connect|fork|exec N [arg]\n", argv[0]); return 2; }
    const char *w = argv[1], *arg = argc > 3 ? argv[3] : "";
    long n = atol(argv[2]), done = 0;
    double t0;

    // Each branch sets t0 just before its loop, so that the set-up (opening /dev/zero, the
    // listening socket) is not timed. done counts the operations that succeeded. null calls getpid
    // through syscall(), so that the call reaches the kernel every time, whatever the C library
    // does.
    if (!strcmp(w, "null")) {
        t0 = now();
        for (long i = 0; i < n; i++) syscall(SYS_getpid);
        done = n;
    } else if (!strcmp(w, "read")) {
        int fd = open("/dev/zero", O_RDONLY); char c;
        if (fd < 0) die("open /dev/zero");
        t0 = now();
        for (long i = 0; i < n; i++) if (read(fd, &c, 1) == 1) done++;
    } else if (!strcmp(w, "open") || !strcmp(w, "opencreat")) {
        int fl = strcmp(w, "open") ? O_WRONLY | O_CREAT : O_RDONLY;
        t0 = now();
        for (long i = 0; i < n; i++) { int fd = open(arg, fl, 0600); if (fd >= 0) { close(fd); done++; } }
    } else if (!strcmp(w, "create")) {
        char p[4096];
        t0 = now();
        for (long i = 0; i < n; i++) {
            snprintf(p, sizeof(p), "%s/f%ld", arg, i);
            int fd = open(p, O_WRONLY | O_CREAT | O_EXCL, 0600);
            if (fd < 0) continue;
            close(fd);
            if (!unlink(p)) done++;
        }
    } else if (!strcmp(w, "connect")) {
        struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
        socklen_t al = sizeof(a);
        int ls = socket(AF_INET, SOCK_STREAM, 0);
        if (ls < 0 || bind(ls, (void *)&a, sizeof(a)) || listen(ls, 128) || getsockname(ls, (void *)&a, &al)) die("listen");
        t0 = now();
        for (long i = 0; i < n; i++) {
            int c = socket(AF_INET, SOCK_STREAM, 0);
            if (c < 0) continue;
            if (!connect(c, (void *)&a, sizeof(a))) { int s = accept(ls, NULL, NULL); if (s >= 0) { close(s); done++; } }
            close(c);
        }
    } else if (!strcmp(w, "fork") || !strcmp(w, "exec")) {
        int ex = !strcmp(w, "exec");
        t0 = now();
        for (long i = 0; i < n; i++) {
            pid_t p = fork();
            if (p == 0) {
                if (ex) { char *a[] = { (char *)arg, "BENCH", NULL }; execv(arg, a); _exit(127); }
                _exit(0);
            }
            int st;
            if (p > 0 && waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 0) done++;
        }
    } else {
        fprintf(stderr, "unknown workload %s\n", w); return 2;
    }
    // ns_per_op is the elapsed time over n, the number asked for. The JSON line says how many
    // succeeded, and the exit code is 1 if not all did.
    double el = now() - t0;
    struct rusage s, c;
    getrusage(RUSAGE_SELF, &s); getrusage(RUSAGE_CHILDREN, &c);
    printf("{\"workload\": \"%s\", \"n\": %ld, \"done\": %ld, \"elapsed\": %.6f, \"ns_per_op\": %.1f, \"cpu\": %.4f}\n",
           w, n, done, el, el * 1e9 / (double)(n ? n : 1), tv(s.ru_utime) + tv(s.ru_stime) + tv(c.ru_utime) + tv(c.ru_stime));
    return done == n ? 0 : 1;
}
