// execstorm.c: fork + execv a target N times, one at a time, and report how long it took and
// how much CPU the children used (their sys time includes every in-kernel exec hook: audit
// rule matching, BPF programs, and for snoopy the preload library's work in each process).
// Usage: execstorm <target> <n> [workers]   (workers run in parallel, n/workers execs each)
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

// tv: a timeval in seconds.
static double tv(struct timeval t) { return (double)t.tv_sec + (double)t.tv_usec / 1e6; }

// storm: n times fork, exec of the target in the child, wait. One at a time, so the rate is
// that of one loop. Returns how many did not end with exit code 0.
static long storm(const char *target, long n) {
    long failed = 0;
    for (long i = 0; i < n; i++) {
        pid_t p = fork();
        if (p == 0) {
            char *args[] = { (char *)target, "BENCH", NULL };
            execv(target, args);
            _exit(127);
        }
        int st;
        if (p < 0 || waitpid(p, &st, 0) < 0 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) failed++;
    }
    return failed;
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: %s <target> <n> [workers]\n", argv[0]); return 2; }
    long n = atol(argv[2]), failed = 0;
    int w = argc > 3 ? atoi(argv[3]) : 1;
    if (w < 1) w = 1;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    // One loop in this process, or w child processes with n/w execs each. With workers, failed
    // counts the workers that had a failure.
    if (w == 1) failed = storm(argv[1], n);
    else {
        for (int k = 0; k < w; k++) {
            pid_t p = fork();
            if (p == 0) _exit(storm(argv[1], n / w) ? 1 : 0);
        }
        for (int k = 0; k < w; k++) { int st; if (wait(&st) > 0 && (!WIFEXITED(st) || WEXITSTATUS(st))) failed++; }
    }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    // RUSAGE_CHILDREN covers every child that was waited for, and the children of those: the
    // programs that were started. Their system time is where in-kernel exec hooks show.
    struct rusage c, s;
    getrusage(RUSAGE_CHILDREN, &c);
    getrusage(RUSAGE_SELF, &s);
    double el = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
    printf("{\"elapsed\": %.4f, \"failed\": %ld, \"child_user\": %.4f, \"child_sys\": %.4f, \"self_user\": %.4f, \"self_sys\": %.4f}\n",
           el, failed, tv(c.ru_utime), tv(c.ru_stime), tv(s.ru_utime), tv(s.ru_stime));
    return 0;
}
