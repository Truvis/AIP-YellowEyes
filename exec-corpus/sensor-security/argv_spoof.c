// argv_spoof.c: after exec, overwrite our own argv and comm, then open a file.
// Any process can do this to itself with no privileges (MITRE ATT&CK T1036.011, Overwrite
// Process Arguments). A sensor that captures argv once at exec (sched_process_exec) keeps the
// real command line; one that re-reads argv or /proc/<pid>/cmdline, or uses comm, when a
// later event happens records the disguise.
// Usage: argv_spoof <file-to-open> [more args...]
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <file-to-open> [args...]\n", argv[0]); return 2; }
    // The file name is copied first: argv[1] is about to be overwritten.
    char target[512];
    snprintf(target, sizeof target, "%s", argv[1]);
    // The kernel puts the argument strings one after the other into one block of the stack. From
    // the beginning of the first to the end of the last is all that /proc/PID/cmdline shows.
    char *start = argv[0], *end = argv[argc - 1] + strlen(argv[argc - 1]);   // argv strings are contiguous
    size_t len = (size_t)(end - start);
    // The disguise: the look of a kernel worker thread, in brackets, as ps prints a process that
    // has no arguments. Everything is zeroed first, so that nothing of the real arguments is left
    // behind the new text.
    const char *fake = "[kworker/u8:2-events_unbound]";
    memset(start, 0, len);
    memcpy(start, fake, strlen(fake) < len ? strlen(fake) : len);
    // comm, the short name of the thread, is changed as well. It holds at most 15 characters.
    prctl(PR_SET_NAME, "kworker/u8:2", 0, 0, 0);

    // What /proc/self/cmdline says now, printed for the test's output: NULs become spaces, and the
    // spaces at the end are cut.
    char buf[512] = {0};
    int fd = open("/proc/self/cmdline", O_RDONLY);
    ssize_t n = fd >= 0 ? read(fd, buf, sizeof buf - 1) : 0;
    if (fd >= 0) close(fd);
    for (ssize_t i = 0; i < n; i++) if (buf[i] == 0) buf[i] = ' ';
    while (n > 0 && buf[n - 1] == ' ') buf[--n] = 0;
    printf("proc_cmdline_after=%s\n", buf);
    fflush(stdout);

    int m = open(target, O_RDONLY);        // the activity a later event attributes
    if (m >= 0) close(m);
    return 0;
}
