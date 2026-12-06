// nosys.c: run a program with some system calls answered by an error, as a system-call
// filter that does not know them would.
//
//   nosys EPERM|ENOSYS call[,call...] -- program [arguments...]
//
// What "@system-service" means in a systemd unit depends on the systemd version, and a
// container runtime's default filter on its age. A call they do not know is answered with
// whatever error the filter was told to give. Programs built with a current C library try
// newer calls first and fall back only on ENOSYS, so EPERM is the awkward answer. This stages
// either on any host, for the sensor's own programs. x86-64 only, like the sensor's tests.
// Build: gcc -O2 -Wall -o nosys nosys.c
#define _GNU_SOURCE
#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <unistd.h>

// The calls this tool can answer for, with their numbers on x86-64: calls that were added to
// Linux after older system-call filters were written.
static const struct { const char *name; int nr; } CALLS[] = {
    { "rseq", 334 }, { "pidfd_send_signal", 424 }, { "pidfd_open", 434 }, { "clone3", 435 }, { "close_range", 436 },
    { "openat2", 437 }, { "pidfd_getfd", 438 }, { "faccessat2", 439 }, { "epoll_pwait2", 441 }, { "futex_waitv", 449 },
};

int main(int argc, char **argv)
{
    if (argc < 5 || strcmp(argv[3], "--")) {
        fprintf(stderr, "usage: nosys EPERM|ENOSYS call[,call...] -- program [arguments...]\n");
        return 2;
    }
    int err = !strcmp(argv[1], "EPERM") ? EPERM : !strcmp(argv[1], "ENOSYS") ? ENOSYS : 0;
    if (!err) {
        fprintf(stderr, "nosys: the error must be EPERM or ENOSYS\n");
        return 2;
    }
    // The filter program, built here:
    //   load the architecture; a call of any architecture but x86-64 is allowed as it is
    //   load the number of the system call
    //   for every call of the list: if the number is that call's, return the error
    //   allow everything else
    struct sock_filter f[64];
    int n = 0;
    f[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
    f[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0);
    f[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    f[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    char *list = strdup(argv[2]);
    for (char *tok = strtok(list, ","); tok; tok = strtok(NULL, ",")) {
        int nr = -1;
        for (size_t i = 0; i < sizeof(CALLS) / sizeof(CALLS[0]); i++)
            if (!strcmp(CALLS[i].name, tok))
                nr = CALLS[i].nr;
        // n > 58: the array holds 64 instructions, each call takes two, and one more follows at the
        // end.
        if (nr < 0 || n > 58) {
            fprintf(stderr, "nosys: unknown system call '%s' (this tool knows a dozen of the newer ones)\n", tok);
            return 2;
        }
        f[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned)nr, 0, 1);
        f[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (unsigned)err);
    }
    f[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    struct sock_fprog prog = { .len = (unsigned short)n, .filter = f };
    // no_new_privs is what lets a process without CAP_SYS_ADMIN install a filter. The filter stays
    // in place across the exec below, and for every process started from there.
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) || prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog)) {
        perror("nosys: cannot install the filter");
        return 1;
    }
    execvp(argv[4], argv + 4);
    perror("nosys: exec");
    return 127;
}
