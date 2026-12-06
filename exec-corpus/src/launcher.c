// launcher.c: exec-visibility corpus, one way of starting a program per test.
//
// Every test starts a copy of /usr/bin/true named $XC_BASE/bin/mark-TNN with
// argv = {"mark-TNN", "MARK-TNN"}. The launcher's own argv carries only the
// test number, so the marker never appears until the target is started.
// XC_BASE comes from the environment; tests.sh validates it (root-owned, private,
// exec allowed) before exporting it. There is deliberately no default path.
//
// Must be built ON the target host (dynamic, against its own glibc), because
// the point is to exercise that host's libc exec paths.
// Build: gcc -O2 -Wall -Wextra -o launcher launcher.c
// Usage: XC_BASE=/var/lib/exec-corpus launcher <test-number 1..14, 24..26>
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef MFD_EXEC
#define MFD_EXEC 0x0010U   /* Linux 6.3+; older kernels reject it with EINVAL */
#endif

extern char **environ;

// die reports a call that failed and exits with 127, the code a shell uses for a command it
// could not run. An exec function returns only when it failed, so every case below ends here
// unless the target was started.
__attribute__((noreturn)) static void die(const char *what) {
    perror(what);
    exit(127);
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <test-number>\n", argv[0]); return 2; }
    int t = atoi(argv[1]);

    const char *base = getenv("XC_BASE");
    if (!base || base[0] != '/' || strlen(base) > 200) {
        fprintf(stderr, "launcher: XC_BASE must be an absolute path of at most 200 bytes (tests.sh sets it)\n");
        return 2;
    }
    // T11/T12 hand the path to /bin/sh -c, so only allow characters the shell treats literally
    if (strspn(base, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._/+-") != strlen(base)) {
        fprintf(stderr, "launcher: XC_BASE may only contain letters, digits and . _ / + -\n");
        return 2;
    }
    if (t < 1 || t > 99) { fprintf(stderr, "launcher: test number out of range\n"); return 2; }

    // The strings the tests use: the name and the path of the target, its marker argument, the
    // command line for system() and popen(), and a PATH that leads to the targets.
    char name[32], path[256], marker[32], cmd[320], envpath[288];
    snprintf(name, sizeof name, "mark-T%02d", t);
    snprintf(path, sizeof path, "%s/bin/%s", base, name);
    snprintf(marker, sizeof marker, "MARK-T%02d", t);
    snprintf(cmd, sizeof cmd, "%s %s", path, marker);
    snprintf(envpath, sizeof envpath, "PATH=%s/bin:/usr/bin:/bin", base);

    char *args[] = { name, marker, NULL };
    char *envp[] = { envpath, NULL };
    pid_t pid;
    int st;

    // One way of starting the target per case. 1 to 7 are the exec family of the C library. 8 to
    // 10 are the calls that take a descriptor or that fork first. 11 and 12 go through a shell.
    // 13 and 14 go around the C library's exec functions. 24 to 26 are shapes that the kernel
    // changes itself or that mislead a hook on syscall entry.
    switch (t) {
    case 1:  execv(path, args);                              die("execv");
    case 2:  execve(path, args, environ);                    die("execve");
    case 3:  execvp(name, args);                             die("execvp");      // PATH search
    case 4:  execl(path, name, marker, (char *)NULL);        die("execl");
    case 5:  execlp(name, name, marker, (char *)NULL);       die("execlp");
    case 6:  execle(path, name, marker, (char *)NULL, envp); die("execle");
    case 7:  execvpe(name, args, envp);                      die("execvpe");
    case 8: {                                                // glibc fexecve -> execveat(fd, "", AT_EMPTY_PATH)
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd < 0) die("open");
        fexecve(fd, args, environ);
        die("fexecve");
    }
    case 9:
        if (posix_spawn(&pid, path, NULL, NULL, args, environ)) die("posix_spawn");
        waitpid(pid, &st, 0);
        return 0;
    case 10:
        if (posix_spawnp(&pid, name, NULL, NULL, args, environ)) die("posix_spawnp");
        waitpid(pid, &st, 0);
        return 0;
    case 11:                                                 // /bin/sh -c "<cmd>"
        return system(cmd) == -1;
    case 12: {
        FILE *p = popen(cmd, "r");
        if (!p) die("popen");
        return pclose(p) == -1;
    }
    case 13:                                                 // raw syscall, no libc exec wrapper
        syscall(SYS_execve, path, args, environ);
        die("syscall(SYS_execve)");
    case 14: {                                               // fileless: memfd copy + execveat(AT_EMPTY_PATH)
        int src = open(path, O_RDONLY);
        if (src < 0) die("open");
        int mfd = memfd_create(name, MFD_CLOEXEC | MFD_EXEC);   // explicit exec bit on 6.3+ ...
        if (mfd < 0 && errno == EINVAL) mfd = memfd_create(name, MFD_CLOEXEC);  // ... older kernels
        if (mfd < 0) die("memfd_create");
        char buf[65536];
        ssize_t n;
        while ((n = read(src, buf, sizeof buf)) > 0)
            if (write(mfd, buf, (size_t)n) != n) die("write");
        close(src);
        syscall(SYS_execveat, mfd, "", args, environ, AT_EMPTY_PATH);
        die("execveat (vm.memfd_noexec=2 blocks this by design)");
    }
    case 24:                                                 // target is a #! script: the kernel runs /bin/sh
        execv(path, args);                                   // with argv rewritten to {sh, path, MARK}
        die("execv (script)");
    case 25: {                                               // vfork + execve: shells and posix_spawn fallbacks
        pid = vfork();
        if (pid == 0) { execve(path, args, environ); _exit(127); }
        if (pid < 0) die("vfork");
        waitpid(pid, &st, 0);
        return 0;
    }
    case 26: {                                               // execveat(AT_FDCWD, relative path): the path a
        char dir[256];                                       // syscall-entry hook sees is not absolute
        snprintf(dir, sizeof dir, "%s/bin", base);
        if (chdir(dir)) die("chdir");
        syscall(SYS_execveat, AT_FDCWD, name, args, environ, 0);
        die("execveat(AT_FDCWD, relative)");
    }
    default:
        fprintf(stderr, "unknown test %d\n", t);
        return 2;
    }
}
