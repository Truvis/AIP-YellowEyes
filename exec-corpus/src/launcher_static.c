// launcher_static.c: a statically linked binary calling execve(). No dynamic loader runs, so
// nothing from /etc/ld.so.preload is loaded. Built twice: glibc static (T15) and musl static (T28).
// The target lives under $XC_BASE (validated and exported by tests.sh; no default).
// Build: gcc -O2 -static -o launcher_static launcher_static.c
//        musl-gcc -O2 -static -o launcher_musl launcher_static.c
// Usage: launcher_static [test-number]     (default 15)
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

extern char **environ;

// The one thing this binary does: execve of the target, from a process in which no dynamic
// loader ever ran.
int main(int argc, char **argv) {
    const char *base = getenv("XC_BASE");
    if (!base || base[0] != '/' || strlen(base) > 200) {
        fprintf(stderr, "launcher_static: XC_BASE must be an absolute path of at most 200 bytes\n");
        return 2;
    }
    int t = argc > 1 ? atoi(argv[1]) : 15;
    if (t < 1 || t > 99) return 2;
    char path[256], name[16], marker[16];
    snprintf(name, sizeof name, "mark-T%02d", t);
    snprintf(marker, sizeof marker, "MARK-T%02d", t);
    snprintf(path, sizeof path, "%s/bin/%s", base, name);
    char *args[] = { name, marker, NULL };
    execve(path, args, environ);
    perror("execve");
    return 127;
}
