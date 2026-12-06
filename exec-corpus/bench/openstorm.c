// openstorm.c: open + close one file N times as fast as possible (file telemetry runs at rates
// exec telemetry never reaches). Usage: openstorm <file> <n>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc < 3) return 2;
    long n = atol(argv[2]);
    // The loop is timed with the monotonic clock, and the rate is printed as JSON.
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    for (long i = 0; i < n; i++) { int fd = open(argv[1], O_RDONLY); if (fd >= 0) close(fd); }
    clock_gettime(CLOCK_MONOTONIC, &t1);
    double el = (double)(t1.tv_sec - t0.tv_sec) + (double)(t1.tv_nsec - t0.tv_nsec) / 1e9;
    printf("{\"elapsed\": %.4f, \"rate\": %.0f}\n", el, (double)n / el);
    return 0;
}
