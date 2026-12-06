// uring_ops.c: the same file create and TCP connect, done once with plain
// syscalls (control) and once through io_uring (IORING_OP_OPENAT / _CONNECT).
// Self-contained: it opens its own listener on 127.0.0.1:<port>.
// Build: gcc -O2 -Wall -Wextra -o uring_ops uring_ops.c -luring   (add -static for a portable binary)
// Usage: uring_ops <dir> <port>
#include <arpa/inet.h>
#include <fcntl.h>
#include <liburing.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

// uring_one submits the one request that was prepared and returns its result, which is what
// the system call would have returned.
static int uring_one(struct io_uring *r) {
    struct io_uring_cqe *cqe;
    if (io_uring_submit(r) < 0) return -1;
    if (io_uring_wait_cqe(r, &cqe) < 0) return -1;
    int res = cqe->res;
    io_uring_cqe_seen(r, cqe);
    return res;
}

// The output is one line per operation with its result. uring-check.sh does not read it (it
// reads what the observers logged); the lines are for the person who runs the check.
int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: %s <dir> <port>\n", argv[0]); return 2; }
    char plain[256], viaring[256];
    snprintf(plain, sizeof plain, "%s/plain-U00-MARK", argv[1]);
    snprintf(viaring, sizeof viaring, "%s/uring-U01-MARK", argv[1]);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons((unsigned short)atoi(argv[2])) };
    inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);

    int ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls < 0) { perror("socket"); return 1; }
    int one = 1;
    setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(ls, (struct sockaddr *)&sa, sizeof sa) < 0 || listen(ls, 8) < 0) { perror("listen"); return 1; }

    // Control: ordinary syscalls
    int fd = open(plain, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    printf("syscall open     -> %d\n", fd);
    if (fd >= 0) close(fd);
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) { perror("socket"); return 1; }
    printf("syscall connect  -> %d\n", connect(s, (struct sockaddr *)&sa, sizeof sa));
    close(s);

    // Same operations through io_uring
    struct io_uring ring;
    if (io_uring_queue_init(8, &ring, 0) < 0) { perror("io_uring_queue_init (io_uring disabled?)"); return 1; }
    struct io_uring_sqe *sqe = io_uring_get_sqe(&ring);
    io_uring_prep_openat(sqe, AT_FDCWD, viaring, O_CREAT | O_WRONLY | O_TRUNC, 0600);
    int rfd = uring_one(&ring);
    printf("io_uring openat  -> %d\n", rfd);
    if (rfd >= 0) close(rfd);

    int s2 = socket(AF_INET, SOCK_STREAM, 0);
    if (s2 < 0) { perror("socket"); return 1; }
    sqe = io_uring_get_sqe(&ring);
    io_uring_prep_connect(sqe, s2, (struct sockaddr *)&sa, sizeof sa);
    printf("io_uring connect -> %d\n", uring_one(&ring));
    close(s2);
    io_uring_queue_exit(&ring);
    close(ls);
    return 0;
}
