// fan_watch.c: minimal fanotify listener (notification class, never blocks
// anything) reporting directory-entry creates in one directory with the acting pid.
// Build: gcc -O2 -Wall -Wextra -o fan_watch fan_watch.c   (add -static for a portable binary)
// Usage: fan_watch <dir> <seconds>      Needs Linux 5.9+ (FAN_REPORT_DFID_NAME).
#define _GNU_SOURCE
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#include <time.h>
#include <unistd.h>

// main watches one directory until the time is up and prints a line for every entry that is
// created. The name follows the file handle inside the event's information record, which is
// what FAN_REPORT_DFID_NAME asks the kernel to send.
int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: %s <dir> <seconds>\n", argv[0]); return 2; }
    int fan = fanotify_init(FAN_CLASS_NOTIF | FAN_REPORT_DFID_NAME, O_RDONLY);
    if (fan < 0) { perror("fanotify_init"); return 1; }
    if (fanotify_mark(fan, FAN_MARK_ADD, FAN_CREATE | FAN_ONDIR, AT_FDCWD, argv[1]) < 0) {
        perror("fanotify_mark"); return 1;
    }
    printf("watching %s\n", argv[1]);
    fflush(stdout);
    time_t end = time(NULL) + atoi(argv[2]);
    char buf[8192] __attribute__((aligned(8)));
    struct pollfd p = { .fd = fan, .events = POLLIN };
    while (time(NULL) < end) {
        if (poll(&p, 1, 250) <= 0) continue;
        ssize_t len = read(fan, buf, sizeof buf);
        if (len <= 0) continue;
        for (struct fanotify_event_metadata *m = (void *)buf; FAN_EVENT_OK(m, len); m = FAN_EVENT_NEXT(m, len)) {
            char *rec = (char *)(m + 1), *end_rec = (char *)m + m->event_len;
            while (rec < end_rec) {
                struct fanotify_event_info_header *h = (void *)rec;
                if (h->len == 0) break;
                if (h->info_type == FAN_EVENT_INFO_TYPE_DFID_NAME) {
                    struct fanotify_event_info_fid *fid = (void *)h;
                    struct file_handle *fh = (struct file_handle *)fid->handle;
                    const char *name = (const char *)(fh->f_handle + fh->handle_bytes);
                    printf("FAN_CREATE pid=%d name=%s\n", m->pid, name);
                    fflush(stdout);
                }
                rec += h->len;
            }
        }
    }
    close(fan);
    return 0;
}
