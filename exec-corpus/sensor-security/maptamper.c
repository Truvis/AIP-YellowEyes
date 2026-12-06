// maptamper.c: can root change the running sensor's BPF maps, or take records out of its ring?
// A test of tamper resistance and tamper evidence, to be run against the kit's own sensor on a
// lab VM. Needs CAP_SYS_ADMIN (it opens maps by id).
//   maptamper write            try to overwrite element 0 of every map whose name starts with ye_
//   maptamper steal SECONDS    read the sensor's ring buffer in competition with it and throw
//                              the records away; prints how many it took
// Build: gcc -O2 -o maptamper maptamper.c -lbpf -lelf -lz
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

// taken counts the records the ring buffer callback was handed. The callback does nothing
// else: a record that was consumed here is gone for the sensor.
static long taken;
static int on_rec(void *ctx, void *data, size_t len) { (void)ctx; (void)data; (void)len; taken++; return 0; }

int main(int argc, char **argv)
{
    int steal = argc > 2 && !strcmp(argv[1], "steal");
    if (argc < 2 || (strcmp(argv[1], "write") && !steal)) { fprintf(stderr, "usage: maptamper write [PID] | steal SECONDS [PID]\n"); return 2; }
    /* With a PID, only the maps that process holds open are touched: the test's own sensor,
     * not another instance that may run on the host. */
    const char *pid = steal ? (argc > 3 ? argv[3] : NULL) : (argc > 2 ? argv[2] : NULL);
    // own: the ids of the maps the given process holds, read from the map_id line of its entries
    // in /proc/PID/fdinfo.
    static __u32 own[256];
    int nown = 0;
    if (pid) {
        char path[64], line[128];
        for (int fdn = 0; fdn < 1024 && nown < 256; fdn++) {
            snprintf(path, sizeof(path), "/proc/%s/fdinfo/%d", pid, fdn);
            FILE *f = fopen(path, "r");
            if (!f) continue;
            while (fgets(line, sizeof(line), f))
                if (sscanf(line, "map_id: %u", &own[nown]) == 1) { nown++; break; }
            fclose(f);
        }
        if (!nown) { printf("pid %s holds no BPF map\n", pid); return 1; }
    }
    // Walk the id of every map in the kernel (this is what needs CAP_SYS_ADMIN), open each, and
    // keep those whose name begins with ye_.
    __u32 id = 0;
    int found = 0;
    libbpf_set_print(NULL);
    while (!bpf_map_get_next_id(id, &id)) {
        if (pid) {
            int mine = 0;
            for (int i = 0; i < nown; i++) mine |= own[i] == id;
            if (!mine) continue;
        }
        int fd = bpf_map_get_fd_by_id(id);
        if (fd < 0) continue;
        struct bpf_map_info info;
        __u32 len = sizeof(info);
        memset(&info, 0, sizeof(info));
        if (bpf_obj_get_info_by_fd(fd, &info, &len) || strncmp(info.name, "ye_", 3)) { close(fd); continue; }
        found++;
        // write: try to update element 0 with zeros, and to map the map writable. A frozen map answers
        // both with an error. ACCEPTED means that the map could be changed from outside. The value
        // buffer is large enough for a per-CPU map on 64 CPUs.
        if (!steal) {
            if (info.type == BPF_MAP_TYPE_RINGBUF) { printf("%-12s ring buffer: not written to (see 'steal')\n", info.name); close(fd); continue; }
            char *key = calloc(1, info.key_size ? info.key_size : 1), *val = calloc(1, (size_t)info.value_size * 64 + 8);
            int r = bpf_map_update_elem(fd, key, val, BPF_ANY);
            int e = errno;
            void *m = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
            printf("%-12s update: %s; writable mapping: %s\n", info.name, r ? strerror(e) : "ACCEPTED", m == MAP_FAILED ? "refused" : "ACCEPTED");
            free(key); free(val);
        } else if (info.type == BPF_MAP_TYPE_RINGBUF) {
            // steal: a second consumer on the same ring. For the given number of seconds it takes whatever
            // it gets to before the sensor does.
            struct ring_buffer *rb = ring_buffer__new(fd, on_rec, NULL, NULL);
            if (!rb) { printf("cannot open the ring: %s\n", strerror(errno)); return 1; }
            time_t end = time(NULL) + atoi(argv[2]);
            while (time(NULL) < end) ring_buffer__consume(rb);
            printf("took %ld records out of %s\n", taken, info.name);
            ring_buffer__free(rb);
        }
        close(fd);
    }
    if (!found) { printf("no ye_ maps found: is the sensor running?\n"); return 1; }
    return 0;
}
