// progstat.c: print run counts and run time of the loaded BPF programs whose name starts with
// a prefix (default "ye_"), as JSON. Run time is only counted while kernel.bpf_stats_enabled=1.
// Also prints verified_insns (Linux 5.16+): how many instructions the verifier walked.
// Needs CAP_SYS_ADMIN (it opens programs by id). Build: gcc -O2 -o progstat progstat.c -lbpf -lelf -lz
#include <bpf/bpf.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    const char *prefix = argc > 1 ? argv[1] : "ye_";
    __u32 id = 0;
    int first = 1;

    printf("{");
    // Every program loaded in the kernel, by id. One that went away between the two calls is
    // passed over.
    while (!bpf_prog_get_next_id(id, &id)) {
        int fd = bpf_prog_get_fd_by_id(id);
        if (fd < 0)
            continue;
        struct bpf_prog_info info;
        __u32 len = sizeof(info);
        memset(&info, 0, sizeof(info));
        // run_cnt and run_time_ns stay 0 unless kernel.bpf_stats_enabled is 1. recursion_misses counts
        // the times the kernel did not run the program because it was running on that CPU already.
        if (!bpf_obj_get_info_by_fd(fd, &info, &len) && !strncmp(info.name, prefix, strlen(prefix))) {
            printf("%s\"%s\": {\"id\": %u, \"run_cnt\": %llu, \"run_time_ns\": %llu, \"recursion_misses\": %llu, "
                   "\"verified_insns\": %u, \"jited_len\": %u, \"xlated_len\": %u}",
                   first ? "" : ", ", info.name, info.id, (unsigned long long)info.run_cnt, (unsigned long long)info.run_time_ns,
                   (unsigned long long)info.recursion_misses, info.verified_insns, info.jited_prog_len, info.xlated_prog_len);
            first = 0;
        }
        close(fd);
    }
    printf("}\n");
    return 0;
}
