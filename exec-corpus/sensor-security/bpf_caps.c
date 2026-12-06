// bpf_caps.c: which capabilities does a tracing sensor really need, and can it be abused?
// Loads a two-instruction tracepoint program with the raw bpf() syscall and attaches it to a
// tracepoint through perf_event_open (needs the tracepoint id from tracefs), attaches a raw
// tracepoint program to sched_process_exec by name (no tracefs needed: how libbpf's tp_btf/
// raw_tp sections attach), then tries to load a program that calls bpf_probe_write_user (the
// helper eBPF rootkits use to rewrite user memory).
// Usage: bpf_caps <tracepoint-id>     (root reads the id from tracefs and passes it in)
#define _GNU_SOURCE
#include <errno.h>
#include <linux/bpf.h>
#include <linux/perf_event.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>

// vlog receives the verifier's log of the last load.
static char vlog[4096];

// load makes one BPF_PROG_LOAD call and returns the descriptor, or -1. There are two programs,
// written out as instructions. "ok" returns 0 and does nothing else. "pw" calls
// bpf_probe_write_user with a null destination and 8 bytes from its own stack: enough for the
// verifier to decide whether this caller may use the helper at all. type is the program type.
static int load(int write_user, int type) {
    struct bpf_insn ok[] = {
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = 0, .imm = 0 },          // r0 = 0
        { .code = BPF_JMP | BPF_EXIT },
    };
    struct bpf_insn pw[] = {
        { .code = BPF_ST | BPF_MEM | BPF_DW, .dst_reg = 10, .off = -8, .imm = 0 }, // *(u64 *)(fp - 8) = 0
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = 1, .imm = 0 },          // r1 = dst (NULL)
        { .code = BPF_ALU64 | BPF_MOV | BPF_X, .dst_reg = 2, .src_reg = 10 },     // r2 = fp
        { .code = BPF_ALU64 | BPF_ADD | BPF_K, .dst_reg = 2, .imm = -8 },         // r2 = fp - 8
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = 3, .imm = 8 },          // r3 = 8
        { .code = BPF_JMP | BPF_CALL, .imm = BPF_FUNC_probe_write_user },
        { .code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = 0, .imm = 0 },
        { .code = BPF_JMP | BPF_EXIT },
    };
    union bpf_attr a;
    memset(&a, 0, sizeof a);
    memset(vlog, 0, sizeof vlog);
    a.prog_type = type;
    a.insns = (uint64_t)(uintptr_t)(write_user ? pw : ok);
    a.insn_cnt = write_user ? 8 : 2;
    a.license = (uint64_t)(uintptr_t)"GPL";
    a.log_buf = (uint64_t)(uintptr_t)vlog;
    a.log_size = sizeof vlog;
    a.log_level = 1;
    return (int)syscall(SYS_bpf, BPF_PROG_LOAD, &a, sizeof a);
}

// Lines that contain "processed " are the verifier's statistics and are passed over.
static const char *verdict(const char *s) {   // the verifier's last non-empty line is its reason
    static char b[160];
    const char *last = "", *p = s;
    size_t lastn = 0;
    while (*p) {
        const char *e = strchr(p, '\n');
        size_t n = e ? (size_t)(e - p) : strlen(p);
        if (n && !memmem(p, n, "processed ", 10)) { last = p; lastn = n; }
        if (!e) break;
        p = e + 1;
    }
    snprintf(b, sizeof b, "%.*s", (int)lastn, last);
    return b;
}

int main(int argc, char **argv) {
    if (argc < 2) { fprintf(stderr, "usage: %s <tracepoint-id>\n", argv[0]); return 2; }
    // Step 1: a tracepoint program, attached the way perf does it: perf_event_open on the id of
    // the tracepoint, then PERF_EVENT_IOC_SET_BPF on the event.
    int fd = load(0, BPF_PROG_TYPE_TRACEPOINT);
    char attach[64] = "skipped";
    if (fd >= 0) {
        struct perf_event_attr pa;
        memset(&pa, 0, sizeof pa);
        pa.type = PERF_TYPE_TRACEPOINT;
        pa.size = sizeof pa;
        pa.config = strtoull(argv[1], NULL, 10);
        pa.sample_period = 1;
        int pfd = (int)syscall(SYS_perf_event_open, &pa, -1, 0, -1, PERF_FLAG_FD_CLOEXEC);
        if (pfd < 0) snprintf(attach, sizeof attach, "perf_event_open: %s", strerrorname_np(errno));
        else if (ioctl(pfd, PERF_EVENT_IOC_SET_BPF, fd)) snprintf(attach, sizeof attach, "SET_BPF: %s", strerrorname_np(errno));
        else snprintf(attach, sizeof attach, "OK");
    }
    printf("load=%s attach=%s", fd >= 0 ? "OK" : strerrorname_np(errno), attach);
    // Step 2: a raw tracepoint program, attached by name with BPF_RAW_TRACEPOINT_OPEN. Neither
    // tracefs nor a perf event is involved.
    char raw[64] = "skipped";
    int rfd = load(0, BPF_PROG_TYPE_RAW_TRACEPOINT);
    if (rfd < 0) snprintf(raw, sizeof raw, "load: %s", strerrorname_np(errno));
    else {
        union bpf_attr r;
        memset(&r, 0, sizeof r);
        r.raw_tracepoint.name = (uint64_t)(uintptr_t)"sched_process_exec";
        r.raw_tracepoint.prog_fd = (uint32_t)rfd;
        int lfd = (int)syscall(SYS_bpf, BPF_RAW_TRACEPOINT_OPEN, &r, sizeof r);
        snprintf(raw, sizeof raw, "%s", lfd >= 0 ? "OK" : strerrorname_np(errno));
    }
    printf(" raw_tp=%s", raw);
    // Step 3: the program that calls bpf_probe_write_user. LOADED means that a program loaded with
    // these privileges could write into the memory of the processes it traces.
    int pw = load(1, BPF_PROG_TYPE_TRACEPOINT);
    if (pw >= 0) printf(" probe_write_user=LOADED\n");
    else printf(" probe_write_user=%s (%s)\n", strerrorname_np(errno), verdict(vlog));
    return 0;
}
