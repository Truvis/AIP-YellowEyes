/* SPDX-License-Identifier: GPL-2.0 */
/* ye-kern.h: what the three files of ye-kern share. ye-kern.c is the program; audit.c reads the
 * kernel's audit messages about logons and accounts; procrung.c is the way of working on a
 * kernel that cannot run the BPF programs. */
#ifndef YE_KERN_H
#define YE_KERN_H
#include <signal.h>
#include <stddef.h>

#include "../bpf/ye_abi.h"  /* the wire format: record header, frame types, counter slots, struct ye_cfg */

/* Modules as bits. The value asked for goes into the hello message ("modules"), and every row
 * of the syscall tables names the module its events belong to. */
enum { M_PROCESS = 1, M_FILE = 2, M_NETWORK = 4, M_KERNEL = 8, M_LOGON = 16 };

/* Exit codes: see the list in ye-kern.c. */
enum { EX_FAIL = 1, EX_USAGE = 2, EX_DEGRADED = 3, EX_PRIV = 10, EX_NOBTF = 11, EX_KERNEL = 12, EX_VERIFIER = 13 };

/* ye-kern.c */
extern volatile sig_atomic_t stop;  /* set by TERM, INT and HUP */
extern int verbose;
void plain(char *dst, size_t n, const char *src);
void fatal(int code, const char *hint, const char *fmt, ...) __attribute__((format(printf, 3, 4), noreturn));
#define die(...) fatal(EX_FAIL, NULL, __VA_ARGS__)
void out_frame(__u32 type, const void *data, size_t len);
void flush_out(void);
__u64 now_ms(void);
void drop_privileges(void);

/* audit.c. audit_open() needs CAP_AUDIT_READ and returns a descriptor to poll, or -1 with the
 * reason in why. audit_read() empties it and writes AUDIT frames; it returns how many times the
 * kernel said that messages were lost. */
extern int audit_from_program;      /* ye_audit is attached: what user space sends comes from it, not from here */
extern unsigned long long audit_program_since; /* since when: milliseconds of the wall clock, as in the messages */
extern unsigned long long audit_held;     /* messages of the kernel beyond what is passed on in a second */
int audit_open(char *why, size_t n);
unsigned audit_read(int fd);
int from_kernel(unsigned type);
int too_many(unsigned type);

/* procrung.c. proc_possible() says without side effects whether this process could use the proc
 * connector here (1), or gives the reason (0). proc_run() does not return before the sensor is
 * told to stop; its value is the exit code. audit_fd: the descriptor from audit_open() or -1.
 * reason: why the BPF programs do not run here, for the hello message. */
struct proc_opts { const char *version, *reason, *logon; int mods, audit_fd, snapshot, hello_only; unsigned poll_ms, stats_ms; };
int proc_possible(char *why, size_t n);
int proc_run(const struct proc_opts *o);
#endif
