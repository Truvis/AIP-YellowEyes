/* ye_abi.h: the record format between the kernel programs, ye-kern and yelloweyed.
 * tools/gen_abi.py turns the #defines below into Go constants, so the three sides cannot drift.
 * All integers are little-endian. A record is a struct ye_hdr followed by fields, each a
 * struct ye_tlv header and len bytes of value.
 *
 * Who uses what: the kernel programs (yelloweye.bpf.c) write records and counters. ye-kern
 * (kern/ye-kern.c) fills the tables and settings, reads the counters and wraps records into
 * frames without looking inside them. yelloweyed (daemon/frames.go, sensor.go, health.go)
 * decodes frames, records and the stats frame. The Go side has no struct definitions: it reads
 * the structs at the bottom of this file by offset, so a change to one of them has to be made
 * by hand there as well. The places are named at each struct.
 *
 * Rules for changing this file:
 *   - A constant is "#define YE_NAME value" on one line, with its note, if it has one, as one
 *     comment behind it on the same line. gen_abi.py refuses the file otherwise. The note
 *     becomes the comment of the Go constant (daemon/abi_gen.go, rewritten by build.sh).
 *   - A new field can be added without a new version: the reader skips field ids it does not
 *     know. Ids go up to 63.
 *   - Changing the meaning or the layout of something that exists needs a new YE_ABI_VERSION.
 *     The daemon refuses a record of any other version, record by record. */
#ifndef YE_ABI_H
#define YE_ABI_H
#include <linux/types.h>

/* The version every record carries in its header. ye-kern also reports it in the hello message. */
#define YE_ABI_VERSION 4
#define YE_BUF 32768            /* largest record the kernel side can build */

/* Record kinds: what happened. Each kind is written in one place of yelloweye.bpf.c and becomes
 * one ActionType in the daemon (sensor.go, kindName). The exceptions: a fork and a snapshot
 * record produce no event (they feed the daemon's process table), a hard link and a symlink
 * are both written as FileCreated, and a notice becomes SensorDropped.
 *    1..4   process module
 *   10..19  file module
 *   20..26  network module
 *   30..35  kernel module
 *   40      the sensor itself
 *   41..48  more of the file module, and what was refused
 * The number of a kind is also its offset inside the counter groups (YE_ST_SUBMIT + kind and
 * so on). That is why the groups are 64 apart and why a kind has to stay below YE_K_MAX. */
#define YE_K_EXEC 1  /* a program was executed: ProcessCreated */
#define YE_K_EXIT 2  /* the last thread of a process ended: ProcessExited */
#define YE_K_FORK 3  /* a new process (not a new thread); no event, the daemon learns the child from it */
#define YE_K_SNAP 4             /* a process that already existed when the sensor started */
#define YE_K_FILE_CREATE 10  /* FileCreated */
#define YE_K_FILE_DELETE 11  /* FileDeleted */
#define YE_K_FILE_RENAME 12  /* FileRenamed */
#define YE_K_FILE_CHMOD 13  /* FileModeChanged */
#define YE_K_FILE_LINK 14         /* a new hard link: a file under a second name */
#define YE_K_FILE_SYMLINK 15  /* a new symbolic link; written as FileCreated, like a hard link */
#define YE_K_FILE_WRITE 16  /* an existing regular file was opened for writing: FileModified */
#define YE_K_FILE_CHOWN 17  /* owner or group changed: FileOwnerChanged */
#define YE_K_FILE_CAPS 18  /* the security.capability attribute was set: FileCapabilitiesChanged */
#define YE_K_FILE_SENS 19  /* a file on the watch list was opened for reading: SensitiveFileRead */
#define YE_K_FILE_LAST 19         /* kinds 10..19 are the file class (rate limit, ring reserve) */
#define YE_K_TCP_CONNECT 20  /* an outgoing connection was established: ConnectionSuccess */
#define YE_K_TCP_FAIL 21  /* an outgoing connection attempt failed, with YE_F_ERR: ConnectionFailed */
#define YE_K_TCP_LISTEN 22  /* a socket started to listen: ListeningConnectionCreated */
#define YE_K_TCP_ACCEPT 23  /* an incoming connection was accepted: InboundConnectionAccepted */
#define YE_K_UDP 24  /* the first datagram (or the connect) of a UDP flow: ConnectionSuccess with Protocol Udp */
#define YE_K_DNS 25  /* a DNS query was sent: DnsQuery */
#define YE_K_UDP_BIND 26  /* a UDP socket was bound to a port of the caller's choice: ListeningConnectionCreated */
#define YE_K_MEMFD 30  /* memfd_create: MemfdCreated */
#define YE_K_PTRACE 31  /* a tracer relationship was set up: ProcessTraced */
#define YE_K_CRED 32  /* a set*id call returned; CredentialsChanged if the ids differ from the ones known */
#define YE_K_BPF_LOAD 33  /* a BPF program was loaded: BpfProgramLoaded */
#define YE_K_KMOD 34  /* a kernel module was loaded: KernelModuleLoaded */
#define YE_K_SYSOP 35  /* one of the rare calls in the YE_SC_* list from YE_SC_OP_FIRST on: struct ye_op says which */
#define YE_K_AUDIT 39           /* what a program reports to the kernel's audit system: struct ye_rec_audit, for ye-kern alone */
#define YE_K_NOTICE 40           /* the sensor reporting on a process: struct ye_notice */
#define YE_K_DIR 41  /* a directory was made: DirectoryCreated */
#define YE_K_RMDIR 42  /* a directory was removed: DirectoryDeleted */
#define YE_K_FILE_NODE 43  /* mknod: a file, a device node, a named pipe or a socket: FileCreated */
#define YE_K_FILE_TIMES 44  /* the times of a file were set to given values: FileTimesChanged */
#define YE_K_FILE_ATTR 45  /* an extended attribute, an access list or a flag of a file (immutable) changed: FileAttributesChanged */
#define YE_K_FILE_READ 46  /* any regular file was opened for reading; only when asked for: FileRead */
#define YE_K_FILE_DENIED 47  /* the kernel refused an operation on a file (EACCES, EPERM): FileAccessDenied */
#define YE_K_OP_DENIED 48  /* the kernel refused another call that is looked at: OperationDenied */
#define YE_K_RAWDEV 49  /* a disk, the memory of the machine or an input device was opened, past every file system: RawDeviceOpened. YE_F_REQUEST: the device, as the kernel numbers it */
#define YE_K_MAX 64  /* every kind is below this; also the distance between the counter groups */

/* Header flags (ye_hdr.flags): what the reader has to know about the record as a whole in
 * order to label the event honestly. Each one becomes a marker in the event's
 * AdditionalFields or changes how a field is read; sensor.go has the places. */
#define YE_FL_ARGV_TRUNC 0x1    /* argv was longer than the capture limit */
#define YE_FL_COMPAT 0x2        /* the syscall came in through the 32-bit entry */
#define YE_FL_KTHREAD 0x4       /* kernel thread: no mm, no image */
#define YE_FL_UFAULT 0x8        /* a string argument (or argv) could not be read back from the process */
#define YE_FL_OBJ_MISMATCH 0x10 /* the object at the returned fd is not what the syscall creates */
#define YE_FL_NOARGV 0x20       /* snapshot taken without argv (kernel older than 5.18): read /proc */
/* YE_FL_FILTERED: the caller runs under seccomp or ptrace, either of which can make a syscall
 * return success without running it, and entry checking was off: the result is as reported. */
#define YE_FL_FILTERED 0x40
#define YE_FL_UNNAMED 0x80      /* created with O_TMPFILE: the file has no name (yet) */
#define YE_FL_PROCFS 0x100      /* made by the fallback without BPF: read from /proc after the event, not at it */
#define YE_FL_TRUNCATED 0x200   /* YE_K_FILE_WRITE: the open also emptied the file (O_TRUNC) */
#define YE_FL_USERNS 0x400      /* the process is in a user namespace of its own: anybody may make one and mount what they like in it */
#define YE_FL_PIDNS 0x800       /* the process is in a PID namespace of its own: process ids it passes are not the host's */
#define YE_FL_BOUND 0x1000      /* YE_K_UDP: sent from a port the program chose, below the peer's, which is what the answers of a server look like; a sample */

#define YE_FL_URING 0x2000      /* done through io_uring, not by a system call of its own; the names are the strings as the kernel copied them */

/* Path flags: the first byte of a path field. The rest is segments, leaf first, each one
 * length byte and that many name bytes. Leaf first is the order in which the kernel programs
 * walk a path, from the file up to the root; the daemon turns it round (frames.go, path). A
 * field that is the flag byte alone stands for the root directory itself. */
#define YE_PF_OTHERNS 0x4       /* the walk ended in a mount namespace that is not the one of the process: this is where another process sees the file */
#define YE_PF_TRUNC 0x1         /* too deep or too long; the root end is missing */
#define YE_PF_PSEUDO 0x2        /* not reachable from a mount root (memfd, pipe, deleted root) */

/* Field ids. 0 is padding and is skipped. A field appears at most once in a record; if one
 * came twice, the reader would take the first.
 *    1..14  about a process: exec, snapshot, fork, exit and ptrace records
 *   20..29  about a file: paths read from kernel objects, and paths as the process passed them
 *   30..32  about a connection
 *   40..48  kernel module events and notices
 * In the notes, "path" is the encoding described above and "string" is bytes up to a NUL.
 * Which kind carries which fields is decided where the record is built, in yelloweye.bpf.c. */
#define YE_F_IDS 1              /* struct ye_ids */
#define YE_F_COMM 2             /* 16 bytes */
#define YE_F_EXE_INO 3          /* struct ye_ino */
#define YE_F_EXE_PATH 4         /* path */
#define YE_F_CWD 5              /* path */
#define YE_F_FILENAME 6         /* string: the path as it was passed to exec */
#define YE_F_INTERP 7           /* string: interpreter, when the target was a script */
#define YE_F_TTY 8              /* string */
#define YE_F_ARGV 9             /* bytes, NUL separated */
#define YE_F_EXIT 10            /* u32 wait status */
#define YE_F_CHILD 11           /* struct ye_child */
#define YE_F_ARGV_LEN 12        /* u32: length of the whole argv area, so truncation can be measured */
#define YE_F_PROC 13            /* struct ye_child naming another process (ptrace target), from its task */
#define YE_F_CGROUP 14          /* path: the control group of the process, leaf first; names the container or the unit */
#define YE_F_PATH 20            /* path read from a kernel object */
#define YE_F_PATH_INO 21        /* struct ye_ino */
#define YE_F_UPATH 22           /* string exactly as the process passed it */
#define YE_F_BASE 23            /* path a relative UPATH starts from (cwd or the dirfd) */
#define YE_F_UPATH2 24  /* the second path of a rename or link, as the process passed it */
#define YE_F_BASE2 25  /* path a relative UPATH2 starts from */
#define YE_F_ROOT 26            /* path of the process root, only when it is a chroot */
#define YE_F_MODE 27            /* u32 */
#define YE_F_FLAGS 28           /* u32 */
#define YE_F_OWNER 29           /* two u32: the uid and gid passed to a chown; 0xffffffff leaves that one as it is */
#define YE_F_SOCK 30            /* struct ye_sock */
#define YE_F_ERR 31             /* s32 errno */
#define YE_F_DNS 32             /* bytes: the start of a DNS message, as it was sent */
#define YE_F_NAME 40            /* string or fixed bytes, NUL padded */
#define YE_F_TARGET 41          /* u32 pid */
#define YE_F_REQUEST 42         /* u32 */
#define YE_F_PROG 43            /* struct ye_prog */
#define YE_F_CREDS 44           /* struct ye_creds */
#define YE_F_NOTICE 45          /* struct ye_notice */
#define YE_F_OP 46              /* struct ye_op */
#define YE_F_FSTYPE 47          /* string: file system type of a mount */
#define YE_F_CAPEFF 49          /* u64: the capabilities in effect of the process, one bit each */
#define YE_F_TIMES 50           /* the two times as the process passed them, 32 bytes at most; YE_F_FLAGS says in which form (YE_TF_*) */
#define YE_F_SIZE 51            /* u64: the length a file was cut or extended to */
#define YE_F_VALUE 52           /* bytes: the start of the value of an extended attribute, 64 bytes, NUL padded */
#define YE_F_CAPS 48            /* bytes: the value of a security.capability attribute (struct vfs_ns_cap_data) */

/* The forms of YE_F_TIMES: how the two times are laid out in memory. With 1 added: from a 32-bit program. */
#define YE_TF_TIMESPEC 0  /* seconds and nanoseconds; the nanoseconds can say "now" or "leave it" */
#define YE_TF_TIMEVAL 2  /* seconds and microseconds */
#define YE_TF_UTIMBUF 4  /* two numbers of seconds */

/* What happened to the attribute in a YE_K_FILE_ATTR record (YE_F_REQUEST). */
#define YE_AT_SET 1  /* YE_F_NAME was set, to a value of YE_F_SIZE bytes */
#define YE_AT_REMOVE 2  /* YE_F_NAME was removed */
#define YE_AT_IFLAGS 3  /* the inode flags were set to YE_F_FLAGS (FS_IOC_SETFLAGS, chattr) */
#define YE_AT_XFLAGS 4  /* the same through the other call, with numbers of its own (FS_IOC_FSSETXATTR) */

/* Syscall classes: the values of the ye_sys and ye_sys32 tables, filled in by ye-kern. A class
 * says which handler of the syscall-exit program deals with a call and where its arguments
 * are. 0 is "not interesting". The order matters in one function of yelloweye.bpf.c
 * (ye_result_only), which tests ranges: a new class must not be given a number inside one without a
 * look at that function. Classes from YE_SC_OP_FIRST on are switched one by one (--skip-classes has
 * a bit for each, counted from there); the others go with their record kinds. */
#define YE_SC_OPEN 1            /* flags in arg 1 */
#define YE_SC_OPENAT 2          /* flags in arg 2 */
#define YE_SC_CREAT 3  /* no flags to look at */
#define YE_SC_OPENAT2 4  /* flags are in a struct in the caller's memory */
#define YE_SC_UNLINK 5  /* path in arg 0 */
#define YE_SC_UNLINKAT 6  /* dirfd in arg 0, path in arg 1, flags in arg 2 */
#define YE_SC_RENAME 7  /* old path in arg 0, new path in arg 1 */
#define YE_SC_RENAMEAT 8        /* old dirfd, old path, new dirfd, new path */
#define YE_SC_CHMOD 9  /* path in arg 0, mode in arg 1 */
#define YE_SC_FCHMOD 10  /* descriptor in arg 0, mode in arg 1 */
#define YE_SC_FCHMODAT 11       /* fchmodat and fchmodat2 */
#define YE_SC_MEMFD 12  /* flags in arg 1 */
#define YE_SC_PTRACE 13  /* request in arg 0, process id in arg 1 */
#define YE_SC_SETID 14          /* success is a zero return */
#define YE_SC_SETFSID 15        /* always "succeeds": returns the previous id */
#define YE_SC_BPF 16  /* command in arg 0 */
#define YE_SC_ACCEPT 17  /* accept and accept4 */
#define YE_SC_LINK 18  /* old path in arg 0, new path in arg 1 */
#define YE_SC_LINKAT 19  /* old dirfd, old path, new dirfd, new path */
#define YE_SC_SYMLINK 20  /* target text in arg 0, path of the link in arg 1 */
#define YE_SC_SYMLINKAT 21  /* target text in arg 0, dirfd in arg 1, path of the link in arg 2 */
#define YE_SC_CHOWN 22  /* chown and lchown: path in arg 0, uid in arg 1, gid in arg 2 */
#define YE_SC_FCHOWN 23  /* descriptor in arg 0, uid in arg 1, gid in arg 2 */
#define YE_SC_FCHOWNAT 24  /* dirfd in arg 0, path in arg 1, uid in arg 2, gid in arg 3 */
#define YE_SC_SETXATTR 25  /* setxattr and lsetxattr: path in arg 0, attribute in arg 1, value in arg 2, size in arg 3 */
#define YE_SC_FSETXATTR 26  /* the same with a descriptor in arg 0 */
#define YE_SC_SOCKETCALL 27  /* 32-bit x86 only: the number of the socket call in arg 0 */
#define YE_SC_BIND 28  /* descriptor in arg 0; only UDP sockets bound to a port of the caller's choice */
#define YE_SC_SETXATTRAT 29  /* setxattrat (Linux 6.13): dirfd in arg 0, path in arg 1, flags in arg 2, attribute in arg 3, value and size behind arg 4 */
#define YE_SC_MKDIR 30  /* path in arg 0, mode in arg 1 */
#define YE_SC_MKDIRAT 31  /* dirfd in arg 0, path in arg 1, mode in arg 2 */
#define YE_SC_RMDIR 32  /* path in arg 0 */
#define YE_SC_MKNOD 33  /* path in arg 0, type and mode in arg 1, device in arg 2 */
#define YE_SC_MKNODAT 34  /* the same behind a dirfd in arg 0 */
#define YE_SC_TRUNCATE 35  /* path in arg 0, new length in arg 1 */
#define YE_SC_FTRUNCATE 36  /* descriptor in arg 0, new length in arg 1 */
#define YE_SC_UTIMENSAT 37  /* dirfd in arg 0, path in arg 1, two struct timespec in arg 2 */
#define YE_SC_UTIMES 38  /* path in arg 0, two struct timeval in arg 1 */
#define YE_SC_FUTIMESAT 39  /* the same behind a dirfd in arg 0 */
#define YE_SC_UTIME 40  /* path in arg 0, struct utimbuf in arg 1 */
#define YE_SC_UTIMENSAT64 41  /* 32-bit programs with 64-bit times: as utimensat */
#define YE_SC_RMXATTR 42  /* removexattr, lremovexattr: path in arg 0, attribute in arg 1 */
#define YE_SC_FRMXATTR 43  /* descriptor in arg 0, attribute in arg 1 */
#define YE_SC_RMXATTRAT 44  /* removexattrat (Linux 6.13): dirfd in arg 0, path in arg 1, flags in arg 2, attribute in arg 3 */
#define YE_SC_CHOWN16 45  /* the first chown of the 32-bit x86 and ARM tables: ids of 16 bits, 65535 for "leave it" */
#define YE_SC_FCHOWN16 46  /* the same with a descriptor */
#define YE_SC_EXEC 47  /* execve: path in arg 0; looked at only when it was refused */
#define YE_SC_EXECAT 48  /* execveat: dirfd in arg 0, path in arg 1; the same */
#define YE_SC_IOCTL 49  /* descriptor in arg 0, request in arg 1: of all requests three (ye_ioctl_of) */
#define YE_SC_CONNECT 50  /* descriptor in arg 0, address in arg 1: only unix sockets on the watch list */
#define YE_SC_LISTEN 51  /* descriptor in arg 0: only for a socket that got its port here (see ye_tcp_change) */
#define YE_SC_OPENHANDLE 52  /* open_by_handle_at: flags in arg 2; an open, and a rare call */
#define YE_SC_TRUNCATE64 53  /* 32-bit programs: the length in two arguments */
#define YE_SC_FTRUNCATE64 54  /* the same with a descriptor */
#define YE_SC_RENAMEAT2 55  /* as renameat, with flags in arg 4 */
#define YE_SC_SETATTR 56  /* file_setattr (Linux 6.17): dirfd in arg 0, path in arg 1, struct file_attr in arg 2, flags in arg 4 */
#define YE_SC_OP_FIRST 64  /* from here on: rare calls, one handler for all of them, reported as YE_K_SYSOP */
#define YE_SC_MOUNT 64  /* source in arg 0, target in arg 1, type in arg 2, flags in arg 3 */
#define YE_SC_MOVE_MOUNT 65  /* the new mount API (util-linux 2.39 and later): target dirfd in arg 2, target in arg 3 */
#define YE_SC_UMOUNT 66  /* target in arg 0, flags in arg 1 */
#define YE_SC_SETNS 67  /* descriptor in arg 0, kind of namespace in arg 1 */
#define YE_SC_UNSHARE 68  /* CLONE_NEW* flags in arg 0 */
#define YE_SC_SETTIME 69  /* clock_settime (clock in arg 0) and settimeofday */
#define YE_SC_SETHOSTNAME 70  /* name in arg 0, length in arg 1 */
#define YE_SC_KEXEC 71  /* kexec_load and kexec_file_load */
#define YE_SC_URING 72  /* io_uring_setup: entries in arg 0 */
#define YE_SC_DELMOD 73  /* delete_module: name in arg 0 */
#define YE_SC_VMWRITE 74  /* process_vm_writev: process id in arg 0 */
#define YE_SC_CHROOT 75  /* path in arg 0 */
#define YE_SC_PIVOT 76  /* pivot_root: new root in arg 0, where the old one goes in arg 1 */
#define YE_SC_RAWSOCK 77  /* socket: family in arg 0, type in arg 1, protocol in arg 2; only raw and packet sockets */
#define YE_SC_VMREAD 78  /* process_vm_readv: process id in arg 0 */
#define YE_SC_KILL 79  /* kill, rt_sigqueueinfo: process id (or 0, -1, a negative group) in arg 0, signal in arg 1 */
#define YE_SC_TGKILL 80  /* tgkill, rt_tgsigqueueinfo: process id in arg 0, thread in arg 1, signal in arg 2 */
#define YE_SC_TKILL 81  /* thread id in arg 0, signal in arg 1 */
#define YE_SC_PIDFDKILL 82  /* pidfd_send_signal: descriptor of a process in arg 0, signal in arg 1 */
#define YE_SC_CLONENS 83  /* not a call of its own: a new process has namespaces its parent does not have; CLONE_NEW* in arg 0, its id in arg 1, for a new thread that of the thread in arg 2 */
#define YE_SC_UNIXCONN 84  /* a connect to a unix socket on the watch list; from YE_SC_CONNECT */
#define YE_SC_ADJTIME 85  /* adjtimex: struct timex in arg 0; only a step of the clock */
#define YE_SC_CLOCKADJ 86  /* clock_adjtime: clock in arg 0, struct timex in arg 1; the same */
#define YE_SC_SETDOMAIN 87  /* setdomainname: name in arg 0, length in arg 1 */
#define YE_SC_MODLOAD 88  /* init_module, finit_module: only when it was refused, ye_kmod has the others */
#define YE_SC_OTHER 89  /* a call the configuration names ("syscalls"): written as it is, whether it succeeded or not */
#define YE_SC_TIOCSTI 90  /* ioctl(TIOCSTI): a character put into the input of the terminal at the descriptor in arg 0; from YE_SC_IOCTL */
#define YE_SC_HANDLE 91  /* open_by_handle_at: a file opened by its number, past every directory on the way; from YE_SC_OPENHANDLE */

/* Counters in ye_stats: one array of 64-bit numbers shared by all CPUs. The kernel programs
 * add to them atomically and ye-kern reads them through a read-only mapping. The first three
 * groups have one slot per record kind (slot = group + kind); the others are single slots.
 * The numbers only grow. ye-kern copies them into every stats frame and the daemon works with
 * the differences between two frames (health.go). */
#define YE_ST_SUBMIT 0          /* + kind: records handed to the ring buffer */
#define YE_ST_DROP 64           /* + kind: ring buffer was full */
#define YE_ST_RATE 128          /* + kind: suppressed by the per-process rate limit */
#define YE_ST_NOOWNER 192       /* a TCP outcome with no recorded connector */
#define YE_ST_SKIPPED 193       /* a syscall reported success without having been entered (--verify-entry) */
#define YE_ST_MISMATCH 194      /* accept returned an fd that did not hold a socket when looked at */
#define YE_ST_SEEN 195          /* the same process, file or UDP peer again within the window: not a loss */
#define YE_ST_AUDITLOST 196     /* times the kernel could not deliver an audit message; written by ye-kern, not by a program */
#define YE_ST_REPLY 197         /* datagrams a UDP server sent from its port, beyond the sample that is reported: not a loss */
#define YE_ST_URING 198         /* an operation of an io_uring that could not be reported: what was noted when it began was gone when it ended, or the buffer was in use */
#define YE_ST_URINGMISS 199     /* times the kernel skipped the programs about io_uring, the second copies as well: the most that can be lost without being counted in YE_ST_URING; written by ye-kern */
#define YE_ST_MAX 200  /* number of slots */
#define YE_ST_STRIDE 256  /* every CPU has slots of its own, this many apart: ye-kern adds them up */

/* Notice codes (struct ye_notice.code); about is a record kind or a syscall class. A notice
 * is a record of its own (YE_K_NOTICE) whose one field is a struct ye_notice. It adds the
 * "who" to a counter: the daemon writes it as a SensorDropped event that names the process. */
#define YE_N_RATE_LIMIT 1       /* this process hit the file-event rate limit; about = record kind */
#define YE_N_SKIPPED 2          /* a syscall result that did not come from the kernel; about = syscall class */
#define YE_N_MISMATCH 3         /* the fd a syscall returned held something else; about = record kind */
#define YE_N_BLOCKED 4          /* fallback without BPF: reading this process in /proc did not come back; about = record kind */

/* ye_cfg.flags */
#define YE_CFG_VERIFY_ENTRY 0x1 /* require a matching syscall entry for results that rest on the return value */
#define YE_CFG_NOPREEMPT 0x2    /* programs can be preempted here: see ye_enter and ye_done_by_first in yelloweye.bpf.c */
#define YE_CFG_WATCH 0x4        /* look the name of every opened file up in ye_watch */
#define YE_CFG_MADE 0x8         /* the kernel does not mark a file it just created (before 4.19): ye_create does */
#define YE_CFG_CLONE_NS 0x20    /* compare the namespaces of a new process with its parent's */
#define YE_CFG_UR_GUARD 0x40    /* the programs about io_uring switch preemption off while they use their buffer, although the others need not: see ye_ur_take */
#define YE_CFG_TWICE_UDP 0x10   /* the UDP programs can be preempted here and have a second copy: see ye_done_by_first */

/* Values of the ye_watch map: what an entry means. The key is a file name or the name of the
 * directory a file is in, cut to YE_WATCH_NAME bytes with its NUL. The kernel side only
 * narrows down; the daemon compares the whole path with the list it was given. */
#define YE_WATCH_NAME 32  /* bytes of a key */
#define YE_W_READ_BASE 0x1  /* a file of this name opened for reading */
#define YE_W_READ_DIR 0x2  /* a file in a directory of this name opened for reading */
#define YE_W_SOCKET 0x8  /* a unix socket of this name that something connects to */
#define YE_W_WRITE_BASE 0x4  /* a file of this name on a kernel file system (/proc, /sys, cgroup) opened for writing */

/* Frames on the pipe from ye-kern to yelloweyed: u32 len, u32 type, then len bytes. The reader
 * refuses a frame of more than 1 MiB (frames.go, maxFrame). */
#define YE_FR_EVENT 1           /* one record */
#define YE_FR_STATS 2           /* struct ye_stats_frame */
#define YE_FR_HELLO 3           /* JSON text: what was attached */
#define YE_FR_SNAPDONE 4        /* the startup process snapshot has ended; the payload is empty, or says "incomplete" */
#define YE_FR_FATAL 5           /* JSON text: ye-kern cannot start; code, reason and hint */
#define YE_FR_AUDIT 6           /* one audit message, from the kernel's multicast group or from ye_audit: u32 type, then its text */

/* The start of every record. The daemon reads it by offset (frames.go, parseRecord): len 0,
 * abi 2, kind 3, flags 4, ts 8, tgid 16, tid 20, start 24, uid 32.
 * tgid and tid are the kernel's own numbers (the initial PID namespace), not what a process in
 * a container sees. uid is the real user id of the task at the moment of the record. */
struct ye_hdr {                 /* 40 bytes */
    __u16 len;                  /* whole record */
    __u8 abi;
    __u8 kind;
    __u32 flags;
    __u64 ts;                   /* CLOCK_BOOTTIME, ns */
    __u32 tgid;
    __u32 tid;
    __u64 start;                /* start time of the thread group leader; with tgid, the process key */
    __u32 uid;
    __u32 pad;
};
/* The one record that does not go to the daemon: ye-kern makes an AUDIT frame of it, in the form in
 * which the kernel itself passes such a message on. len: the bytes of text that are in use. */
#define YE_AUDIT_TEXT 16384  /* the longest message libaudit sends is 8970 bytes: sudo's, with the command in hex */
#define YE_AUDIT_SHORT 1024  /* room for the text in the records of nearly all */
struct ye_rec_audit { struct ye_hdr h; __u32 type; __u32 len; __u32 loginuid; __u32 sessionid; char text[YE_AUDIT_TEXT]; };
/* The fixed-size values. Each is the whole value of one field, so its size is the length of
 * the field. The daemon reads the members by offset; the place is named in brackets.
 *   ye_tlv     the 4 bytes in front of every field: its id (YE_F_*) and the length of its value
 *   ye_creds   the eight user and group ids of a task (32 bytes; frames.go, credsFrom)
 *   ye_ids     parent, audit login id and audit session, then the credentials (48 bytes;
 *              sensor.go, image). loginuid and sessionid are 0xffffffff when they are not set.
 *   ye_ino     an inode: number, size in bytes, device, link count, file system magic, mode,
 *              owner (40 bytes; frames.go, inode). A link count of 0 on an executed file means
 *              the file was deleted before the record was written.
 *   ye_child   another process: its ids and its start time (16 bytes; sensor.go, onFork). In
 *              YE_F_PROC the second member is the thread id of the traced task, not a parent.
 *   ye_sock    a connection: family (2 IPv4, 10 IPv6), local and remote port in host byte
 *              order, local and remote address in 16 bytes each, an IPv4 address in the first
 *              four (40 bytes; frames.go, sock)
 *   ye_prog    a loaded BPF program: its id and the number of its type
 *   ye_op      a rare or a refused system call: YE_SC_*, its number in the table it came through, what it
 *              returned, and its arguments (64 bytes; ops.go, onSysop)
 *   ye_notice  see the notice codes above */
struct ye_tlv { __u16 id; __u16 len; };
struct ye_creds { __u32 uid, gid, suid, sgid, euid, egid, fsuid, fsgid; };
struct ye_ids { __u32 ppid; __u32 loginuid; __u32 sessionid; __u32 pad; struct ye_creds c; };
struct ye_ino { __u64 ino; __u64 size; __u32 dev; __u32 nlink; __u32 magic; __u32 mode; __u32 uid; __u32 gid; };
struct ye_child { __u32 tgid; __u32 ppid; __u32 start_lo; __u32 start_hi; };   /* start is one LE u64 on the wire */
struct ye_sock { __u16 family; __u16 lport; __u16 rport; __u16 pad; __u8 laddr[16]; __u8 raddr[16]; };
struct ye_prog { __u32 id; __u32 type; };
struct ye_op { __u32 cls; __u32 nr; __s64 ret; __u64 a[6]; };   /* the arguments as they were passed */
struct ye_notice { __u32 code; __u32 about; };
/* The settings. ye-kern writes them into the constant data of the object (ye_c in
 * yelloweye.bpf.c) before the programs are loaded, so the verifier knows the values and removes
 * the code of everything that is switched off.
 *   kinds       one bit per record kind (1 << YE_K_*): the kinds that are wanted
 *   wake_bytes  wake the reader only when this many bytes wait in the ring; 0: the ring's own rule
 *   rate        records of the busy classes one process may write per second; 0: no limit
 *   burst       how many it may write in one go before the rate applies
 *   flags       YE_CFG_*
 *   file_limit  records of files, UDP flows and DNS queries are not submitted while more than this many
 *               bytes wait in the ring; 0: no reserve
 *   busy_limit  the same for the other classes a process can produce by the million, further up: a
 *               flood of file events is no way to lose the record of a connection or a ptrace
 *   seen_s      the window in seconds in which the same process opening the same file, or sending
 *               to the same UDP peer, is reported once; 0: every time
 *   op_skip     the classes from YE_SC_OP_FIRST on, one bit each: successful calls of these are not
 *               reported. They are in the tables all the same when refused calls are
 *   seed        a random number: which peers of a UDP server are in the sample must not be predictable
 *   names       which names may be in ye_watch: one bit for each value of ye_name_bit. Every open
 *               on the host is asked about, and this answers nearly all of them without a lookup
 *   raw_major   the numbers of character devices that are as good as a disk or a keyboard and get their
 *               number when the host starts; 0: none */
#define YE_NAME_WORDS 64
#define YE_RAW_MAJORS 6
struct ye_cfg { __u64 kinds; __u32 wake_bytes; __u32 rate; __u32 burst; __u32 flags; __u32 file_limit; __u32 busy_limit; __u32 seen_s; __u32 pad; __u64 op_skip; __u64 seed; __u64 names[YE_NAME_WORDS]; __u32 raw_major[YE_RAW_MAJORS]; };
/* The bit of a name in ye_cfg.names, 0 to 4095. len: its length. first: its first 8 bytes as a
 * number; what lies behind the end of a shorter name does not matter. A name longer than a key of
 * ye_watch counts as cut to one, as in the table. */
static inline __attribute__((always_inline)) __u32 ye_name_bit(__u32 len, __u64 first)
{
    if (len < 8)
        first &= (1ULL << (len * 8)) - 1;
    if (len > YE_WATCH_NAME - 1)
        len = YE_WATCH_NAME - 1;
    return (__u32)(((first ^ len) * 0x9e3779b97f4a7c15ULL) >> 52);
}
/* The payload of a STATS frame, sent about once a second. The daemon reads it by offset
 * (health.go): ring_avail 0, ring_size 8, prog_misses 16, unaccounted 24, the counters from 32.
 * ring_avail is the most bytes seen waiting since the previous frame. prog_misses is ~0 when
 * the kernel would not say. unaccounted counts records the kernel programs submitted that
 * never came out of the ring buffer (it must stay 0). */
struct ye_stats_frame { __u64 ring_avail; __u64 ring_size; __u64 prog_misses; __u64 unaccounted; __u64 st[YE_ST_MAX]; };
#endif
