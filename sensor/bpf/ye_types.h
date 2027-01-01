/* ye_types.h: the kernel types the programs read, declared for CO-RE.
 * Only the fields used are listed. Offsets come from the running kernel's BTF at load
 * time (libbpf or cilium/ebpf relocations), never from the layout written here, so no
 * vmlinux.h and no per-kernel build are needed. */

/* How this works. Every structure below carries the attribute preserve_access_index (the pragma
 * around them). It makes the compiler record each access to a member by name instead of by
 * offset. When the object is loaded, the name is looked up in the type information of the
 * running kernel and the real offset is put into the program. The order of the members here,
 * their sizes and what is left out therefore do not matter; the member names do, and that the
 * types are compatible. A member the running kernel does not have makes the load fail, unless
 * the program guards the access with bpf_core_field_exists(), as it does for loginuid,
 * thread_info.status and seccomp.mode.
 *
 * The usual alternative is a vmlinux.h generated from one kernel: a very large header that pins
 * nothing down either. Listing the members that are used keeps the sensor's dependence on kernel
 * internals readable on one screen: this file is the complete list. */
#ifndef YE_TYPES_H
#define YE_TYPES_H
#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/in6.h>

#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
/* Small kernel types that the structures below contain. */
typedef struct { int counter; } atomic_t;
struct list_head { struct list_head *next; struct list_head *prev; };
typedef struct { __u32 val; } kuid_t;
typedef struct { __u32 val; } kgid_t;
/* Files. A dentry is a name in a directory, an inode the file itself, a vfsmount one mounted
 * file system. ye_put_path walks the parents of dentries and mounts to build a path. */
struct qstr { __u32 len; const unsigned char *name; };
struct file_system_type;
struct super_block { unsigned long s_magic; __u32 s_dev; struct file_system_type *s_type; };
struct inode { void *i_private; __u16 i_mode; __u32 i_rdev; kuid_t i_uid; kgid_t i_gid; unsigned long i_ino; long long i_size;
               unsigned int i_nlink; struct super_block *i_sb; };
struct dentry { struct dentry *d_parent; struct qstr d_name; struct inode *d_inode; };
struct vfsmount { struct dentry *mnt_root; struct super_block *mnt_sb; };
struct file_system_type { const char *name; };
/* A struct mount contains its struct vfsmount (the member mnt). The program gets from the one
 * to the other with the offset of that member. */
struct mount { struct mount *mnt_parent; struct dentry *mnt_mountpoint; struct vfsmount mnt; const char *mnt_devname; struct mnt_namespace *mnt_ns; };
struct path { struct vfsmount *mnt; struct dentry *dentry; };
/* An open file: where it is (f_path), what it is (f_inode), how it was opened (f_flags), whether
 * this open created it (FMODE_CREATED in f_mode), and private_data, which is the struct socket
 * of a socket and the struct bpf_prog of a loaded program. f_cred: who opened it. */
struct file { struct path f_path; struct inode *f_inode; unsigned int f_mode; unsigned int f_flags;
              void *private_data; const struct cred *f_cred; };
/* A process's table of open files: fd[n] is the file at descriptor n, for n below max_fds. */
struct fdtable { unsigned int max_fds; struct file **fd; };
struct files_struct { struct fdtable *fdt; };
/* A process's root directory and current directory. */
struct fs_struct { struct path root; struct path pwd; };
/* An address space: where the argument strings are, and the executable it was made from. */
struct mm_struct { unsigned long arg_start; unsigned long arg_end; struct file *exe_file; };
/* The user and group ids of a task, and what it may do: one bit for each capability. The type has
 * had 64 bits in two shapes (two halves until Linux 6.2), which are the same bytes. */
typedef struct { __u64 val; } ye_caps_t;
struct cred { kuid_t uid; kgid_t gid; kuid_t suid; kgid_t sgid; kuid_t euid; kgid_t egid;
              kuid_t fsuid; kgid_t fsgid; ye_caps_t cap_effective; struct user_namespace *user_ns; };
/* level is 0 for the user namespace the host was started with, and for a process id that exists
 * in the first PID namespace only. */
struct user_namespace { int level; };
struct upid { int nr; };
struct pid { unsigned int level; struct upid numbers[1]; };
/* Before Linux 4.19 a task kept its process ids in an array instead of thread_pid. The namespace
 * its children go into is what can be read there. */
struct pid_namespace { unsigned int level; };
struct nsproxy { struct uts_namespace *uts_ns; struct ipc_namespace *ipc_ns; struct mnt_namespace *mnt_ns; struct pid_namespace *pid_ns_for_children;
                 struct net *net_ns; struct time_namespace *time_ns_for_children; struct cgroup_namespace *cgroup_ns; };
/* signal_struct is shared by the threads of a process. live counts the threads still running;
 * tty is the controlling terminal, whose name is what ye_put_proc reports. */
struct tty_struct { char name[64]; };
struct signal_struct { atomic_t live; struct tty_struct *tty; struct pid *pids[4]; };
/* status has the TS_COMPAT bit while a 32-bit system call is being served (x86). flags has a
 * bit for a 32-bit task (arm64). */
struct thread_info { unsigned long flags; __u32 status; };
/* mode is not 0 while the task has a seccomp filter. */
struct seccomp { int mode; };
/* The control groups of a task. dfl_cgrp is its place in the unified (version 2) tree. On a host
 * that still runs version 1 that is the root, and the group of one of the version 1 controllers
 * is asked for instead (subsys, by the number the running kernel gives that controller). kn is
 * the directory in cgroupfs; its parent member got a new name in Linux 6.15. */
struct kernfs_node { const char *name; struct kernfs_node *parent; };
struct kernfs_node___new { struct kernfs_node *__parent; };
struct cgroup { struct kernfs_node *kn; };
struct cgroup_subsys_state { struct cgroup *cgroup; };
struct css_set { struct cgroup_subsys_state *subsys[16]; struct cgroup *dfl_cgrp; };
/* One thread. pid is the thread id, tgid the process id (the pid of the group leader).
 * real_parent is the parent, parent the tracer while one is attached. start_boottime: when the
 * task was created, in ns of CLOCK_BOOTTIME. ptraced: the list of tasks this one traces.
 * ptrace_entry: this task's place in its tracer's list. ptrace: not 0 while it is traced. */
struct task_struct { struct thread_info thread_info; int pid; int tgid; struct task_struct *real_parent;
                     struct task_struct *group_leader; const struct cred *cred; struct mm_struct *mm;
                     char comm[16]; kuid_t loginuid; unsigned int sessionid; __u64 start_boottime;
                     struct fs_struct *fs; struct files_struct *files; struct signal_struct *signal;
                     int exit_code; unsigned int flags; struct task_struct *parent;
                     struct list_head ptraced; struct list_head ptrace_entry;
                     struct seccomp seccomp; unsigned int ptrace; struct css_set *cgroups; struct nsproxy *nsproxy;
                     struct pid *thread_pid; unsigned int self_exec_id; struct io_uring_task *io_uring; };
/* Before Linux 5.5 (RHEL 8's 4.18 among them) start_boottime was called real_start_time. */
struct task_struct___old { __u64 real_start_time; };
/* What execve is loading. filename: as the caller passed it. interp: the file the kernel loads
 * in the end, which is the interpreter when the target is a script. */
struct linux_binprm { struct file *file; const char *filename; const char *interp; };
/* A socket's addresses and ports: skc_daddr and skc_dport are the remote end, skc_rcv_saddr and
 * skc_num the local one. */
struct sock_common { __be32 skc_daddr; __be32 skc_rcv_saddr; __be16 skc_dport; __u16 skc_num;
                     unsigned short skc_family; volatile unsigned char skc_state;
                     struct in6_addr skc_v6_daddr; struct in6_addr skc_v6_rcv_saddr; };
struct socket;
struct sock { struct sock_common __sk_common; __u16 sk_protocol; __u16 sk_type; int sk_err; unsigned char sk_userlocks : 4; struct socket *sk_socket; };
struct socket { short type; struct sock *sk; struct file *file; };
/* A unix socket: the file it was bound to, and the socket it is connected to. */
struct unix_sock { struct path path; struct sock *peer; };
/* A netlink message on its way: data points to its struct nlmsghdr, cb holds a struct
 * netlink_skb_parms, whose sk is the socket it was sent from. */
struct sk_buff { unsigned int len; unsigned char *data; char cb[48]; };
struct netlink_skb_parms { struct sock *sk; };
/* What udp_sendmsg is asked to send. msg_name: the destination, copied into kernel memory, or
 * NULL on a connected socket. msg_iter: where the data is. An iterator is a list of buffers
 * (iov, called __iov since Linux 6.4) or, since 6.0, one buffer (ubuf); iter_type says which. The
 * number that stands for "one buffer" is not the same in every kernel and is looked up. */
struct iovec { void *iov_base; __u64 iov_len; };
struct iov_iter { unsigned long iov_offset; unsigned long nr_segs; };
struct iov_iter___old { const struct iovec *iov; };
struct iov_iter___new { const struct iovec *__iov; };
struct iov_iter___ubuf { __u8 iter_type; void *ubuf; unsigned long count; };
struct msghdr { void *msg_name; int msg_namelen; struct iov_iter msg_iter; };
/* A loaded BPF program: the id bpftool shows, its name, its type. */
struct bpf_prog_aux { __u32 id; char name[16]; };
struct bpf_prog { enum bpf_prog_type type; struct bpf_prog_aux *aux; };
/* An operation of an io_uring (struct io_kiocb): what it is, the file it works on, and its result, which is
 * there when the function that carries it out returns. What the operation was given lies in the
 * member cmd, as one of the structures after it. A struct filename is a path the kernel has copied from the
 * process; from Linux 7.0 on it is wrapped in one more structure. */
struct io_cqe { __s32 res; };
struct io_cmd_data { __u8 data[56]; };
struct io_kiocb { struct file *file; struct io_cmd_data cmd; __u8 opcode; struct io_cqe cqe; };
struct filename { const char *name; };
struct delayed_filename { struct filename *__incomplete_filename; };
struct open_how { __u64 flags; };
struct io_open { int dfd; __u32 file_slot; struct filename *filename; struct open_how how; };
struct io_open___d { struct delayed_filename filename; };
struct io_unlink { int dfd; int flags; struct filename *filename; };
struct io_unlink___d { struct delayed_filename filename; };
struct io_rename { int old_dfd; int new_dfd; struct filename *oldpath; struct filename *newpath; int flags; };
struct io_rename___d { struct delayed_filename oldpath; struct delayed_filename newpath; };
struct io_mkdir { int dfd; __u16 mode; struct filename *filename; };
struct io_mkdir___d { struct delayed_filename filename; };
struct io_link { int old_dfd; int new_dfd; struct filename *oldpath; struct filename *newpath; int flags; };
struct io_link___d { struct delayed_filename oldpath; struct delayed_filename newpath; };
struct io_ftrunc { long long len; };
/* A kernel module: its name. */
struct module { char name[56]; };
/* What a task iterator program is called with. */
struct seq_file;
struct bpf_iter_meta { struct seq_file *seq; __u64 session_id; __u64 seq_num; };
struct bpf_iter__task { struct bpf_iter_meta *meta; struct task_struct *task; };
/* x86-64 saved registers. Native syscalls pass arguments in di, si, dx, r10, r8, r9;
 * 32-bit (int 0x80 / ia32) syscalls pass them in bx, cx, dx, si, di, bp.
 * The ___x86 at the end of the name is a CO-RE "flavour": everything from the three underscores
 * on is ignored when the type is matched, so this is the kernel's struct pt_regs. The suffix
 * says whose register names are meant. */
struct pt_regs___x86 { unsigned long bx; unsigned long cx; unsigned long dx; unsigned long si;
                       unsigned long di; unsigned long bp; unsigned long r10; unsigned long r8;
                       unsigned long r9; unsigned long orig_ax; };
/* arm64: arguments in x0 to x7, but x0 is also where the result goes, so at the exit of a call
 * the first argument is taken from orig_x0. */
struct pt_regs___a64 { unsigned long regs[31]; unsigned long orig_x0; int syscallno; };
#pragma clang attribute pop
/* The number of a cgroup controller differs between kernel builds: looked up by name at load. */
enum cgroup_subsys_id___ye { pids_cgrp_id___ye = 1, memory_cgrp_id___ye = 2 };
enum iter_type___ye { ITER_UBUF___ye = 1 };
enum pid_type___ye { PIDTYPE_TGID___ye = 1 };
#endif
