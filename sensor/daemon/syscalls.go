// syscalls.go: the names of system calls, of their errors and of signals, and what the sensor makes of
// each call.
//
// A record carries the number of a call as the kernel saw it. Which name belongs to it depends on
// the table the call came through: the machine's own, or that of its 32-bit programs. The tables
// (syscalls_gen.go) are the kernel's.
package main

import (
	"fmt"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// sysTable is one table: names by number, and the numbers of a name (x86_64 has two for some, the
// second one for x32 programs).
type sysTable struct {
	name []string
	nr   map[string][]int
}

func newSysTable(text string) *sysTable {
	t := &sysTable{name: strings.Fields(text), nr: map[string][]int{}}
	for i, n := range t.name {
		if n != "-" {
			t.nr[n] = append(t.nr[n], i)
		}
	}
	return t
}

// sysNative is the table of this machine, sysCompat that of the 32-bit programs it can run.
var sysNative, sysCompat = sync.OnceValue(func() *sysTable {
	if runtime.GOARCH == "arm64" {
		return newSysTable(sysArm64)
	}
	return newSysTable(sysAmd64)
}), sync.OnceValue(func() *sysTable {
	if runtime.GOARCH == "arm64" {
		return newSysTable(sysArm)
	}
	return newSysTable(sys386)
})

// x32Bit marks the calls of x32 programs on x86_64.
const x32Bit = 0x40000000

// sysName is the name of a call.
func sysName(nr uint32, compat bool) string {
	t := sysNative()
	if compat {
		t = sysCompat()
	}
	if n := nr &^ x32Bit; int(n) < len(t.name) && t.name[n] != "-" {
		return t.name[n]
	}
	return "syscall_" + strconv.FormatUint(uint64(nr), 10)
}

// The calls written down as SystemCall events when the configuration does not say which. They are
// calls that change something about the system or reach into its secrets, that few programs make, and
// that have no event type of their own.
var defaultSyscalls = []string{"acct", "add_key", "create_module", "fanotify_init", "ioperm", "iopl", "kcmp", "keyctl", "lookup_dcookie", "modify_ldt",
	"mount_setattr", "move_pages", "nfsservctl", "open_tree", "perf_event_open", "personality", "pidfd_getfd", "quotactl", "quotactl_fd", "reboot",
	"request_key", "swapoff", "swapon", "syslog", "uselib", "userfaultfd", "vm86", "vm86old"}

// How many arguments a call has, for the ones above and others somebody may ask for. What lies in the
// registers behind the last one is left over from earlier and says nothing.
var sysArgs = map[string]int{"acct": 1, "add_key": 5, "create_module": 2, "fanotify_init": 2, "ioperm": 3, "iopl": 1, "kcmp": 5, "keyctl": 5, "lookup_dcookie": 3,
	"modify_ldt": 3, "mount_setattr": 5, "move_pages": 6, "nfsservctl": 3, "open_tree": 3, "perf_event_open": 5, "personality": 1, "pidfd_getfd": 3, "quotactl": 4,
	"quotactl_fd": 4, "reboot": 4, "request_key": 4, "swapoff": 1, "swapon": 2, "syslog": 3, "uselib": 1, "userfaultfd": 1, "vm86": 2, "vm86old": 1,
	"capset": 2, "prctl": 5, "mprotect": 3, "seccomp": 3, "setrlimit": 2, "prlimit64": 4, "setpriority": 3, "sched_setscheduler": 3, "sched_setaffinity": 3,
	"fanotify_mark": 5, "inotify_add_watch": 3, "fsopen": 2, "fsconfig": 5, "fsmount": 3, "fspick": 3, "pidfd_open": 2, "process_madvise": 5, "chdir": 1, "fchdir": 1,
	"memfd_create": 2, "accept": 3, "accept4": 4, "init_module": 3, "finit_module": 3, "kexec_load": 4, "kexec_file_load": 5, "bpf": 3,
	"io_uring_setup": 2, "kill": 2, "setsid": 0, "setpgid": 2, "setgroups": 2, "mlockall": 1, "sync": 0, "vhangup": 0, "umask": 1, "socketpair": 4, "shmget": 3, "shmat": 3, "msgget": 2, "semget": 3}

// sysEvents says which event types come from a call that the kernel side has a handler for, by its class.
// It answers two questions: what the "syscalls" entry of the configuration cannot be used for, and
// what stands for an audit rule (auditrules.go).
func sysEvents(call string) []string {
	cls, ok := sysClass[call]
	if !ok {
		switch call { // calls that other programs than the one at the end of a system call see
		case "fork", "vfork", "clone", "clone3", "exit", "exit_group":
			return []string{"ProcessCreated", "ProcessExited"}
		case "sendto", "sendmsg", "sendmmsg":
			return []string{"ConnectionSuccess", "DnsQuery"}
		}
		return nil
	}
	switch cls {
	case YE_SC_OPEN, YE_SC_OPENAT, YE_SC_OPENAT2, YE_SC_CREAT:
		return []string{"FileCreated", "FileModified", "SensitiveFileRead", "FileRead", "RawDeviceOpened"}
	case YE_SC_OPENHANDLE:
		return []string{"FileOpenedByHandle", "FileCreated", "FileModified", "SensitiveFileRead", "FileRead", "RawDeviceOpened"}
	case YE_SC_UNLINK:
		return []string{"FileDeleted"}
	case YE_SC_UNLINKAT:
		return []string{"FileDeleted", "DirectoryDeleted"}
	case YE_SC_MKDIR, YE_SC_MKDIRAT:
		return []string{"DirectoryCreated"}
	case YE_SC_RMDIR:
		return []string{"DirectoryDeleted"}
	case YE_SC_MKNOD, YE_SC_MKNODAT, YE_SC_LINK, YE_SC_LINKAT, YE_SC_SYMLINK, YE_SC_SYMLINKAT:
		return []string{"FileCreated"}
	case YE_SC_TRUNCATE, YE_SC_FTRUNCATE, YE_SC_TRUNCATE64, YE_SC_FTRUNCATE64:
		return []string{"FileModified"}
	case YE_SC_RENAME, YE_SC_RENAMEAT, YE_SC_RENAMEAT2:
		return []string{"FileRenamed"}
	case YE_SC_CHMOD, YE_SC_FCHMOD, YE_SC_FCHMODAT:
		return []string{"FileModeChanged"}
	case YE_SC_CHOWN, YE_SC_FCHOWN, YE_SC_FCHOWNAT:
		return []string{"FileOwnerChanged"}
	case YE_SC_SETXATTR, YE_SC_FSETXATTR, YE_SC_SETXATTRAT:
		return []string{"FileAttributesChanged", "FileCapabilitiesChanged"}
	case YE_SC_RMXATTR, YE_SC_FRMXATTR, YE_SC_RMXATTRAT, YE_SC_SETATTR:
		return []string{"FileAttributesChanged"}
	case YE_SC_IOCTL:
		return []string{"FileAttributesChanged", "TerminalInputInjected"}
	case YE_SC_UTIMENSAT, YE_SC_UTIMENSAT64, YE_SC_UTIMES, YE_SC_FUTIMESAT, YE_SC_UTIME:
		return []string{"FileTimesChanged"}
	case YE_SC_EXEC, YE_SC_EXECAT:
		return []string{"ProcessCreated"}
	case YE_SC_CONNECT:
		return []string{"ConnectionSuccess", "ConnectionFailed", "UnixSocketConnected"}
	case YE_SC_ACCEPT:
		return []string{"InboundConnectionAccepted"}
	case YE_SC_LISTEN, YE_SC_BIND:
		return []string{"ListeningConnectionCreated"}
	case YE_SC_SOCKETCALL:
		return []string{"ConnectionSuccess", "ConnectionFailed", "InboundConnectionAccepted", "ListeningConnectionCreated", "RawSocketCreated"}
	case YE_SC_MEMFD:
		return []string{"MemfdCreated"}
	case YE_SC_PTRACE:
		return []string{"ProcessTraced"}
	case YE_SC_SETID, YE_SC_SETFSID:
		return []string{"CredentialsChanged"}
	case YE_SC_BPF:
		return []string{"BpfProgramLoaded"}
	case YE_SC_MODLOAD:
		return []string{"KernelModuleLoaded"}
	}
	if a := opAction[cls]; a != "" {
		return []string{a}
	}
	return nil
}

// refusedEvent is the event type for a call the kernel refused.
func refusedEvent(call string) string {
	cls, ok := sysClass[call]
	switch {
	case !ok || cls == YE_SC_SETFSID || cls == YE_SC_LISTEN:
		return ""
	case cls == YE_SC_MEMFD || cls == YE_SC_PTRACE || cls == YE_SC_SETID || cls == YE_SC_BPF || cls == YE_SC_ACCEPT || cls == YE_SC_BIND || cls == YE_SC_CONNECT ||
		cls == YE_SC_SOCKETCALL || cls == YE_SC_MODLOAD || cls == YE_SC_OPENHANDLE || cls >= YE_SC_OP_FIRST:
		return "OperationDenied"
	}
	return "FileAccessDenied"
}

// syscallList is the "syscalls" entry of the configuration: the calls to write down as they are.
type syscallList struct {
	names          []string
	native, compat []int
	warn           []string
}

// newSyscallList takes the names. "default" stands for the built-in list, and a name with ! in front
// is left out of it. A call that has an event type of its own is not taken: it would be written twice,
// or not at all where that type is switched off.
func newSyscallList(list []string) (*syscallList, error) {
	l := &syscallList{}
	not := map[string]bool{}
	for _, n := range list {
		if v, ok := strings.CutPrefix(n, "!"); ok {
			not[v] = true
		}
	}
	add := func(n string, given bool) error {
		nat, com := sysNative().nr[n], sysCompat().nr[n]
		if len(nat)+len(com) == 0 {
			if !given {
				return nil // one of the built-in list that this architecture does not have
			}
			if other := newSysTable(sysAmd64 + " " + sysArm64 + " " + sys386 + " " + sysArm); len(other.nr[n]) > 0 {
				l.warn = append(l.warn, fmt.Sprintf("syscalls: there is no %s on this architecture", n))
				return nil
			}
			return fmt.Errorf("syscalls: the kernel has no call named %q", n)
		}
		if ev := sysEvents(n); len(ev) > 0 {
			l.warn = append(l.warn, fmt.Sprintf("syscalls: %s has events of its own (%s) and is not written as SystemCall as well", n, strings.Join(ev, ", ")))
			return nil
		}
		if !not[n] && !slices.Contains(l.names, n) {
			l.names = append(l.names, n)
			l.native, l.compat = append(l.native, nat...), append(l.compat, com...)
		}
		return nil
	}
	for _, n := range list {
		switch {
		case n == "default":
			for _, d := range defaultSyscalls {
				if err := add(d, false); err != nil {
					return nil, err
				}
			}
		case strings.HasPrefix(n, "!"):
			if v := n[1:]; len(sysNative().nr[v])+len(sysCompat().nr[v]) == 0 && !slices.Contains(defaultSyscalls, v) {
				return nil, fmt.Errorf("syscalls: the kernel has no call named %q", v)
			}
		default:
			if err := add(n, true); err != nil {
				return nil, err
			}
		}
	}
	if len(l.native) > maxNamedCalls || len(l.compat) > maxNamedCalls {
		return nil, fmt.Errorf("syscalls: %d calls, and %d is the most", max(len(l.native), len(l.compat)), maxNamedCalls)
	}
	sort.Strings(l.names)
	return l, nil
}

// maxNamedCalls is what ye-kern takes (others[] in ye-kern.c).
const maxNamedCalls = 512

// args is the list as ye-kern takes it.
func (l *syscallList) args() []string {
	var out []string
	if l == nil {
		return nil
	}
	join := func(v []int) string {
		s := make([]string, len(v))
		for i, n := range v {
			s[i] = strconv.Itoa(n)
		}
		return strings.Join(s, ",")
	}
	if len(l.native) > 0 {
		out = append(out, "--syscalls", join(l.native))
	}
	if len(l.compat) > 0 {
		out = append(out, "--syscalls32", join(l.compat))
	}
	return out
}

// The error numbers by name (include/uapi/asm-generic/errno-base.h and errno.h).
var errnoNames = strings.Fields(`- EPERM ENOENT ESRCH EINTR EIO ENXIO E2BIG ENOEXEC EBADF ECHILD EAGAIN ENOMEM EACCES EFAULT ENOTBLK EBUSY EEXIST EXDEV ENODEV
ENOTDIR EISDIR EINVAL ENFILE EMFILE ENOTTY ETXTBSY EFBIG ENOSPC ESPIPE EROFS EMLINK EPIPE EDOM ERANGE EDEADLK ENAMETOOLONG ENOLCK ENOSYS ENOTEMPTY ELOOP -
ENOMSG EIDRM ECHRNG EL2NSYNC EL3HLT EL3RST ELNRNG EUNATCH ENOCSI EL2HLT EBADE EBADR EXFULL ENOANO EBADRQC EBADSLT - EBFONT ENOSTR ENODATA ETIME ENOSR
ENONET ENOPKG EREMOTE ENOLINK EADV ESRMNT ECOMM EPROTO EMULTIHOP EDOTDOT EBADMSG EOVERFLOW ENOTUNIQ EBADFD EREMCHG ELIBACC ELIBBAD ELIBSCN ELIBMAX ELIBEXEC
EILSEQ ERESTART ESTRPIPE EUSERS ENOTSOCK EDESTADDRREQ EMSGSIZE EPROTOTYPE ENOPROTOOPT EPROTONOSUPPORT ESOCKTNOSUPPORT EOPNOTSUPP EPFNOSUPPORT EAFNOSUPPORT
EADDRINUSE EADDRNOTAVAIL ENETDOWN ENETUNREACH ENETRESET ECONNABORTED ECONNRESET ENOBUFS EISCONN ENOTCONN ESHUTDOWN ETOOMANYREFS ETIMEDOUT ECONNREFUSED
EHOSTDOWN EHOSTUNREACH EALREADY EINPROGRESS ESTALE EUCLEAN ENOTNAM ENAVAIL EISNAM EREMOTEIO EDQUOT ENOMEDIUM EMEDIUMTYPE ECANCELED ENOKEY EKEYEXPIRED EKEYREVOKED
EKEYREJECTED EOWNERDEAD ENOTRECOVERABLE ERFKILL EHWPOISON`)

// errnoText is the name of an error number, "" when it has none.
func errnoText(n int64) string {
	if n > 0 && n < int64(len(errnoNames)) && errnoNames[n] != "-" {
		return errnoNames[n]
	}
	return ""
}

// The signals by number (include/uapi/asm-generic/signal.h; x86 and ARM have the same numbers).
var signalNames = strings.Fields(`- SIGHUP SIGINT SIGQUIT SIGILL SIGTRAP SIGABRT SIGBUS SIGFPE SIGKILL SIGUSR1 SIGSEGV SIGUSR2 SIGPIPE SIGALRM SIGTERM SIGSTKFLT
SIGCHLD SIGCONT SIGSTOP SIGTSTP SIGTTIN SIGTTOU SIGURG SIGXCPU SIGXFSZ SIGVTALRM SIGPROF SIGWINCH SIGIO SIGPWR SIGSYS`)

func signalName(n int64) string {
	if n > 0 && n < int64(len(signalNames)) {
		return signalNames[n]
	}
	return ""
}
