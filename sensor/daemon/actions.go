// actions.go: every event type the sensor can write, in one table.
//
// The table answers four questions that used to be answered in four places: which module an
// event type belongs to, which kernel program and which record kind it comes from, whether a
// profile has it switched on, and therefore what ye-kern is told to leave out. An event type
// that is switched off is switched off in the kernel wherever that is possible: the programs
// are loaded without the code for it, so it costs nothing at all.
package main

import (
	"fmt"
	"sort"
	"strings"
)

// The profiles, from little to much. A profile is only a set of defaults: every event type can
// be switched on or off by itself in the configuration file.
const (
	profMinimal  = iota // what most detections need, for hosts where every event counts
	profBalanced        // what most hunting needs, with the bulk left out
	profVerbose         // the default: everything the sensor can see, with all its details
	profNever           // not in any profile: only when asked for by name
)

var profileNames = []string{"minimal", "balanced", "verbose"}

const defaultProfile = "verbose"

// actionDef is one event type, or one half of an event type that has two sources (a name with
// a dot: "ConnectionSuccess.Udp" is switched like an event type and written as
// ConnectionSuccess).
type actionDef struct {
	name    string
	module  string
	prog    string   // the kernel program that produces it: "ye_udp4" stands for both UDP programs; "audit" for the audit messages; "" for the daemon
	profile int      // the smallest profile that has it on
	kinds   []uint8  // the record kinds it is written from
	classes []uint32 // for YE_K_SYSOP: the system call classes that lead to it
}

// written is the ActionType the event carries.
func (a *actionDef) written() string {
	n, _, _ := strings.Cut(a.name, ".")
	return n
}

// actionTable lists the event types in the order of the documentation. SensorHeartbeat and
// SensorDropped are not in it: they cannot be switched off, filtered or reshaped away.
var actionTable = []actionDef{
	{"ProcessCreated", "process", "ye_exec", profMinimal, []uint8{YE_K_EXEC}, nil},
	{"ProcessExited", "process", "ye_exit", profBalanced, []uint8{YE_K_EXIT}, nil},

	{"FileCreated", "file", "ye_sys_exit", profMinimal, []uint8{YE_K_FILE_CREATE, YE_K_FILE_LINK, YE_K_FILE_SYMLINK, YE_K_FILE_NODE}, nil},
	{"FileModified", "file", "ye_sys_exit", profBalanced, []uint8{YE_K_FILE_WRITE}, nil},
	{"FileDeleted", "file", "ye_sys_exit", profBalanced, []uint8{YE_K_FILE_DELETE}, nil},
	{"FileRenamed", "file", "ye_sys_exit", profBalanced, []uint8{YE_K_FILE_RENAME}, nil},
	{"FileModeChanged", "file", "ye_sys_exit", profMinimal, []uint8{YE_K_FILE_CHMOD}, nil},
	{"FileOwnerChanged", "file", "ye_sys_exit", profVerbose, []uint8{YE_K_FILE_CHOWN}, nil},
	{"FileCapabilitiesChanged", "file", "ye_sys_exit", profMinimal, []uint8{YE_K_FILE_CAPS}, nil},
	{"FileAttributesChanged", "file", "ye_sys_exit", profBalanced, []uint8{YE_K_FILE_ATTR}, nil},
	{"FileTimesChanged", "file", "ye_sys_exit", profVerbose, []uint8{YE_K_FILE_TIMES}, nil}, // every tar, cp -p and package does it
	{"DirectoryCreated", "file", "ye_sys_exit", profVerbose, []uint8{YE_K_DIR}, nil},
	{"DirectoryDeleted", "file", "ye_sys_exit", profVerbose, []uint8{YE_K_RMDIR}, nil},
	{"SensitiveFileRead", "file", "ye_sys_exit", profMinimal, []uint8{YE_K_FILE_SENS}, nil},
	{"FileRead", "file", "ye_sys_exit", profNever, []uint8{YE_K_FILE_READ}, nil}, // every file every process opens
	{"RawDeviceOpened", "file", "ye_sys_exit", profBalanced, []uint8{YE_K_RAWDEV}, nil},
	{"FileAccessDenied", "file", "ye_sys_exit", profBalanced, []uint8{YE_K_FILE_DENIED}, nil},

	{"ConnectionSuccess", "network", "ye_tcp_state", profMinimal, []uint8{YE_K_TCP_CONNECT}, nil},
	{"ConnectionSuccess.Udp", "network", "ye_udp4", profBalanced, []uint8{YE_K_UDP}, nil},
	{"ConnectionFailed", "network", "ye_tcp_state", profBalanced, []uint8{YE_K_TCP_FAIL}, nil},
	{"ListeningConnectionCreated", "network", "ye_tcp_state", profMinimal, []uint8{YE_K_TCP_LISTEN}, nil},
	{"ListeningConnectionCreated.Udp", "network", "ye_sys_exit", profBalanced, []uint8{YE_K_UDP_BIND}, nil},
	{"InboundConnectionAccepted", "network", "ye_sys_exit", profMinimal, []uint8{YE_K_TCP_ACCEPT}, nil},
	{"DnsQuery", "network", "ye_udp4", profBalanced, []uint8{YE_K_DNS}, nil},

	{"UnixSocketConnected", "kernel", "ye_sys_exit", profMinimal, []uint8{YE_K_SYSOP}, []uint32{YE_SC_UNIXCONN}},
	{"MemfdCreated", "kernel", "ye_sys_exit", profMinimal, []uint8{YE_K_MEMFD}, nil},
	{"ProcessTraced", "kernel", "ye_sys_exit", profMinimal, []uint8{YE_K_PTRACE}, nil},
	{"ProcessMemoryWritten", "kernel", "ye_sys_exit", profMinimal, []uint8{YE_K_SYSOP}, []uint32{YE_SC_VMWRITE}},
	{"ProcessMemoryRead", "kernel", "ye_sys_exit", profMinimal, []uint8{YE_K_SYSOP}, []uint32{YE_SC_VMREAD}},
	{"ProcessSignaled", "kernel", "ye_sys_exit", profBalanced, []uint8{YE_K_SYSOP}, []uint32{YE_SC_KILL, YE_SC_TGKILL, YE_SC_TKILL, YE_SC_PIDFDKILL}},
	{"TerminalInputInjected", "kernel", "ye_sys_exit", profMinimal, []uint8{YE_K_SYSOP}, []uint32{YE_SC_TIOCSTI}},
	{"FileOpenedByHandle", "kernel", "ye_sys_exit", profBalanced, []uint8{YE_K_SYSOP}, []uint32{YE_SC_HANDLE}},
	{"CredentialsChanged", "kernel", "ye_sys_exit", profBalanced, []uint8{YE_K_CRED}, nil},
	{"BpfProgramLoaded", "kernel", "ye_sys_exit", profMinimal, []uint8{YE_K_BPF_LOAD}, nil},
	{"KernelModuleLoaded", "kernel", "ye_kmod", profMinimal, []uint8{YE_K_KMOD}, nil},
	{"KernelModuleUnloaded", "kernel", "ye_sys_exit", profMinimal, []uint8{YE_K_SYSOP}, []uint32{YE_SC_DELMOD}},
	{"KexecLoaded", "kernel", "ye_sys_exit", profMinimal, []uint8{YE_K_SYSOP}, []uint32{YE_SC_KEXEC}},
	{"FileSystemMounted", "kernel", "ye_sys_exit", profBalanced, []uint8{YE_K_SYSOP}, []uint32{YE_SC_MOUNT, YE_SC_MOVE_MOUNT}},
	{"FileSystemUnmounted", "kernel", "ye_sys_exit", profVerbose, []uint8{YE_K_SYSOP}, []uint32{YE_SC_UMOUNT}},
	{"NamespaceChanged", "kernel", "ye_sys_exit", profBalanced, []uint8{YE_K_SYSOP}, []uint32{YE_SC_SETNS, YE_SC_UNSHARE, YE_SC_CLONENS}},
	{"RootDirectoryChanged", "kernel", "ye_sys_exit", profBalanced, []uint8{YE_K_SYSOP}, []uint32{YE_SC_CHROOT, YE_SC_PIVOT}},
	{"RawSocketCreated", "kernel", "ye_sys_exit", profMinimal, []uint8{YE_K_SYSOP}, []uint32{YE_SC_RAWSOCK}},
	{"IoUringCreated", "kernel", "ye_sys_exit", profBalanced, []uint8{YE_K_SYSOP}, []uint32{YE_SC_URING}},
	{"SystemTimeChanged", "kernel", "ye_sys_exit", profMinimal, []uint8{YE_K_SYSOP}, []uint32{YE_SC_SETTIME, YE_SC_ADJTIME, YE_SC_CLOCKADJ}},
	{"HostnameChanged", "kernel", "ye_sys_exit", profMinimal, []uint8{YE_K_SYSOP}, []uint32{YE_SC_SETHOSTNAME, YE_SC_SETDOMAIN}},
	{"SystemCall", "kernel", "ye_sys_exit", profBalanced, []uint8{YE_K_SYSOP}, []uint32{YE_SC_OTHER}}, // the calls named under "syscalls" in the configuration
	{"OperationDenied", "kernel", "ye_sys_exit", profBalanced, []uint8{YE_K_OP_DENIED}, nil},

	{"LogonSuccess", "logon", "", profMinimal, nil, nil}, // without audit messages it is taken from the session id of the first program
	{"LoginUidSet", "logon", "", profMinimal, nil, nil},  // a process that gave itself a login id without being root
	{"LogonFailed", "logon", "audit", profMinimal, nil, nil},
	{"LogonSessionEnded", "logon", "audit", profVerbose, nil, nil},
	{"PasswordChangeAttempt", "logon", "audit", profMinimal, nil, nil},
	{"UserAccountCreated", "logon", "audit", profMinimal, nil, nil},
	{"UserAccountDeleted", "logon", "audit", profMinimal, nil, nil},
	{"UserAccountModified", "logon", "audit", profMinimal, nil, nil},
	{"UserAccountAddedToLocalGroup", "logon", "audit", profMinimal, nil, nil},
	{"UserAccountRemovedFromLocalGroup", "logon", "audit", profMinimal, nil, nil},
	{"SecurityGroupCreated", "logon", "audit", profMinimal, nil, nil},
	{"SecurityGroupDeleted", "logon", "audit", profMinimal, nil, nil},

	// What the kernel and systemd themselves report to the audit system (policy.go).
	{"ServiceStarted", "logon", "audit", profBalanced, nil, nil},
	{"ServiceStopped", "logon", "audit", profBalanced, nil, nil},
	{"SecurityPolicyDenied", "logon", "audit", profMinimal, nil, nil},
	{"SecurityPolicyChanged", "logon", "audit", profMinimal, nil, nil},
	{"AuditConfigChanged", "logon", "audit", profMinimal, nil, nil},
	{"FirewallRulesChanged", "logon", "audit", profMinimal, nil, nil},
	{"PromiscuousModeChanged", "logon", "audit", profMinimal, nil, nil},
}

// neverFiltered are the event types about the sensor itself. A sensor that could be told to
// keep quiet about its own losses could not be trusted about anything else.
func neverFiltered(action string) bool {
	return action == "SensorHeartbeat" || action == "SensorDropped"
}

// actionNames lists the names the configuration may use, sorted.
func actionNames() []string {
	out := make([]string, 0, len(actionTable))
	for i := range actionTable {
		out = append(out, actionTable[i].name)
	}
	sort.Strings(out)
	return out
}

// actionIndex numbers the event types as they are written, so that what happens to every event is a look
// into a list and not one into a table of names: the filters, the repeats, the switches and the
// counts all go by it. The two halves of a type with a UDP part of its own have one number.
var actionIndex, actionWritten = func() (map[string]int, []string) {
	m := map[string]int{}
	var list []string
	for _, n := range append([]string{"SensorHeartbeat", "SensorDropped"}, actionsWritten()...) {
		if _, dup := m[n]; !dup {
			m[n] = len(list)
			list = append(list, n)
		}
	}
	return m, list
}()

// The numbers of the two types about the sensor itself.
const (
	actHeartbeat = iota
	actDropped
	actFirst // the others begin here
)

func actionsWritten() []string {
	out := make([]string, 0, len(actionTable))
	for i := range actionTable {
		out = append(out, actionTable[i].written())
	}
	return out
}

// opAction is the ActionType of a rare system call, by its class.
var opAction = func() map[uint32]string {
	m := map[uint32]string{}
	for i := range actionTable {
		for _, c := range actionTable[i].classes {
			m[c] = actionTable[i].written()
		}
	}
	return m
}()

// switches says which event types are on. It is made once at start and does not change.
type switches struct {
	profile string
	on      map[string]bool // by the name in actionTable
	list    [2][]bool       // the same by number (actionIndex); the second one for the UDP halves
}

// index makes the list from the names.
func (sw *switches) index() {
	for h := range sw.list {
		sw.list[h] = make([]bool, len(actionWritten))
		for i, n := range actionWritten {
			on := sw.on[n]
			if v, ok := sw.on[n+".Udp"]; ok && h == 1 {
				on = v
			}
			sw.list[h][i] = on || i < actFirst
		}
	}
}

// newSwitches takes the defaults of a profile and applies the changes on top of it.
func newSwitches(profile string, changes map[string]bool) (*switches, error) {
	level := -1
	for i, n := range profileNames {
		if n == profile {
			level = i
		}
	}
	if level < 0 {
		return nil, fmt.Errorf("unknown profile %q (the profiles are %s)", profile, strings.Join(profileNames, ", "))
	}
	sw := &switches{profile: profile, on: make(map[string]bool, len(actionTable))}
	for i := range actionTable {
		sw.on[actionTable[i].name] = actionTable[i].profile <= level
	}
	names := make([]string, 0, len(changes))
	for n := range changes {
		names = append(names, n)
	}
	sort.Strings(names) // so that the same mistake gives the same message every time
	for _, n := range names {
		if _, ok := sw.on[n]; !ok {
			if neverFiltered(n) {
				return nil, fmt.Errorf("%s cannot be switched: it is how the sensor reports on itself", n)
			}
			return nil, fmt.Errorf("unknown event type %q (they are: %s)", n, strings.Join(actionNames(), ", "))
		}
		sw.on[n] = changes[n]
	}
	sw.index()
	return sw, nil
}

// kernMasks is what ye-kern is told: the record kinds that are wanted (one bit each) and the
// classes of rare system calls that are not (one bit each, counted from YE_SC_OP_FIRST). The process kinds are always
// wanted, because the process table is built from them; whether ProcessExited is written is
// then decided here and not in the kernel.
func (sw *switches) kernMasks() (kinds, skip uint64) {
	kinds = 1<<YE_K_EXEC | 1<<YE_K_EXIT | 1<<YE_K_FORK | 1<<YE_K_SNAP | 1<<YE_K_NOTICE
	for i := range actionTable {
		a := &actionTable[i]
		if sw.on[a.name] {
			for _, k := range a.kinds {
				kinds |= 1 << k
			}
			continue
		}
		for _, c := range a.classes {
			skip |= 1 << (c - YE_SC_OP_FIRST)
		}
	}
	return kinds, skip
}

// off lists the event types that are switched off, for the heartbeat: a reader of the table can
// then tell an event type that never happened from one that was not looked for.
func (sw *switches) off(modules string) string {
	if sw == nil {
		return ""
	}
	want := moduleSet(modules)
	var out []string
	for i := range actionTable {
		if a := &actionTable[i]; want[a.module] && !sw.on[a.name] {
			out = append(out, a.name)
		}
	}
	return strings.Join(out, ",")
}

// moduleSet turns a list of modules into a set.
func moduleSet(modules string) map[string]bool {
	m := map[string]bool{}
	for _, n := range strings.Split(normModules(modules), ",") {
		m[n] = true
	}
	return m
}
