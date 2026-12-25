// ops.go: the event types that need a look inside: DNS queries, file capabilities, the rare system
// calls that change the system itself or reach into other processes (mounts, namespaces, the clock,
// modules, signals), and the calls the kernel refused.
package main

import (
	"path"
	"strconv"
	"strings"
)

// ---- DNS --------------------------------------------------------------------------------

// The query types worth a name (https://www.iana.org/assignments/dns-parameters). Any other is
// written as TYPE and its number, the form RFC 3597 gives unknown types.
var dnsTypes = map[uint16]string{1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR", 13: "HINFO", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV",
	35: "NAPTR", 41: "OPT", 43: "DS", 44: "SSHFP", 48: "DNSKEY", 52: "TLSA", 64: "SVCB", 65: "HTTPS", 251: "IXFR", 252: "AXFR", 255: "ANY", 257: "CAA"}

// lowerASCII turns A to Z into a to z and leaves every other byte alone: in DNS only those are the same,
// and what strings.ToLower makes of bytes that are not UTF-8 has lost them.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// dnsQuestion reads the first question of a DNS message: the name in lower case without the last
// dot, and the type. Upper and lower case mean the same in DNS and some resolvers mix them on
// purpose, so a name is written in one form or a query for it would never match. cut reports
// that the message ended inside the name: the kernel programs keep 255 bytes of it.
//
// The bytes come from the process and can be anything. A label is taken as it is, except for a
// dot inside one, which is written as \. so that it cannot pass for a separator. The encoder
// deals with what is not text.
func dnsQuestion(b []byte) (name, qtype string, cut, ok bool) {
	if len(b) < 13 {
		return "", "", false, false
	}
	var sb strings.Builder
	i := 12
	for {
		if i >= len(b) {
			return lowerASCII(sb.String()), "", true, sb.Len() > 0
		}
		n := int(b[i])
		i++
		if n == 0 {
			break
		}
		if n > 63 { // a pointer or a reserved form: not something a query's name has
			return "", "", false, false
		}
		if i+n > len(b) {
			n = len(b) - i
		}
		if sb.Len() > 0 {
			sb.WriteByte('.')
		}
		for _, c := range b[i : i+n] {
			if c == '.' {
				sb.WriteByte('\\')
			}
			sb.WriteByte(c)
		}
		i += n
	}
	name = lowerASCII(sb.String())
	if name == "" {
		name = "."
	}
	if i+2 <= len(b) {
		t := uint16(b[i])<<8 | uint16(b[i+1])
		if qtype = dnsTypes[t]; qtype == "" {
			qtype = "TYPE" + strconv.Itoa(int(t))
		}
	}
	return name, qtype, false, true
}

// ---- file capabilities ------------------------------------------------------------------

// The capabilities by number (include/uapi/linux/capability.h, up to Linux 5.9, the last that
// added one).
var capNames = []string{"chown", "dac_override", "dac_read_search", "fowner", "fsetid", "kill", "setgid", "setuid", "setpcap", "linux_immutable",
	"net_bind_service", "net_broadcast", "net_admin", "net_raw", "ipc_lock", "ipc_owner", "sys_module", "sys_rawio", "sys_chroot", "sys_ptrace",
	"sys_pacct", "sys_admin", "sys_boot", "sys_nice", "sys_resource", "sys_time", "sys_tty_config", "mknod", "lease", "audit_write", "audit_control",
	"setfcap", "mac_override", "mac_admin", "syslog", "wake_alarm", "block_suspend", "audit_read", "perfmon", "bpf", "checkpoint_restore"}

// capList names the bits of a set, the way setcap(8) writes them.
func capList(set uint64) string {
	var out []string
	for i := 0; i < 64; i++ {
		if set&(1<<i) == 0 {
			continue
		}
		if i < len(capNames) {
			out = append(out, "cap_"+capNames[i])
		} else {
			out = append(out, "cap_"+strconv.Itoa(i))
		}
	}
	return strings.Join(out, ",")
}

// fileCaps reads the value of a security.capability attribute: a word with the revision and the
// effective flag, then the permitted and inheritable sets in one or two halves.
func fileCaps(b []byte) (permitted, inheritable uint64, effective, ok bool) {
	if len(b) < 12 {
		return
	}
	magic := le.Uint32(b[0:4])
	permitted, inheritable = uint64(le.Uint32(b[4:8])), uint64(le.Uint32(b[8:12]))
	switch magic >> 24 {
	case 1:
	case 2, 3:
		if len(b) < 20 {
			return 0, 0, false, false
		}
		permitted |= uint64(le.Uint32(b[12:16])) << 32
		inheritable |= uint64(le.Uint32(b[16:20])) << 32
	default:
		return 0, 0, false, false
	}
	return permitted, inheritable, magic&1 != 0, true
}

// ---- the rare system calls ----------------------------------------------------------------

type bitName = struct {
	bit  uint64
	name string
}

// flagNames writes the bits of a value that have a name, and what is left as a number.
func flagNames(v uint64, names []bitName) string {
	var out []string
	for _, n := range names {
		if v&n.bit != 0 {
			out = append(out, n.name)
			v &^= n.bit
		}
	}
	if v != 0 {
		out = append(out, "0x"+strconv.FormatUint(v, 16))
	}
	return strings.Join(out, ",")
}

// mount(2), include/uapi/linux/mount.h. MS_SILENT and what follows it there say nothing a reader needs.
var mountFlags = []bitName{{1, "ro"}, {2, "nosuid"}, {4, "nodev"}, {8, "noexec"}, {32, "remount"}, {4096, "bind"}, {8192, "move"}, {16384, "rec"}}

const (
	msSilent      = 1 << 15
	msPropagation = 1<<17 | 1<<18 | 1<<19 | 1<<20 // unbindable, private, slave, shared
	msOther       = 16 | 64 | 128 | 256 | 1024 | 2048 | 1<<21 | 1<<23 | 1<<24 | 1<<25
)

// The CLONE_NEW* flags of unshare(2), setns(2) and clone(2), include/uapi/linux/sched.h.
var nsFlags = []bitName{{0x80, "time"}, {0x20000, "mnt"}, {0x02000000, "cgroup"}, {0x04000000, "uts"}, {0x08000000, "ipc"},
	{0x10000000, "user"}, {0x20000000, "pid"}, {0x40000000, "net"}}

var sockFamily = map[uint64]string{1: "AF_UNIX", 2: "AF_INET", 10: "AF_INET6", 16: "AF_NETLINK", 17: "AF_PACKET", 38: "AF_ALG", 40: "AF_VSOCK"}
var clockName = map[uint64]string{0: "CLOCK_REALTIME", 11: "CLOCK_TAI"}

// The commands of bpf(2) and the requests of ptrace(2) that a refusal is likely to be about.
var bpfCommands = strings.Fields(`MAP_CREATE MAP_LOOKUP_ELEM MAP_UPDATE_ELEM MAP_DELETE_ELEM MAP_GET_NEXT_KEY PROG_LOAD OBJ_PIN OBJ_GET PROG_ATTACH PROG_DETACH
PROG_TEST_RUN PROG_GET_NEXT_ID MAP_GET_NEXT_ID PROG_GET_FD_BY_ID MAP_GET_FD_BY_ID OBJ_GET_INFO_BY_FD PROG_QUERY RAW_TRACEPOINT_OPEN BTF_LOAD BTF_GET_FD_BY_ID TASK_FD_QUERY`)
var ptraceRequests = map[uint64]string{0: "PTRACE_TRACEME", 1: "PTRACE_PEEKTEXT", 2: "PTRACE_PEEKDATA", 3: "PTRACE_PEEKUSER", 4: "PTRACE_POKETEXT", 5: "PTRACE_POKEDATA",
	6: "PTRACE_POKEUSER", 16: "PTRACE_ATTACH", 0x4206: "PTRACE_SEIZE"}

// sysOp is one call as the kernel saw it (struct ye_op).
type sysOp struct {
	cls, nr uint32
	ret     int64
	arg     [6]uint64
	compat  bool
}

func (r *Record) op() (o sysOp, ok bool) {
	b, ok := r.bytes(YE_F_OP)
	if !ok || len(b) < 64 {
		return o, false
	}
	o = sysOp{cls: le.Uint32(b[0:4]), nr: le.Uint32(b[4:8]), ret: int64(le.Uint64(b[8:16])), compat: r.Flags&YE_FL_COMPAT != 0}
	for i := range o.arg {
		o.arg[i] = le.Uint64(b[16+i*8:])
	}
	return o, true
}

// result says how the call ended: Error with the name of the error, or Result with the number returned.
func (a *af) result(ret int64) {
	if ret > -4096 && ret < 0 {
		if n := errnoText(-ret); n != "" {
			a.S("Error", n)
		} else {
			a.I("Errno", -ret)
		}
		return
	}
	a.I("Result", ret)
}

// args adds the arguments of a call as they were passed, in hexadecimal: Arg0, Arg1 and so on.
func (a *af) args(o *sysOp, call string) {
	n, known := sysArgs[strings.TrimSuffix(call, "32")]
	if !known {
		n = len(o.arg)
	}
	for i := 0; i < n; i++ {
		a.H("Arg"+string(rune('0'+i)), o.arg[i])
	}
}

// onSysop writes the events of the rare system calls (YE_K_SYSOP). Which call it was says the
// class in the record, and the arguments are what the process passed.
func (s *Sensor) onSysop(r *Record) {
	o, ok := r.op()
	action := opAction[o.cls]
	if !ok || action == "" {
		s.cnt.decodeErr++
		return
	}
	t := s.clock.wall(r.TS)
	p := s.actor(r)
	e := s.begin(action, t)
	var a af
	if o.cls == YE_SC_OTHER { // a call the configuration names: as it is, whether it succeeded or not
		name := sysName(o.nr, o.compat)
		a.S("SystemCall", name)
		a.I("SystemCallNumber", int64(o.nr&^x32Bit))
		a.args(&o, name)
		a.result(o.ret)
	} else if !s.opDetail(e, &a, r, p, &o, false) {
		return
	}
	s.flagsAndActor(r, e, &a, p, t)
}

// onDenied writes what the kernel refused: FileAccessDenied for a call with a file in it, OperationDenied for
// any other. Operation is the name of the call. What is known about the thing it was meant for is in the
// same columns as in the event of a call that succeeds.
func (s *Sensor) onDenied(r *Record) {
	o, ok := r.op()
	if !ok {
		s.cnt.decodeErr++
		return
	}
	t := s.clock.wall(r.TS)
	p := s.actor(r)
	e := s.begin(actionOf(r.Kind), t)
	var a af
	a.S("Operation", sysName(o.nr, o.compat))
	a.result(o.ret)
	if r.Kind == YE_K_FILE_DENIED {
		if b, ok := r.bytes(YE_F_UPATH); ok && o.cls == YE_SC_CONNECT && o.arg[2] >= 2 && uint64(len(b)) > o.arg[2]-2 {
			r.f[YE_F_UPATH] = b[:o.arg[2]-2] // the name of a socket ends where the address does, with or without a zero
		}
		s.deniedFile(e, &a, r, &o)
	} else if !s.opDetail(e, &a, r, p, &o, true) {
		return
	}
	s.flagsAndActor(r, e, &a, p, t)
}

// deniedFile says what was asked for.
func (s *Sensor) deniedFile(e *Event, a *af, r *Record, o *sysOp) {
	if _, two := r.bytes(YE_F_UPATH2); two {
		old, ok, odd := userPath(r, YE_F_UPATH, YE_F_BASE)
		e.passed(a, r, YE_F_UPATH2, YE_F_BASE2)
		if o.cls == YE_SC_LINK || o.cls == YE_SC_LINKAT {
			a.S("HardLinkOf", old)
		} else {
			e.S("PreviousFileName", path.Base(old))
			e.S("PreviousFolderPath", old)
		}
		s.second(e, a, old, ok, odd)
		return
	}
	e.object(a, r)
	if ino, ok := r.inode(YE_F_PATH_INO); ok {
		e.S("FileMode", octal(ino.Mode))
		a.I("FileOwnerUid", int64(ino.UID))
	}
	mode := func(v uint64) { a.S("RequestedMode", octal(uint32(v))) }
	owner := func(uid, gid uint64, none uint32) {
		if v := uint32(uid); v != none {
			a.I("NewOwnerUid", int64(v))
		}
		if v := uint32(gid); v != none {
			a.I("NewOwnerGid", int64(v))
		}
	}
	open := func(v uint64) {
		a.S("RequestedAccess", [...]string{"read", "write", "read,write", "read,write"}[v&3])
		if s.raw {
			a.S("OpenFlags", openFlagText(v&0xffffffff))
		}
	}
	switch o.cls {
	case YE_SC_OPEN:
		open(o.arg[1])
	case YE_SC_OPENAT:
		open(o.arg[2])
	case YE_SC_CREAT:
		open(0x241) // O_CREAT, O_WRONLY and O_TRUNC, says creat(2)
	case YE_SC_EXEC, YE_SC_EXECAT:
		a.S("RequestedAccess", "execute")
	case YE_SC_CHMOD, YE_SC_FCHMOD, YE_SC_MKDIR:
		mode(o.arg[1])
	case YE_SC_FCHMODAT, YE_SC_MKDIRAT:
		mode(o.arg[2])
	case YE_SC_MKNOD, YE_SC_MKNODAT:
		v := o.arg[1]
		if o.cls == YE_SC_MKNODAT {
			v = o.arg[2]
		}
		if ty := fileType(uint32(v)); ty != "" {
			a.S("FileType", ty)
		}
		mode(v)
	case YE_SC_CHOWN, YE_SC_FCHOWN:
		owner(o.arg[1], o.arg[2], unsetID)
	case YE_SC_FCHOWNAT:
		owner(o.arg[2], o.arg[3], unsetID)
	case YE_SC_CHOWN16, YE_SC_FCHOWN16:
		owner(o.arg[1]&0xffff, o.arg[2]&0xffff, 0xffff)
	case YE_SC_TRUNCATE, YE_SC_FTRUNCATE:
		a.I("NewSize", int64(o.arg[1]))
	}
}

// opDetail says what one of the calls was about. denied: it was refused, and Operation is the name of the call
// already. false: there is nothing to report.
func (s *Sensor) opDetail(e *Event, a *af, r *Record, p *Proc, o *sysOp, denied bool) bool {
	arg := &o.arg
	op := func(name string) {
		if !denied {
			a.S("Operation", name)
		}
	}
	switch o.cls {
	case YE_SC_MOUNT, YE_SC_MOVE_MOUNT:
		// The kernel looks at the lower half, and drops MS_MGC_VAL, which old programs still pass.
		fl := uint64(uint32(arg[3]))
		if o.cls == YE_SC_MOVE_MOUNT {
			fl = 0 // the options went into calls before this one, and argument 3 is an address
			a.S("MountApi", "move_mount")
		}
		if fl&0xffff0000 == 0xc0ed0000 {
			fl &= 0xffff
		}
		if fl&msPropagation != 0 && fl&(32|4096|8192) == 0 {
			return false // changes who sees later mounts and mounts nothing: every container start has several
		}
		e.passed(a, r, YE_F_UPATH, YE_F_BASE)
		if src := r.str(YE_F_NAME); src != "" {
			a.S("MountSource", s.red.apply(src)) // for a network file system it can hold a password
		}
		if v := r.str(YE_F_FSTYPE); v != "" {
			a.S("FileSystemType", v)
		}
		if v := flagNames(fl&^(msSilent|msPropagation|msOther), mountFlags); v != "" {
			a.S("MountFlags", v)
		}
	case YE_SC_UMOUNT:
		e.passed(a, r, YE_F_UPATH, YE_F_BASE)
		if arg[1]&2 != 0 {
			a.T("Lazy") // MNT_DETACH
		}
	case YE_SC_SETNS:
		op("setns")
		if uint32(arg[1]) == 0 {
			a.S("Namespaces", "any") // whatever the descriptor stands for
			break
		}
		a.S("Namespaces", flagNames(uint64(uint32(arg[1])), nsFlags))
	case YE_SC_UNSHARE:
		op("unshare")
		a.S("Namespaces", flagNames(arg[0], nsFlags))
	case YE_SC_CLONENS:
		op("clone")
		a.S("Namespaces", flagNames(arg[0], nsFlags))
		s.target(a, uint32(arg[1])) // the new process
		if arg[2] != 0 {
			a.I("TargetTid", int64(uint32(arg[2]))) // it is only a thread
		}
	case YE_SC_CHROOT:
		op("chroot")
		if denied {
			e.passed(a, r, YE_F_UPATH, YE_F_BASE)
			break
		}
		pt, _ := r.path(YE_F_PATH)
		e.named(a, pt)
	case YE_SC_PIVOT:
		op("pivot_root")
		a.S("NewRoot", r.str(YE_F_NAME))
	case YE_SC_SETTIME, YE_SC_ADJTIME, YE_SC_CLOCKADJ:
		call := sysName(o.nr, o.compat)
		op(call)
		// Which clock is an argument of the calls named after it alone; settimeofday passes an address there.
		if strings.HasPrefix(call, "clock_") {
			if n := clockName[uint64(uint32(arg[0]))]; n != "" {
				a.S("Clock", n)
			}
		}
		if !denied && s.live {
			// How far the clock jumped: from what the sensor knew to what it reads now. The time of the event is the
			// one from before.
			before := s.clock.offset
			s.clock.sync()
			a.I("StepMilliseconds", (s.clock.offset-before)/1e6)
		}
	case YE_SC_SETHOSTNAME:
		a.S("NewHostname", r.str(YE_F_NAME))
	case YE_SC_SETDOMAIN:
		a.S("NewDomainName", r.str(YE_F_NAME)) // of NIS, not of DNS
	case YE_SC_URING:
		a.I("Entries", int64(uint32(arg[0])))
	case YE_SC_DELMOD:
		a.S("ModuleName", r.str(YE_F_NAME))
	case YE_SC_VMWRITE, YE_SC_VMREAD:
		// In a PID namespace of its own the caller's numbers are not the ones known here.
		foreign := r.Flags&YE_FL_PIDNS != 0
		if uint32(arg[0]) == p.Pid && !foreign {
			return false // its own memory
		}
		a.I("TargetPidArgument", int64(uint32(arg[0]))) // as passed, in the caller's pid namespace
		if !foreign {
			s.target(a, uint32(arg[0]))
		}
	case YE_SC_KILL, YE_SC_TGKILL, YE_SC_TKILL, YE_SC_PIDFDKILL:
		s.signal(a, r, o)
	case YE_SC_RAWSOCK:
		fam, ty, proto := uint32(arg[0]), uint32(arg[1])&0xf, uint32(arg[2])
		if n := sockFamily[uint64(fam)]; n != "" {
			a.S("Family", n)
		} else {
			a.I("FamilyId", int64(fam))
		}
		a.I("Type", int64(ty)) // 3: raw, 2 on AF_PACKET: without the link header, 10: the old packet type
		if fam == 17 {
			proto = (proto&0xff)<<8 | proto>>8&0xff // in network byte order on this family
		}
		a.I("SocketProtocol", int64(proto))
	case YE_SC_UNIXCONN, YE_SC_TIOCSTI, YE_SC_MODLOAD:
		// The socket, the terminal, the file the module was to come from.
		if pt, err := r.path(YE_F_PATH); err == nil && pt.Full != "" {
			if o.cls == YE_SC_UNIXCONN && !denied && !pt.odd() && r.Flags&YE_FL_USERNS == 0 && !s.watch.connects(pt.Full) {
				s.cnt.unwatched++ // the name was on the list and the path is not
				return false
			}
			e.named(a, pt)
		}
	case YE_SC_HANDLE, YE_SC_OPENHANDLE:
		if pt, err := r.path(YE_F_PATH); err == nil && pt.Full != "" {
			e.named(a, pt)
			s.inodeDetail(e, a, r, false)
		}
		a.S("OpenFlags", openFlagText(uint64(uint32(arg[2]))))
	case YE_SC_BIND, YE_SC_CONNECT:
		if sk, ok := r.sock(YE_F_SOCK); ok && o.cls == YE_SC_BIND {
			e.S("LocalIP", ipString(sk.Family, sk.LAddr))
			e.I("LocalPort", int64(sk.LPort))
		} else if ok {
			e.S("RemoteIP", ipString(sk.Family, sk.RAddr))
			e.I("RemotePort", int64(sk.RPort))
		}
	case YE_SC_PTRACE:
		if n := ptraceRequests[arg[0]]; n != "" {
			a.S("Request", n)
		} else {
			a.H("RequestNumber", arg[0])
		}
		if arg[0] != 0 {
			a.I("TargetPidArgument", int64(uint32(arg[1])))
			if r.Flags&YE_FL_PIDNS == 0 {
				s.target(a, uint32(arg[1]))
			}
		}
	case YE_SC_BPF:
		if c := uint32(arg[0]); int(c) < len(bpfCommands) {
			a.S("BpfCommand", bpfCommands[c])
		} else {
			a.I("BpfCommandNumber", int64(c))
		}
	case YE_SC_SETID:
		wantedIDs(a, o)
	case YE_SC_KEXEC: // that it happened is all there is to say
		if denied {
			a.args(o, sysName(o.nr, o.compat))
		}
	default:
		if denied {
			a.args(o, sysName(o.nr, o.compat))
		}
	}
	return true
}

// wantedIDs says which ids a process asked for with one of the set*id calls and did not get.
func wantedIDs(a *af, o *sysOp) {
	call := strings.TrimSuffix(sysName(o.nr, o.compat), "32")
	kind := "Uid"
	if strings.HasSuffix(call, "gid") {
		kind = "Gid"
	}
	names := []string{"Requested" + kind}
	if strings.HasPrefix(call, "setre") {
		names = append(names, "RequestedEffective"+kind)
	}
	if strings.HasPrefix(call, "setres") {
		names = append(names, "RequestedSaved"+kind)
	}
	for i, n := range names {
		if v := uint32(o.arg[i]); v != unsetID { // leave this one as it is
			a.I(n, int64(v))
		}
	}
}

// target adds the process an operation is aimed at, by its process id on the host.
func (s *Sensor) target(a *af, pid uint32) {
	a.I("TargetPid", int64(pid))
	if tp := s.cache.pid(pid); tp != nil {
		a.S("TargetFileName", tp.FileName)
		if tp.FolderPath != "" {
			a.S("TargetFolderPath", tp.FolderPath)
		}
		if tp.UniqueID != "" {
			a.S("TargetProcessUniqueId", tp.UniqueID)
		}
	}
}

// signal says which signal was sent and to whom.
func (s *Sensor) signal(a *af, r *Record, o *sysOp) {
	sig := int64(int32(o.arg[1]))
	if o.cls == YE_SC_TGKILL {
		sig = int64(int32(o.arg[2]))
	}
	a.I("Signal", sig)
	if n := signalName(sig); n != "" {
		a.S("SignalName", n)
	}
	if o.cls == YE_SC_PIDFDKILL { // the kernel program looked up whom the descriptor stands for: the host's number
		if pid, ok := r.u32(YE_F_TARGET); ok && pid != 0 {
			s.target(a, pid)
		}
		return
	}
	to := int64(int32(o.arg[0]))
	a.I("TargetPidArgument", to) // as passed, in the caller's pid namespace
	switch {
	case o.cls == YE_SC_KILL && to == -1:
		a.S("TargetScope", "all") // every process the sender may signal
	case o.cls == YE_SC_KILL && to <= 0:
		a.S("TargetScope", "process_group")
	case o.cls == YE_SC_TKILL && s.cache.pid(uint32(to)) == nil:
		a.S("TargetScope", "thread") // of which process the number does not say
	case r.Flags&YE_FL_PIDNS == 0:
		s.target(a, uint32(to))
	}
}
