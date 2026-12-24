// ops.go: the event types that need a look inside: DNS queries, file capabilities, and the rare
// system calls that change the system itself (mounts, namespaces, the clock, modules).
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
			return strings.ToLower(sb.String()), "", true, sb.Len() > 0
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
	name = strings.ToLower(sb.String())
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

// flagNames writes the bits of a value that have a name, and what is left as a number.
func flagNames(v uint64, names []struct {
	bit  uint64
	name string
}) string {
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

type bitName = struct {
	bit  uint64
	name string
}

// mount(2), include/uapi/linux/mount.h. MS_SILENT and what follows it there say nothing a reader needs.
var mountFlags = []bitName{{1, "ro"}, {2, "nosuid"}, {4, "nodev"}, {8, "noexec"}, {32, "remount"}, {4096, "bind"}, {8192, "move"}, {16384, "rec"}}

const (
	msSilent      = 1 << 15
	msPropagation = 1<<17 | 1<<18 | 1<<19 | 1<<20 // unbindable, private, slave, shared
	msOther       = 16 | 64 | 128 | 256 | 1024 | 2048 | 1<<21 | 1<<23 | 1<<24 | 1<<25
)

// The CLONE_NEW* flags of unshare(2) and setns(2), include/uapi/linux/sched.h.
var nsFlags = []bitName{{0x80, "time"}, {0x20000, "mnt"}, {0x02000000, "cgroup"}, {0x04000000, "uts"}, {0x08000000, "ipc"},
	{0x10000000, "user"}, {0x20000000, "pid"}, {0x40000000, "net"}}

var sockFamily = map[uint64]string{2: "AF_INET", 10: "AF_INET6", 17: "AF_PACKET"}
var clockName = map[uint64]string{0: "CLOCK_REALTIME", 11: "CLOCK_TAI"}

// onSysop writes the events of the rare system calls (YE_K_SYSOP). Which call it was says the
// class in the record, and the arguments are what the process passed.
func (s *Sensor) onSysop(r *Record) {
	b, ok := r.bytes(YE_F_OP)
	if !ok || len(b) < 40 {
		s.cnt.decodeErr++
		return
	}
	cls := le.Uint32(b[0:4])
	var arg [4]uint64
	for i := range arg {
		arg[i] = le.Uint64(b[8+i*8:])
	}
	action := opAction[cls]
	if action == "" {
		s.cnt.decodeErr++
		return
	}
	t := s.clock.wall(r.TS)
	p := s.actor(r)
	e := s.begin(action, t)
	var a af
	target := func() { // a path the process passed
		full, ok := userPath(r, YE_F_UPATH, YE_F_BASE)
		e.S("FileName", path.Base(full))
		e.S("FolderPath", full)
		a.S("PathSource", "syscall_arg")
		if !ok {
			a.T("PathUnresolved")
		}
		if nonUTF8(full) {
			a.T("NonUtf8")
		}
	}
	switch cls {
	case YE_SC_MOUNT, YE_SC_MOVE_MOUNT:
		// The kernel looks at the lower half, and drops MS_MGC_VAL, which old programs still pass.
		fl := uint64(uint32(arg[3]))
		if cls == YE_SC_MOVE_MOUNT {
			fl = 0 // the options went into calls before this one, and argument 3 is an address
			a.S("MountApi", "move_mount")
		}
		if fl&0xffff0000 == 0xc0ed0000 {
			fl &= 0xffff
		}
		if fl&msPropagation != 0 && fl&(32|4096|8192) == 0 {
			return // changes who sees later mounts and mounts nothing: every container start has several
		}
		target()
		src := r.str(YE_F_NAME)
		if src != "" {
			a.S("MountSource", s.red.apply(src)) // for a network file system it can hold a password
		}
		if v := r.str(YE_F_FSTYPE); v != "" {
			a.S("FileSystemType", v)
		}
		if v := flagNames(fl&^(msSilent|msPropagation|msOther), mountFlags); v != "" {
			a.S("MountFlags", v)
		}
	case YE_SC_UMOUNT:
		target()
		if arg[1]&2 != 0 {
			a.T("Lazy") // MNT_DETACH
		}
	case YE_SC_SETNS, YE_SC_UNSHARE:
		if cls == YE_SC_SETNS {
			a.S("Operation", "setns")
			if uint32(arg[1]) == 0 {
				a.S("Namespaces", "any") // whatever the descriptor stands for
				break
			}
			a.S("Namespaces", flagNames(uint64(uint32(arg[1])), nsFlags))
			break
		}
		a.S("Operation", "unshare")
		a.S("Namespaces", flagNames(arg[0], nsFlags))
	case YE_SC_CHROOT:
		pt, _ := r.path(YE_F_PATH)
		e.S("FileName", pt.Name)
		e.S("FolderPath", pt.Full)
		a.S("Operation", "chroot")
	case YE_SC_PIVOT:
		a.S("Operation", "pivot_root")
		a.S("NewRoot", r.str(YE_F_NAME))
	case YE_SC_SETTIME:
		// Which clock is an argument of clock_settime alone; settimeofday passes an address there.
		if n := clockName[uint64(uint32(arg[0]))]; n != "" {
			a.S("Clock", n)
		}
	case YE_SC_SETHOSTNAME:
		a.S("NewHostname", r.str(YE_F_NAME))
	case YE_SC_URING:
		a.I("Entries", int64(uint32(arg[0])))
	case YE_SC_DELMOD:
		a.S("ModuleName", r.str(YE_F_NAME))
	case YE_SC_VMWRITE:
		// In a PID namespace of its own the caller's numbers are not the ones known here.
		foreign := r.Flags&YE_FL_PIDNS != 0
		if uint32(arg[0]) == p.Pid && !foreign {
			return // into itself
		}
		a.I("TargetPidArgument", int64(uint32(arg[0]))) // as passed, in the caller's pid namespace
		if tp := s.cache.pid(uint32(arg[0])); tp != nil && !foreign {
			a.S("TargetFileName", tp.FileName)
			a.S("TargetProcessUniqueId", tp.UniqueID)
		}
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
	}
	s.flagsAndActor(r, e, &a, p, t)
}
