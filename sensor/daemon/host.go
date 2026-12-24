// host.go: host identity, user names, clocks and privilege dropping.
package main

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// hostInfo is who this host is in every event. Name is the host name (DeviceName). DeviceID is
// /etc/machine-id, or the host name where there is no such file (DeviceId).
type hostInfo struct {
	Name     string
	DeviceID string
	BootID   string // first 8 hex digits of the kernel boot id
	Session  string // BootID plus the sensor start time: scopes ReportId
}

// readTrim returns a small file without the white space around it, or the empty string.
func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// unknown stands in a column that must not be empty where there is nothing to put into it.
const unknown = "unknown"

// loadHost reads the identity once, at start. A boot id that cannot be read becomes eight zeros,
// so that the ids built from it keep their shape. A host without a name or a machine id is called
// "unknown": the columns are never empty, because every query joins on them.
func loadHost(start time.Time) hostInfo {
	h := hostInfo{}
	h.Name, _ = os.Hostname()
	h.DeviceID = readTrim("/etc/machine-id")
	if h.Name = strings.TrimSpace(h.Name); h.Name == "" {
		h.Name = unknown
	}
	if h.DeviceID == "" {
		h.DeviceID = h.Name
	}
	boot := strings.ReplaceAll(readTrim("/proc/sys/kernel/random/boot_id"), "-", "")
	if len(boot) >= 8 {
		h.BootID = boot[:8]
	} else {
		h.BootID = "00000000"
	}
	h.Session = h.BootID + "-" + strconv.FormatInt(start.Unix(), 36)
	return h
}

// bootClock converts CLOCK_BOOTTIME nanoseconds (what the kernel programs stamp) to wall time.
type bootClock struct{ offset int64 } // wall ns minus boottime ns

// CLOCK_BOOTTIME: the monotonic clock that keeps counting while the machine is suspended. Go's
// time package does not offer it, hence the system call.
const clockBoottime = 7

// boottimeNow returns that clock in nanoseconds, or 0 if the call fails.
func boottimeNow() int64 {
	var ts syscall.Timespec
	if _, _, e := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, clockBoottime, uintptr(unsafe.Pointer(&ts)), 0); e != 0 {
		return 0
	}
	return ts.Sec*1e9 + ts.Nsec
}

// sync re-reads both clocks. Called at start and on every heartbeat, so an NTP step moves
// later events and never rewrites earlier ones.
func (c *bootClock) sync() { c.offset = time.Now().UnixNano() - boottimeNow() }

// wall converts a time stamp of the kernel programs to wall time, with the offset of the last
// sync.
func (c *bootClock) wall(bootNs uint64) time.Time {
	return time.Unix(0, int64(bootNs)+c.offset).UTC()
}

// The shape of every time stamp in an event: UTC, with milliseconds.
const isoLayout = "2006-01-02T15:04:05.000Z"

// isoTime formats t (UTC) like isoLayout. Every event carries at least one timestamp, and
// time.Format re-reads its layout string each time; this writes the fixed shape directly.
func isoTime(t time.Time) string {
	t = t.UTC()
	y, mo, d := t.Date()
	h, mi, sec := t.Clock()
	ms := t.Nanosecond() / 1e6
	// A year that does not fit four digits takes the slow, general way.
	if y < 0 || y > 9999 {
		return t.Format(isoLayout)
	}
	var b [24]byte
	put := func(off, width, v int) {
		for i := off + width - 1; i >= off; i-- {
			b[i] = byte('0' + v%10)
			v /= 10
		}
	}
	put(0, 4, y)
	b[4] = '-'
	put(5, 2, int(mo))
	b[7] = '-'
	put(8, 2, d)
	b[10] = 'T'
	put(11, 2, h)
	b[13] = ':'
	put(14, 2, mi)
	b[16] = ':'
	put(17, 2, sec)
	b[19] = '.'
	put(20, 3, ms)
	b[23] = 'Z'
	return string(b[:])
}

// users maps uids to names from /etc/passwd. Names from NSS sources (LDAP, SSSD) are not
// resolved on purpose: a lookup could block the event path or call out of the host. Unknown
// uids are reported as their number.
type users struct {
	m     map[uint32]string // user id to name
	ids   map[string]uint32 // and back
	mtime time.Time         // modification time of /etc/passwd when it was read
	check time.Time         // when the file was last looked at

	was    map[uint32]string // the table before that one, and
	groups map[uint32]string // /etc/group as it was at the start or at the last change: see changed
}

// The two files, replaced in tests.
var passwdFile, groupFile = "/etc/passwd", "/etc/group"

// load reads /etc/passwd again if its modification time has changed. The first name listed
// for a user id wins, as it does for the C library. A file that cannot be read leaves the old
// table in place.
func (u *users) load() {
	st, err := os.Stat(passwdFile)
	if err != nil || (u.m != nil && st.ModTime().Equal(u.mtime)) {
		return
	}
	m, ids, ok := readAccounts(passwdFile)
	if !ok {
		return
	}
	if u.was = u.m; u.groups == nil {
		u.groups, _, _ = readAccounts(groupFile)
	}
	u.m, u.ids, u.mtime = m, ids, st.ModTime()
}

// readAccounts reads the names and numbers of a file in the form of /etc/passwd or /etc/group.
func readAccounts(file string) (map[uint32]string, map[string]uint32, bool) {
	f, err := os.Open(file)
	if err != nil {
		return nil, nil, false
	}
	defer f.Close()
	m, ids := make(map[uint32]string), make(map[string]uint32)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.SplitN(sc.Text(), ":", 4)
		if len(p) < 3 {
			continue
		}
		if id, err := strconv.ParseUint(p[2], 10, 32); err == nil {
			if _, dup := m[uint32(id)]; !dup {
				m[uint32(id)] = p[0]
			}
			if _, dup := ids[p[0]]; !dup {
				ids[p[0]] = uint32(id)
			}
		}
	}
	return m, ids, true
}

// changed returns the name of the account, or with group of the group, that a tool says it has
// just created, changed or deleted, when the tool gives only its number; "" if there is none. The
// file is read now. With old set what it said before is asked as well: that is where a deleted one
// is, but for a new one it can have the name of somebody who had the number earlier.
func (u *users) changed(id uint32, group, old bool) string {
	now, before := u.m, u.was
	if group {
		before = u.groups
		if m, _, ok := readAccounts(groupFile); ok {
			u.groups = m
		}
		now = u.groups
	} else if u.load(); u.m != nil {
		now, before = u.m, u.was
	}
	if n, ok := now[id]; ok || !old {
		return n
	}
	return before[id]
}

// name returns the account name for a user id, or the number as text. The file is looked at
// every 30 seconds at most, so an account created a moment ago may first appear as its number.
func (u *users) name(uid uint32) string {
	if now := time.Now(); now.Sub(u.check) > 30*time.Second {
		u.check = now
		u.load()
	}
	if n, ok := u.m[uid]; ok {
		return n
	}
	return strconv.FormatUint(uint64(uid), 10)
}

// id returns the user id of an account, for a message that has only the name.
func (u *users) id(name string) (uint32, bool) {
	u.name(0) // looks at the file when it is time to
	id, ok := u.ids[name]
	return id, ok
}

// The two structures of capset(2) in version 3 of the interface: a header, and the three sets
// as two 32-bit halves each.
type capHeader struct {
	version uint32
	pid     int32
}
type capData struct{ effective, permitted, inheritable uint32 }

// Package-level so the addresses stay valid while every thread runs the syscall.
var (
	capHdr = capHeader{version: 0x20080522} // _LINUX_CAPABILITY_VERSION_3
	capDat [2]capData
)

// dropPrivileges clears every capability on every thread and sets no_new_privs. The daemon
// needs none: it reads a pipe and appends to files it already opened or owns.
func dropPrivileges() error {
	const (
		prSetNoNewPrivs      = 38
		prCapAmbient         = 47
		prCapAmbientClearAll = 4
	)
	// A race-detector build cannot run the calls below (see race_on.go) and is for tests only.
	if raceBuild {
		lg.Warnf("race-detector build: privileges are NOT dropped. For tests only.")
		return nil
	}
	// The same three steps as in ye-kern (drop_privileges): the ambient set, then the three other
	// sets, then no_new_privs. Capabilities belong to a thread, and the Go runtime has several, so
	// each call is made on every thread. A kernel without ambient capabilities answers EINVAL to
	// the first, which is fine.
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, prCapAmbient, prCapAmbientClearAll, 0); e != 0 && e != syscall.EINVAL {
		if e == syscall.ENOTSUP {
			// Go cannot apply a syscall to every thread once the C runtime is linked in.
			return fmt.Errorf("this binary was built with cgo and cannot drop its privileges: build with CGO_ENABLED=0 (sensor/build.sh does)")
		}
		return fmt.Errorf("clear ambient capabilities: %v", e)
	}
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_CAPSET, uintptr(unsafe.Pointer(&capHdr)), uintptr(unsafe.Pointer(&capDat[0])), 0); e != 0 {
		return fmt.Errorf("capset: %v", e)
	}
	if _, _, e := syscall.AllThreadsSyscall(syscall.SYS_PRCTL, prSetNoNewPrivs, 1, 0); e != 0 {
		return fmt.Errorf("no_new_privs: %v", e)
	}
	return nil
}

// noDump marks the process as not dumpable. The command line of every process on the host
// passes through here, before secrets are removed, and stays in the process cache: a core
// file would put all of that on disk, and another process of the same account could read it
// from /proc/PID/mem or attach with ptrace. The sensor needs neither. Root can still attach.
func noDump() error {
	const prSetDumpable = 4
	if _, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0); e != 0 {
		return e
	}
	return nil
}

// dumpable reports the flag noDump clears (1: a core can be written and the account can attach).
func dumpable() int {
	const prGetDumpable = 3
	v, _, e := syscall.RawSyscall(syscall.SYS_PRCTL, prGetDumpable, 0, 0)
	if e != 0 {
		return -1
	}
	return int(v)
}

// kernelDev converts a stat(2) device number to the kernel's internal encoding
// (major << 20 | minor), which is what the kernel programs report.
func kernelDev(dev uint64) uint32 {
	major := uint32((dev>>8)&0xfff) | uint32((dev>>32)&^0xfff)
	minor := uint32(dev&0xff) | uint32((dev>>12)&^0xff)
	return major<<20 | minor
}
