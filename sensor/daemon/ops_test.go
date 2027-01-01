package main

import (
	"encoding/binary"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// call adds a struct ye_op: a call by its number, how it ended, and its arguments.
func (r *rec) call(cls, nr uint32, ret int64, a ...uint64) *rec {
	b := make([]byte, 64)
	binary.LittleEndian.PutUint32(b, cls)
	binary.LittleEndian.PutUint32(b[4:], nr)
	binary.LittleEndian.PutUint64(b[8:], uint64(ret))
	for i, v := range a {
		binary.LittleEndian.PutUint64(b[16+8*i:], v)
	}
	return r.field(YE_F_OP, b)
}

// op is a call that succeeded: the first one of the class in the alphabet.
func (r *rec) op(cls uint32, a ...uint64) *rec {
	name := "~"
	for n, c := range sysClass {
		if c == cls && n < name && len(sysNative().nr[n]) > 0 {
			name = n
		}
	}
	nr := 0
	if name != "~" {
		nr = sysNative().nr[name][0]
	}
	return r.call(cls, uint32(nr), 0, a...)
}

func opRec(cls uint32, a ...uint64) *rec { return newRec(YE_K_SYSOP, 0, 9, 10, 9, 0).op(cls, a...) }

// Every rare system call, with the arguments a real program passes.
func TestSysops(t *testing.T) {
	for _, c := range []struct {
		name string
		r    *rec
		want map[string]any // columns, and members of AdditionalFields with a dot in front
	}{
		{"mount", opRec(YE_SC_MOUNT, 0, 0, 0, 6).str(YE_F_NAME, "/dev/sdb1").str(YE_F_FSTYPE, "ext4").str(YE_F_UPATH, "mnt").path(YE_F_BASE, "/root", 0),
			map[string]any{"ActionType": "FileSystemMounted", "FolderPath": "/root/mnt", "FileName": "mnt", ".MountSource": "/dev/sdb1", ".FileSystemType": "ext4", ".MountFlags": "nosuid,nodev"}},
		{"bind mount over a program, with the old magic", opRec(YE_SC_MOUNT, 0, 0, 0, 0xc0ed0000|4096).str(YE_F_NAME, "/tmp/x").str(YE_F_UPATH, "/usr/bin/ls"),
			map[string]any{"FolderPath": "/usr/bin/ls", ".MountFlags": "bind"}},
		// The kernel looks at the lower 32 bits. What is above them must not hide the flags, nor the
		// magic number old programs put there.
		{"bind mount with high bits", opRec(YE_SC_MOUNT, 0, 0, 0, 0x7700000000|4096).str(YE_F_NAME, "/tmp/x").str(YE_F_UPATH, "/usr/bin/ls"),
			map[string]any{"FolderPath": "/usr/bin/ls", ".MountFlags": "bind"}},
		{"nsenter with high bits", opRec(YE_SC_SETNS, 3, 1<<32), map[string]any{"ActionType": "NamespaceChanged", ".Namespaces": "any"}},
		{"a share with the password on the command line", opRec(YE_SC_MOUNT, 0, 0, 0, 0).str(YE_F_NAME, "https://bob:hunter2@files.example/x").str(YE_F_UPATH, "/mnt"),
			map[string]any{".MountSource": "https://bob:[REDACTED]@files.example/x"}},
		{"only the propagation", opRec(YE_SC_MOUNT, 0, 0, 0, 1<<18|1<<14).str(YE_F_NAME, "none").str(YE_F_UPATH, "/"), nil},
		{"mount by the new interface", opRec(YE_SC_MOVE_MOUNT, 5, 0, 7, 0).str(YE_F_UPATH, "/mnt"), map[string]any{"ActionType": "FileSystemMounted", ".MountApi": "move_mount", ".MountSource": nil, ".FileSystemType": nil, ".MountFlags": nil}},
		{"the same, with what the kernel has", opRec(YE_SC_MOVE_MOUNT, 5, 0, 7, 0xffff7f<<20|1<<18|1).str(YE_F_NAME, "https://bob:hunter2@files.example/x").str(YE_F_FSTYPE, "nfs4").str(YE_F_UPATH, "/mnt"),
			map[string]any{"ActionType": "FileSystemMounted", "FolderPath": "/mnt", ".MountApi": "move_mount", ".MountSource": "https://bob:[REDACTED]@files.example/x", ".FileSystemType": "nfs4", ".MountFlags": nil}},
		{"umount -l", opRec(YE_SC_UMOUNT, 0, 2).str(YE_F_UPATH, "/mnt"), map[string]any{"ActionType": "FileSystemUnmounted", ".Lazy": true}},
		{"nsenter", opRec(YE_SC_SETNS, 3, 0), map[string]any{"ActionType": "NamespaceChanged", ".Operation": "setns", ".Namespaces": "any"}},
		{"unshare -Urn", opRec(YE_SC_UNSHARE, 0x50000000), map[string]any{"ActionType": "NamespaceChanged", ".Operation": "unshare", ".Namespaces": "user,net"}},
		{"chroot", opRec(YE_SC_CHROOT, 1).path(YE_F_PATH, "/host", 0), map[string]any{"ActionType": "RootDirectoryChanged", "FolderPath": "/host", ".Operation": "chroot"}},
		{"pivot_root", opRec(YE_SC_PIVOT, 1, 2).str(YE_F_NAME, "."), map[string]any{"ActionType": "RootDirectoryChanged", ".NewRoot": "."}},
		{"clock_settime", opRec(YE_SC_SETTIME, 0, 1), map[string]any{"ActionType": "SystemTimeChanged", ".Clock": "CLOCK_REALTIME"}},
		{"clone(CLONE_NEWUSER)", opRec(YE_SC_CLONENS, 0x10000000, 11), map[string]any{"ActionType": "NamespaceChanged", ".Operation": "clone", ".Namespaces": "user", ".TargetPid": 11.0, ".TargetTid": nil}},
		{"clone(CLONE_THREAD|CLONE_NEWNET)", opRec(YE_SC_CLONENS, 0x40000000, 10, 12), map[string]any{".Namespaces": "net", ".TargetPid": 10.0, ".TargetTid": 12.0}},
		{"docker.sock", opRec(YE_SC_UNIXCONN, 3).path(YE_F_PATH, "/run/docker.sock", 0), map[string]any{"ActionType": "UnixSocketConnected", "FolderPath": "/run/docker.sock"}},
		{"docker.sock in a container", opRec(YE_SC_UNIXCONN, 3).path(YE_F_PATH, "/run/docker.sock", YE_PF_OTHERNS), map[string]any{"FileName": "docker.sock", ".OtherMountNamespace": true}},
		{"process_vm_readv", opRec(YE_SC_VMREAD, 4321), map[string]any{"ActionType": "ProcessMemoryRead", ".TargetPidArgument": 4321.0, ".TargetPid": 4321.0}},
		{"TIOCSTI", opRec(YE_SC_TIOCSTI, 0).path(YE_F_PATH, "/dev/pts/3", 0), map[string]any{"ActionType": "TerminalInputInjected", "FolderPath": "/dev/pts/3"}},
		{"open_by_handle_at", opRec(YE_SC_HANDLE, 3, 0x7f00, 2).path(YE_F_PATH, "/etc/shadow", YE_PF_OTHERNS).ino(YE_F_PATH_INO, 5, 99, 1, 0xef53, 0o100640),
			map[string]any{"ActionType": "FileOpenedByHandle", "FolderPath": "/etc/shadow", "FileMode": "0640", ".OpenFlags": "O_RDWR"}},
		{"setdomainname", opRec(YE_SC_SETDOMAIN, 1, 3).field(YE_F_NAME, []byte("nis\x00\x00")), map[string]any{"ActionType": "HostnameChanged", ".NewDomainName": "nis"}},
		{"adjtimex", opRec(YE_SC_ADJTIME, 1), map[string]any{"ActionType": "SystemTimeChanged", ".Operation": "adjtimex", ".Clock": nil}},
		{"clock_settime with high bits", opRec(YE_SC_SETTIME, 5<<32, 1), map[string]any{".Clock": "CLOCK_REALTIME"}},
		{"sethostname", opRec(YE_SC_SETHOSTNAME, 1, 3).field(YE_F_NAME, []byte("web\x00\x00")), map[string]any{"ActionType": "HostnameChanged", ".NewHostname": "web"}},
		{"kexec", opRec(YE_SC_KEXEC), map[string]any{"ActionType": "KexecLoaded"}},
		{"io_uring_setup", opRec(YE_SC_URING, 128), map[string]any{"ActionType": "IoUringCreated", ".Entries": 128.0}},
		{"rmmod", opRec(YE_SC_DELMOD).str(YE_F_NAME, "falcon"), map[string]any{"ActionType": "KernelModuleUnloaded", ".ModuleName": "falcon"}},
		{"process_vm_writev", opRec(YE_SC_VMWRITE, 4321), map[string]any{"ActionType": "ProcessMemoryWritten", ".TargetPidArgument": 4321.0}},
		{"process_vm_writev into itself", opRec(YE_SC_VMWRITE, 10), nil},
		{"a sniffer's socket", opRec(YE_SC_RAWSOCK, 17, 3|0x80000, 0x0300), map[string]any{"ActionType": "RawSocketCreated", ".Family": "AF_PACKET", ".Type": 3.0, ".SocketProtocol": 3.0}},
		{"ping's socket", opRec(YE_SC_RAWSOCK, 2, 3, 1), map[string]any{".Family": "AF_INET", ".SocketProtocol": 1.0}},
	} {
		s, cp := testSensor(t)
		feed(t, s, c.r.bytes())
		ev := cp.events(t)
		if c.want == nil {
			if len(ev) != 0 {
				t.Errorf("%s: written, and should not be: %v", c.name, ev)
			}
			continue
		}
		if len(ev) != 1 {
			t.Errorf("%s: %d events, %d decode errors", c.name, len(ev), s.cnt.decodeErr)
			continue
		}
		for k, v := range c.want {
			got := ev[0][k]
			if k[0] == '.' {
				got = ev[0]["_af"].(map[string]any)[k[1:]]
			}
			if got != v {
				t.Errorf("%s: %s is %v, want %v", c.name, k, got, v)
			}
		}
	}
}

func dnsMsg(qtype byte, labels ...string) []byte {
	b := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, l := range labels {
		b = append(append(b, byte(len(l))), l...)
	}
	return append(b, 0, 0, qtype, 0, 1)
}

func TestDNSQuestion(t *testing.T) {
	for _, c := range []struct {
		b           []byte
		name, qtype string
		cut, ok     bool
	}{
		{dnsMsg(1, "WWW", "Example", "com"), "www.example.com", "A", false, true},
		{dnsMsg(16, "a.b", "example", "com"), `a\.b.example.com`, "TXT", false, true},
		{dnsMsg(99, "x"), "x", "TYPE99", false, true},
		{dnsMsg(2), ".", "NS", false, true},
		{dnsMsg(1, "example", "com")[:16], "exa", "", true, true},
		{append(dnsMsg(1)[:12], 0xc0, 0x0c), "", "", false, false},
		{[]byte{1, 2, 3}, "", "", false, false},
	} {
		name, qtype, cut, ok := dnsQuestion(c.b)
		if name != c.name || qtype != c.qtype || cut != c.cut || ok != c.ok {
			t.Errorf("% x: %q %q cut %v ok %v, want %q %q %v %v", c.b, name, qtype, cut, ok, c.name, c.qtype, c.cut, c.ok)
		}
	}
	s, c := testSensor(t)
	feed(t, s, newRec(YE_K_DNS, 0, 9, 10, 9, 0).sock(2, 0, 53, nil, []byte{127, 0, 0, 53}).field(YE_F_DNS, append(dnsMsg(28, "evil", "example"), make([]byte, 40)...)).bytes(),
		newRec(YE_K_UDP, 0, 9, 10, 9, 0).sock(10, 0, 443, nil, []byte{0x20, 1, 0xd, 0xb8, 15: 1}).bytes(),
		newRec(YE_K_UDP_BIND, 0, 9, 10, 9, 0).sock(2, 514, 0, nil, nil).bytes())
	ev := c.events(t)
	if ev[0]["ActionType"] != "DnsQuery" || ev[0]["RemoteUrl"] != "evil.example" || ev[0]["RemoteIP"] != "127.0.0.53" || ev[0]["Protocol"] != "Udp" ||
		ev[0]["_af"].(map[string]any)["QueryType"] != "AAAA" || ev[0]["LocalIP"] != nil || ev[0]["LocalPort"] != nil {
		t.Errorf("DNS: %v", ev[0])
	}
	if ev[1]["ActionType"] != "ConnectionSuccess" || ev[1]["RemoteIP"] != "2001:db8::1" || ev[1]["Protocol"] != "Udp" {
		t.Errorf("UDP: %v", ev[1])
	}
	if ev[2]["ActionType"] != "ListeningConnectionCreated" || ev[2]["LocalIP"] != "0.0.0.0" || ev[2]["LocalPort"] != 514.0 || ev[2]["RemoteIP"] != nil {
		t.Errorf("UDP bind: %v", ev[2])
	}
}

// The sensor's own syslog output over UDP must not make an event of every event it sends.
func TestOwnSyslogOverUDP(t *testing.T) {
	s, c := testSensor(t)
	s.kpid = 10
	flow := func(sec uint64, pid uint32) []byte {
		return newRec(YE_K_UDP, 0, sec*1e9, pid, 9, 0).sock(2, 0, 514, nil, []byte{10, 0, 0, 5}).bytes()
	}
	feed(t, s, flow(1, 10), flow(1, 11), flow(2, 10), flow(2, 11), flow(60, 10), flow(61, 10), flow(62, 10))
	var got []any
	for _, e := range c.events(t) {
		got = append(got, e["InitiatingProcessId"])
	}
	if want := []any{10.0, 11.0, 11.0, 10.0}; !reflect.DeepEqual(got, want) || s.cnt.ownFlows != 3 {
		t.Errorf("events of %v, want %v; %d of its own not written, want 3", got, want, s.cnt.ownFlows)
	}
}

// What was done through io_uring is the same event with a mark.
func TestViaIoUring(t *testing.T) {
	s, c := testSensor(t)
	feed(t, s, newRec(YE_K_FILE_DELETE, YE_FL_URING, 9, 10, 9, 0).u32(YE_F_MODE, 0).str(YE_F_UPATH, "/etc/cron.d/x").bytes(),
		newRec(YE_K_FILE_DELETE, 0, 9, 10, 9, 0).u32(YE_F_MODE, 0).str(YE_F_UPATH, "/etc/cron.d/y").bytes(),
		newRec(YE_K_FILE_DENIED, YE_FL_URING, 9, 10, 9, 0).call(YE_SC_OPENAT, 257, -13, 0, 0, 2).str(YE_F_UPATH, "/etc/shadow").bytes())
	ev := c.events(t)
	if len(ev) != 3 || ev[0]["ActionType"] != "FileDeleted" || ev[0]["FolderPath"] != "/etc/cron.d/x" || ev[0]["_af"].(map[string]any)["ViaIoUring"] != true {
		t.Fatalf("%v", ev)
	}
	if _, has := ev[1]["_af"].(map[string]any)["ViaIoUring"]; has {
		t.Errorf("a system call marked as an operation of a ring: %v", ev[1])
	}
	if a := ev[2]["_af"].(map[string]any); ev[2]["ActionType"] != "FileAccessDenied" || a["Operation"] != "openat" || a["RequestedAccess"] != "read,write" || a["ViaIoUring"] != true {
		t.Errorf("%v", ev[2])
	}
}

// A packet that looks like a query and whose name is not one is reported too: it is a way past
// whoever reads names.
func TestMalformedQuery(t *testing.T) {
	s, c := testSensor(t)
	feed(t, s, newRec(YE_K_DNS, 0, 9, 10, 9, 0).sock(2, 0, 53, nil, []byte{127, 0, 0, 53}).field(YE_F_DNS, append(dnsMsg(1)[:12], 0xc0, 0x0c, 0, 1, 0, 1)).bytes(),
		newRec(YE_K_UDP, YE_FL_BOUND|YE_FL_USERNS|YE_FL_PIDNS, 9, 10, 9, 0).sock(2, 53, 40000, nil, []byte{10, 0, 0, 5}).bytes())
	ev := c.events(t)
	if len(ev) != 2 || ev[0]["ActionType"] != "DnsQuery" || ev[0]["RemoteUrl"] != nil || ev[0]["RemoteIP"] != "127.0.0.53" || ev[0]["_af"].(map[string]any)["MalformedName"] != true {
		t.Fatalf("%v", ev)
	}
	if a := ev[1]["_af"].(map[string]any); a["FromBoundPort"] != true || a["UserNamespace"] != true {
		t.Errorf("markers: %v", a)
	}
}

// In a user namespace of its own a process can have a file under a path of its choice: there the
// name alone is enough to report it.
func TestWatchedNameOnly(t *testing.T) {
	s, c := testSensor(t)
	s.watch, _ = newWatchList([]string{"default"}, []string{"default"}, []string{"default"})
	file := func(kind uint8, fl uint32, p string, magic uint32) []byte {
		return newRec(kind, fl, 9, 10, 9, 0).ino(YE_F_PATH_INO, 5, 77, 1, magic, 0o100600).path(YE_F_PATH, p, 0).bytes()
	}
	feed(t, s, file(YE_K_FILE_SENS, YE_FL_USERNS, "/mnt/x/shadow", 0xef53), file(YE_K_FILE_SENS, 0, "/mnt/x/shadow", 0xef53),
		file(YE_K_FILE_SENS, YE_FL_USERNS, "/app/config.json", 0xef53),
		file(YE_K_FILE_WRITE, 0, "/mnt/core_pattern", 0x9fa0), file(YE_K_FILE_WRITE, 0, "/proc/9/task/9/modprobe", 0x9fa0))
	ev := c.events(t)
	if len(ev) != 2 || ev[0]["ActionType"] != "SensitiveFileRead" || ev[1]["ActionType"] != "FileModified" || s.cnt.unwatched != 3 {
		t.Fatalf("%d not watched, events %v", s.cnt.unwatched, ev)
	}
	for _, e := range ev {
		if e["_af"].(map[string]any)["WatchedNameOnly"] != true {
			t.Errorf("not marked: %v", e)
		}
	}
	s.heartbeat("interval", time.Unix(1, 0))
	if hb := c.events(t)[2]["_af"].(map[string]any); hb["OpensNotWatched"] != 3.0 {
		t.Errorf("heartbeat: %v", hb)
	}
}

// A process that opens what /proc has about itself is not after the secrets of another.
func TestOwnProc(t *testing.T) {
	s, c := testSensor(t)
	s.watch, _ = newWatchList([]string{"default"}, []string{"default"}, []string{"default"})
	read := func(p string) []byte {
		return newRec(YE_K_FILE_SENS, 0, 9, 10, 9, 0).ino(YE_F_PATH_INO, 5, 0, 1, 0x9fa0, 0o100400).path(YE_F_PATH, p, 0).bytes()
	}
	feed(t, s, read("/proc/10/environ"), read("/proc/10/task/9/mem"), read("/proc/100/environ"), read("/proc/1/mem"))
	ev := c.events(t)
	if len(ev) != 2 || ev[0]["FolderPath"] != "/proc/100/environ" || ev[1]["FolderPath"] != "/proc/1/mem" || s.cnt.unwatched != 2 {
		t.Fatalf("%d left out, events %v", s.cnt.unwatched, ev)
	}
	// In a user namespace of its own a process can put a stolen key there.
	c.lines = nil
	feed(t, s, newRec(YE_K_FILE_SENS, YE_FL_USERNS, 9, 10, 9, 0).ino(YE_F_PATH_INO, 5, 0, 1, 0x01021994, 0o100400).path(YE_F_PATH, "/proc/10/k/.ssh/id_rsa", 0).bytes())
	if len(c.events(t)) != 1 {
		t.Error("a file that is not of /proc, at a path below it, is not reported")
	}
}

func FuzzDNS(f *testing.F) {
	f.Add(dnsMsg(1, "www", "example", "com"))
	f.Add([]byte("\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x3fabc"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if name, _, _, ok := dnsQuestion(b); ok && len(name) > 4*len(b) {
			t.Fatalf("%d bytes became a name of %d", len(b), len(name))
		}
	})
}

// The file events that are new in this version.
func TestNewFileEvents(t *testing.T) {
	s, c := testSensor(t)
	var err error
	if s.watch, err = newWatchList([]string{"default"}, []string{"default"}, []string{"default"}); err != nil {
		t.Fatal(err)
	}
	own := make([]byte, 8)
	binary.LittleEndian.PutUint32(own, 1000)
	binary.LittleEndian.PutUint32(own[4:], unsetID)
	caps := make([]byte, 24)
	binary.LittleEndian.PutUint32(caps, 0x02000001)
	binary.LittleEndian.PutUint32(caps[4:], 1<<13|1<<10)
	binary.LittleEndian.PutUint32(caps[12:], 1<<(39-32))
	file := func(kind uint8, fl uint32, p string, magic uint32) []byte {
		return newRec(kind, fl, 9, 10, 9, 0).ino(YE_F_PATH_INO, 5, 77, 1, magic, 0o100600).path(YE_F_PATH, p, 0).bytes()
	}
	feed(t, s,
		file(YE_K_FILE_WRITE, YE_FL_TRUNCATED, "/etc/ld.so.preload", 0xef53),
		file(YE_K_FILE_WRITE, 0, "/proc/sys/kernel/core_pattern", 0x9fa0),
		file(YE_K_FILE_WRITE, 0, "/proc/9/task/9/modprobe", 0x9fa0), // the name is on the list, the path is not
		file(YE_K_FILE_SENS, 0, "/home/a/.ssh/id_ed25519", 0xef53),
		file(YE_K_FILE_SENS, 0, "/home/a/.ssh/id_ed25519.pub", 0xef53),
		file(YE_K_FILE_SENS, 0, "/srv/shadow", 0xef53),
		newRec(YE_K_FILE_CHOWN, 0, 9, 10, 9, 0).field(YE_F_OWNER, own).str(YE_F_UPATH, "/etc/passwd").bytes(),
		newRec(YE_K_FILE_CAPS, 0, 9, 10, 9, 0).field(YE_F_CAPS, caps).str(YE_F_UPATH, "/tmp/sh").bytes())
	ev := c.events(t)
	var got []string
	for _, e := range ev {
		got = append(got, e["ActionType"].(string)+" "+e["FolderPath"].(string))
	}
	want := "FileModified /etc/ld.so.preload|FileModified /proc/sys/kernel/core_pattern|SensitiveFileRead /home/a/.ssh/id_ed25519|FileOwnerChanged /etc/passwd|FileCapabilitiesChanged /tmp/sh"
	if strings.Join(got, "|") != want {
		t.Fatalf("got  %s\nwant %s", strings.Join(got, "|"), want)
	}
	af := func(i int) map[string]any { return ev[i]["_af"].(map[string]any) }
	if af(0)["Truncated"] != true || af(0)["KernelControl"] != nil || ev[0]["FileSize"] != 77.0 || af(1)["KernelControl"] != true {
		t.Errorf("FileModified: %v, %v", ev[0], ev[1])
	}
	if af(3)["NewOwnerName"] != "alice" || af(3)["NewOwnerGid"] != nil {
		t.Errorf("chown: %v", af(3))
	}
	if af(4)["Permitted"] != "cap_net_bind_service,cap_net_raw,cap_bpf" || af(4)["Effective"] != true {
		t.Errorf("setcap: %v", af(4))
	}
	if s.cnt.unwatched != 3 {
		t.Errorf("%d opens were sent for their name only, want 3", s.cnt.unwatched)
	}
}

func TestContainerOf(t *testing.T) {
	id := strings.Repeat("0123456789abcdef", 4)
	for _, c := range []struct{ cg, id, unit string }{
		{"/", "", ""}, {"", "", ""}, {"/user.slice/user-1000.slice/session-3.scope", "", "session-3.scope"}, {"/system.slice/nginx.service", "", "nginx.service"},
		{"/system.slice/docker-" + id + ".scope", id, ""}, {"/docker/" + id, id, ""}, {"/docker/" + id + "/init.scope", id, "init.scope"},
		{"/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1_2.slice/cri-containerd-" + id + ".scope", id, ""},
		{"/kubepods/besteffort/pod9d1/" + id, id, ""}, {"/machine.slice/libpod-" + id + ".scope/container", id, ""},
		{"/lxc.payload.web1/system.slice/ssh.service", "web1", "ssh.service"}, {"/machine.slice/machine-deb12.scope/payload/system.slice/cron.service", "deb12", "cron.service"},
		{"/machine.slice/systemd-nspawn@deb12.service/payload/init.scope", "deb12", "init.scope"},
		{"/system.slice/docker-" + id[:63] + "g.scope", "", "docker-" + id[:63] + "g.scope"},
		// What a user's own service manager runs is named by the user: the unit is the manager.
		{"/user.slice/user-1000.slice/user@1000.service/app.slice/app-x.scope", "", "user@1000.service"},
		{"/user.slice/user-1000.slice/user@1000.service/app.slice/nginx.service", "", "user@1000.service"},
		{"/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-" + id + ".scope/container", id, "user@1000.service"},
		{"/user.slice/user-1000.slice/user@1000.service/docker-" + id + ".scope/system.slice/sshd.service", id, "user@1000.service"},
		{"/system.slice/cron.service/sshd.service", "", "cron.service"},
		{"/system.slice/containerd.service/kubepods/pod1/" + id, id, ""}, // what started the container is not the unit of what runs in it
		{"/lxc.payload.web1/system.slice/docker-" + id + ".scope/x.service", id, "x.service"},
	} {
		if id, unit := containerOf(c.cg); id != c.id || unit != c.unit {
			t.Errorf("%s: %q %q, want %q %q", c.cg, id, unit, c.id, c.unit)
		}
	}
}

// Every class of call whose event rests on the returned value (ye_result_only in the kernel program) has a
// name: a notice about one without would say that a call was skipped and not which.
func TestClassNames(t *testing.T) {
	src, err := os.ReadFile("../bpf/ye_abi.h")
	if err != nil {
		t.Skip("not in the kit's tree")
	}
	// Looked up in the kernel, so never doubted; and those that are no classes of the tables.
	others := map[string]bool{"OPEN": true, "OPENAT": true, "CREAT": true, "OPENAT2": true, "MEMFD": true, "SETID": true, "SETFSID": true, "BPF": true,
		"ACCEPT": true, "OP_FIRST": true, "CLONENS": true, "UNIXCONN": true, "TIOCSTI": true, "HANDLE": true}
	n := 0
	for _, m := range regexp.MustCompile(`(?m)^#define YE_SC_(\w+)\s+(\d+)`).FindAllStringSubmatch(string(src), -1) {
		n++
		no, _ := strconv.Atoi(m[2])
		if !others[m[1]] && className[uint32(no)] == "" {
			t.Errorf("YE_SC_%s has no name", m[1])
		}
	}
	if n < 80 {
		t.Fatalf("only %d classes read", n)
	}
}
