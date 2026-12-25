// ops2_test.go: the events of wire format 4: what the kernel refused, signals, calls written as they
// are, attributes and times of files, and what the kernel itself reports to the audit system.
package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// wants compares an event with columns, and with members of AdditionalFields where the name begins
// with a dot. nil: it must not be there.
func wants(t *testing.T, name string, ev map[string]any, want map[string]any) {
	t.Helper()
	for k, v := range want {
		got := ev[k]
		if k[0] == '.' {
			got = ev["_af"].(map[string]any)[k[1:]]
		}
		if got != v {
			t.Errorf("%s: %s is %v, want %v", name, k, got, v)
		}
	}
}

func nr(t *testing.T, call string) uint32 {
	t.Helper()
	n := sysNative().nr[call]
	if len(n) == 0 {
		t.Skipf("no %s on this architecture", call)
	}
	return uint32(n[0])
}

func denied(t *testing.T, kind uint8, cls uint32, call string, a ...uint64) *rec {
	return newRec(kind, 0, 9, 10, 9, 1000).call(cls, nr(t, call), -13, a...)
}

func TestDenied(t *testing.T) {
	file := func(cls uint32, call string, a ...uint64) *rec { return denied(t, YE_K_FILE_DENIED, cls, call, a...) }
	op := func(cls uint32, call string, a ...uint64) *rec { return denied(t, YE_K_OP_DENIED, cls, call, a...) }
	all := []struct {
		name string
		r    *rec
		want map[string]any
	}{
		{"cat /etc/shadow", file(YE_SC_OPENAT, "openat", 0xffffff9c, 1, 0).str(YE_F_UPATH, "/etc/shadow"),
			map[string]any{"ActionType": "FileAccessDenied", "FileName": "shadow", "FolderPath": "/etc/shadow", ".Operation": "openat", ".Error": "EACCES", ".RequestedAccess": "read", ".OpenFlags": "O_RDONLY", ".PathSource": "syscall_arg"}},
		{"append", file(YE_SC_OPENAT, "openat", 0xffffff9c, 1, 0x441).str(YE_F_UPATH, "passwd").path(YE_F_BASE, "/etc", 0),
			map[string]any{"FolderPath": "/etc/passwd", ".RequestedAccess": "write", ".OpenFlags": "O_WRONLY|O_CREAT|O_APPEND"}},
		{"openat2: the flags are in memory", file(YE_SC_OPENAT2, "openat2", 3, 1, 0x7fff0000, 24).str(YE_F_UPATH, "/x"), map[string]any{".RequestedAccess": nil, ".OpenFlags": nil}},
		{"run a program", file(YE_SC_EXEC, "execve", 1, 2, 3).str(YE_F_UPATH, "/root/x"), map[string]any{"FolderPath": "/root/x", ".RequestedAccess": "execute"}},
		{"fchmodat", file(YE_SC_FCHMODAT, "fchmodat", 3, 1, 0o4755).str(YE_F_UPATH, "/bin/sh"), map[string]any{".RequestedMode": "4755"}},
		{"fchownat", file(YE_SC_FCHOWNAT, "fchownat", 3, 1, 0, 0xffffffff).str(YE_F_UPATH, "/x"), map[string]any{".NewOwnerUid": 0.0, ".NewOwnerGid": nil}},
		{"mknodat", file(YE_SC_MKNODAT, "mknodat", 3, 1, 0o020666, 0x103).str(YE_F_UPATH, "/tmp/null"), map[string]any{".FileType": "character_device", ".RequestedMode": "0666"}},
		{"linkat", file(YE_SC_LINKAT, "linkat").str(YE_F_UPATH2, "/tmp/l").str(YE_F_UPATH, "/etc/shadow"), map[string]any{"FolderPath": "/tmp/l", ".HardLinkOf": "/etc/shadow"}},
		{"renameat2", file(YE_SC_RENAMEAT2, "renameat2").str(YE_F_UPATH2, "/b").str(YE_F_UPATH, "/a"), map[string]any{"FolderPath": "/b", "PreviousFolderPath": "/a", "PreviousFileName": "a"}},
		{"by a descriptor", file(YE_SC_FCHMOD, "fchmod", 5, 0o777).path(YE_F_PATH, "/etc/hosts", 0).ino(YE_F_PATH_INO, 5, 0, 1, 0xef53, 0o100644),
			map[string]any{"FolderPath": "/etc/hosts", "FileMode": "0644", ".PathSource": nil, ".RequestedMode": "0777"}},
		{"unlinkat without a name", file(YE_SC_UNLINKAT, "unlinkat"), map[string]any{"FolderPath": nil, ".PathUnresolved": true}},
		{"a socket whose name does not end in a zero", file(YE_SC_CONNECT, "connect", 3, 1, 2+11).str(YE_F_UPATH, "/run/d.sockJUNK"), map[string]any{"FolderPath": "/run/d.sock", ".Operation": "connect"}},
		{"and one that does", file(YE_SC_CONNECT, "connect", 3, 1, 110).str(YE_F_UPATH, "/run/d.sock"), map[string]any{"FolderPath": "/run/d.sock"}},
		{"setuid(0)", op(YE_SC_SETID, "setuid", 0), map[string]any{"ActionType": "OperationDenied", ".Operation": "setuid", ".RequestedUid": 0.0, ".RequestedEffectiveUid": nil}},
		{"setresgid", op(YE_SC_SETID, "setresgid", 0xffffffff, 5, 6), map[string]any{".RequestedGid": nil, ".RequestedEffectiveGid": 5.0, ".RequestedSavedGid": 6.0}},
		{"bpf", op(YE_SC_BPF, "bpf", 5), map[string]any{".BpfCommand": "PROG_LOAD"}},
		{"ptrace", op(YE_SC_PTRACE, "ptrace", 16, 10), map[string]any{".Request": "PTRACE_ATTACH", ".TargetPidArgument": 10.0, ".TargetPid": 10.0}},
		{"mount", op(YE_SC_MOUNT, "mount", 0, 0, 0, 4096).str(YE_F_NAME, "/a").str(YE_F_UPATH, "/b"), map[string]any{"FolderPath": "/b", ".MountFlags": "bind", ".Operation": "mount"}},
		{"unshare: one Operation", op(YE_SC_UNSHARE, "unshare", 0x10000000), map[string]any{".Operation": "unshare", ".Namespaces": "user"}},
		{"chroot", op(YE_SC_CHROOT, "chroot", 1).str(YE_F_UPATH, "/jail"), map[string]any{"FolderPath": "/jail"}},
		{"kill", op(YE_SC_KILL, "kill", 1, 9), map[string]any{".SignalName": "SIGKILL", ".TargetPid": 1.0}},
		{"port below 1024", op(YE_SC_BIND, "bind", 3, 1, 16).sock(2, 80, 0, []byte{127, 0, 0, 1}, nil), map[string]any{"LocalPort": 80.0, "LocalIP": "127.0.0.1", "RemoteIP": nil}},
		{"connect", op(YE_SC_CONNECT, "connect", 3, 1, 16).sock(2, 0, 80, nil, []byte{1, 2, 3, 4}), map[string]any{"RemotePort": 80.0, "RemoteIP": "1.2.3.4", "LocalPort": nil}},
		{"finit_module", op(YE_SC_MODLOAD, "finit_module", 3).path(YE_F_PATH, "/tmp/evil.ko", 0), map[string]any{"FolderPath": "/tmp/evil.ko"}},
		{"memfd_create", op(YE_SC_MEMFD, "memfd_create", 0x7f00, 1), map[string]any{".Arg0": "0x7f00", ".Arg1": "0x1", ".Arg2": nil}},
	}
	for _, c := range all {
		s, cp := testSensor(t)
		s.raw = true
		feed(t, s, c.r.bytes())
		ev := cp.events(t)
		if len(ev) != 1 {
			t.Errorf("%s: %d events, %d decode errors", c.name, len(ev), s.cnt.decodeErr)
			continue
		}
		wants(t, c.name, ev[0], c.want)
		if n := strings.Count(string(cp.lines[0]), `\"Operation\"`); n != 1 {
			t.Errorf("%s: %d times Operation in %s", c.name, n, cp.lines[0])
		}
	}
}

func TestSignals(t *testing.T) {
	s, c := testSensor(t)
	feed(t, s, execRec(50, 1, 7, 7, 0, "/usr/sbin/auditd", "auditd"))
	c.lines = nil
	feed(t, s, opRec(YE_SC_KILL, 50, 9).bytes(), opRec(YE_SC_KILL, 0xffffffff, 15).bytes(), opRec(YE_SC_KILL, 0xffffffce, 15).bytes(), opRec(YE_SC_TGKILL, 50, 51, 19).bytes(),
		opRec(YE_SC_TKILL, 51, 40).bytes(), opRec(YE_SC_PIDFDKILL, 4, 9).u32(YE_F_TARGET, 50).bytes(),
		newRec(YE_K_SYSOP, YE_FL_PIDNS, 9, 10, 9, 0).op(YE_SC_KILL, 50, 9).bytes())
	ev := c.events(t)
	if len(ev) != 7 {
		t.Fatalf("%d events", len(ev))
	}
	for i, w := range []map[string]any{
		{"ActionType": "ProcessSignaled", ".Signal": 9.0, ".SignalName": "SIGKILL", ".TargetPid": 50.0, ".TargetPidArgument": 50.0, ".TargetFileName": "auditd", ".TargetFolderPath": "/usr/sbin/auditd"},
		{".TargetScope": "all", ".TargetPid": nil, ".TargetPidArgument": -1.0},
		{".TargetScope": "process_group", ".TargetPidArgument": -50.0},
		{".SignalName": "SIGSTOP", ".TargetPid": 50.0, ".TargetFileName": "auditd"},
		{".Signal": 40.0, ".SignalName": nil, ".TargetScope": "thread", ".TargetPid": nil},
		{".TargetPid": 50.0, ".TargetPidArgument": nil, ".TargetFileName": "auditd"},
		{".TargetPid": nil, ".TargetPidArgument": 50.0, ".TargetFileName": nil}, // a number of another PID namespace
	} {
		wants(t, "signal "+string(rune('0'+i)), ev[i], w)
	}
}

// A call the configuration names is written as it is.
func TestSystemCallEvents(t *testing.T) {
	s, c := testSensor(t)
	feed(t, s, newRec(YE_K_SYSOP, 0, 9, 10, 9, 0).call(YE_SC_OTHER, nr(t, "swapon"), 0, 0x1000, 0x8000, 7).bytes(),
		newRec(YE_K_SYSOP, 0, 9, 10, 9, 0).call(YE_SC_OTHER, nr(t, "reboot"), -1, 0xfee1dead, 672274793, 0x1234567, 0).bytes(),
		newRec(YE_K_SYSOP, 0, 9, 10, 9, 0).call(YE_SC_OTHER, 9999, 7, 1, 2, 3, 4, 5, 6).bytes(),
		newRec(YE_K_SYSOP, YE_FL_COMPAT, 9, 10, 9, 0).call(YE_SC_OTHER, 51, 0, 1).bytes())
	ev := c.events(t)
	wants(t, "swapon", ev[0], map[string]any{"ActionType": "SystemCall", ".SystemCall": "swapon", ".Arg0": "0x1000", ".Arg1": "0x8000", ".Arg2": nil, ".Result": 0.0, ".Error": nil})
	wants(t, "reboot", ev[1], map[string]any{".SystemCall": "reboot", ".Error": "EPERM", ".Result": nil, ".Arg0": "0xfee1dead"})
	wants(t, "unknown", ev[2], map[string]any{".SystemCall": "syscall_9999", ".SystemCallNumber": 9999.0, ".Arg5": "0x6", ".Result": 7.0})
	wants(t, "32-bit", ev[3], map[string]any{".SystemCall": "acct", ".Compat32": true}) // 51 in both 32-bit tables
}

func TestSyscallList(t *testing.T) {
	l, err := newSyscallList([]string{"default", "!swapon", "mprotect", "openat"})
	if err != nil {
		t.Fatal(err)
	}
	has := map[string]bool{}
	for _, n := range l.names {
		has[n] = true
	}
	if !has["mprotect"] || !has["reboot"] || has["swapon"] || has["openat"] || len(l.warn) != 1 || !strings.Contains(l.warn[0], "openat has events of its own") {
		t.Errorf("%v %v", l.names, l.warn)
	}
	if a := l.args(); len(a) != 4 || a[0] != "--syscalls" || a[2] != "--syscalls32" {
		t.Errorf("%v", a)
	}
	for _, bad := range []string{"opneat", "!nothing"} {
		if _, err := newSyscallList([]string{bad}); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
	for _, n := range defaultSyscalls {
		if len(sysEvents(n)) > 0 {
			t.Errorf("%s has events of its own", n)
		}
		if _, ok := sysArgs[n]; !ok {
			t.Errorf("%s: how many arguments?", n)
		}
	}
	if l, _ := newSyscallList(nil); l.args() != nil {
		t.Errorf("an empty list gives %v", l.args())
	}
	other := "arch_prctl"
	if runtime.GOARCH == "amd64" {
		other = "arm_sync_file_range"
	}
	if l, err := newSyscallList([]string{other}); err != nil || len(l.names) != 0 || len(l.warn) != 1 {
		t.Errorf("a call of another architecture: %v, %v", l, err)
	}
	// Every class the kernel side has a handler for leads to an event type that exists.
	for call := range sysClass {
		ev := sysEvents(call)
		if len(ev) == 0 {
			t.Errorf("%s: no event type", call)
		}
		for _, n := range append(ev, refusedEvent(call)) {
			if _, ok := actionIndex[n]; !ok && n != "" {
				t.Errorf("%s: %s is not an event type", call, n)
			}
		}
	}
}

func u64s(v ...uint64) []byte {
	b := make([]byte, 8*len(v))
	for i, x := range v {
		binary.LittleEndian.PutUint64(b[8*i:], x)
	}
	return b
}

func u32s(v ...uint32) []byte {
	b := make([]byte, 4*len(v), 32)
	for i, x := range v {
		binary.LittleEndian.PutUint32(b[4*i:], x)
	}
	return b[:32]
}

// value is an attribute's value as the kernel programs send it: 64 bytes.
func value(s string) []byte { return append([]byte(s), make([]byte, 64-len(s))...) }

func TestFileDetailEvents(t *testing.T) {
	up := func(kind uint8, p string) *rec { return newRec(kind, 0, 9, 10, 9, 0).str(YE_F_UPATH, p) }
	acl := append([]byte{2, 0, 0, 0}, 1, 0, 6, 0, 255, 255, 255, 255, 2, 0, 7, 0, 0xe8, 3, 0, 0, 4, 0, 4, 0, 255, 255, 255, 255, 0x10, 0, 7, 0, 255, 255, 255, 255, 0x20, 0, 0, 0, 255, 255, 255, 255)
	for _, c := range []struct {
		name string
		r    *rec
		want map[string]any
	}{
		{"mkdir", up(YE_K_DIR, "/tmp/.x").u32(YE_F_MODE, 0o777), map[string]any{"ActionType": "DirectoryCreated", "FolderPath": "/tmp/.x", ".RequestedMode": "0777"}},
		{"rmdir", up(YE_K_RMDIR, "/tmp/.x"), map[string]any{"ActionType": "DirectoryDeleted", "FileName": ".x", ".RequestedMode": nil}},
		{"mknod of a disk", up(YE_K_FILE_NODE, "/tmp/sda").u32(YE_F_MODE, 0o060600).u32(YE_F_FLAGS, 0x100802), map[string]any{"ActionType": "FileCreated", ".FileType": "block_device", ".Device": "8:258", ".RequestedMode": "0600"}},
		{"mkfifo", up(YE_K_FILE_NODE, "/tmp/f").u32(YE_F_MODE, 0o010644).u32(YE_F_FLAGS, 0), map[string]any{".FileType": "fifo", ".Device": nil}},
		{"truncate", newRec(YE_K_FILE_WRITE, YE_FL_TRUNCATED, 9, 10, 9, 0).field(YE_F_SIZE, u64s(0)).str(YE_F_UPATH, "/var/log/wtmp"),
			map[string]any{"ActionType": "FileModified", "FolderPath": "/var/log/wtmp", ".Truncated": true, ".NewSize": 0.0, ".PathSource": "syscall_arg"}},
		{"ftruncate", newRec(YE_K_FILE_WRITE, YE_FL_TRUNCATED, 9, 10, 9, 0).field(YE_F_SIZE, u64s(4096)).ino(YE_F_PATH_INO, 5, 99, 1, 0xef53, 0o100644).path(YE_F_PATH, "/a", 0),
			map[string]any{"FolderPath": "/a", ".NewSize": 4096.0, ".PathSource": nil, "FileMode": "0644"}},
		{"touch -t", up(YE_K_FILE_TIMES, "/bin/x").u32(YE_F_FLAGS, YE_TF_TIMESPEC).field(YE_F_TIMES, u64s(0, 0x3ffffffe, 1e9, 5e8)),
			map[string]any{"ActionType": "FileTimesChanged", ".AccessTime": nil, ".ModificationTime": "2001-09-09T01:46:40.500Z"}},
		{"utimes", up(YE_K_FILE_TIMES, "/x").u32(YE_F_FLAGS, YE_TF_TIMEVAL).field(YE_F_TIMES, u64s(1, 250000, 2, 0)), map[string]any{".AccessTime": "1970-01-01T00:00:01.250Z", ".ModificationTime": "1970-01-01T00:00:02.000Z"}},
		{"utime", up(YE_K_FILE_TIMES, "/x").u32(YE_F_FLAGS, YE_TF_UTIMBUF).field(YE_F_TIMES, u64s(1, 2, 0, 0)), map[string]any{".AccessTime": "1970-01-01T00:00:01.000Z", ".ModificationTime": "1970-01-01T00:00:02.000Z"}},
		{"now and a year nobody has", up(YE_K_FILE_TIMES, "/x").u32(YE_F_FLAGS, YE_TF_TIMESPEC).field(YE_F_TIMES, u64s(0, 0x3fffffff, 1<<60, 0)),
			map[string]any{".AccessTime": "now", ".ModificationTime": nil, ".ModificationTimeSeconds": float64(1 << 60)}},
		{"32-bit utimensat", up(YE_K_FILE_TIMES, "/x").u32(YE_F_FLAGS, YE_TF_TIMESPEC|1).field(YE_F_TIMES, u32s(0xffffffff, 0, 3, 0)),
			map[string]any{".AccessTime": "1969-12-31T23:59:59.000Z", ".ModificationTime": "1970-01-01T00:00:03.000Z"}},
		{"32-bit utime", up(YE_K_FILE_TIMES, "/x").u32(YE_F_FLAGS, YE_TF_UTIMBUF|1).field(YE_F_TIMES, u32s(4, 5)), map[string]any{".AccessTime": "1970-01-01T00:00:04.000Z", ".ModificationTime": "1970-01-01T00:00:05.000Z"}},
		{"chattr +i", newRec(YE_K_FILE_ATTR, 0, 9, 10, 9, 0).u32(YE_F_REQUEST, YE_AT_IFLAGS).u32(YE_F_FLAGS, 0x80010).path(YE_F_PATH, "/etc/ld.so.preload", 0),
			map[string]any{"ActionType": "FileAttributesChanged", "FolderPath": "/etc/ld.so.preload", ".Operation": "set_flags", ".InodeFlags": "immutable,extents", ".Immutable": true, ".AppendOnly": nil}},
		{"the same through the other call", newRec(YE_K_FILE_ATTR, 0, 9, 10, 9, 0).u32(YE_F_REQUEST, YE_AT_XFLAGS).u32(YE_F_FLAGS, 0x10).path(YE_F_PATH, "/x", 0),
			map[string]any{".InodeFlags": "append_only", ".AppendOnly": true, ".Immutable": nil}},
		{"setfacl", up(YE_K_FILE_ATTR, "/x").u32(YE_F_REQUEST, YE_AT_SET).str(YE_F_NAME, "system.posix_acl_access").field(YE_F_SIZE, u64s(uint64(len(acl)))).field(YE_F_VALUE, value(string(acl))),
			map[string]any{".Acl": "user::rw-,user:alice:rwx,group::r--,mask::rwx,other::---", ".Value": nil, ".Operation": "set"}},
		{"chcon", up(YE_K_FILE_ATTR, "/x").u32(YE_F_REQUEST, YE_AT_SET).str(YE_F_NAME, "security.selinux").field(YE_F_SIZE, u64s(33)).field(YE_F_VALUE, value("system_u:object_r:etc_runtime_t:s0")),
			map[string]any{".Attribute": "security.selinux", ".Value": "system_u:object_r:etc_runtime_t:s", ".ValueSize": 33.0, ".ValueTruncated": nil}},
		{"bytes", up(YE_K_FILE_ATTR, "/x").u32(YE_F_REQUEST, YE_AT_SET).str(YE_F_NAME, "user.x").field(YE_F_SIZE, u64s(3)).field(YE_F_VALUE, value("\x01\xff\x00")), map[string]any{".Value": "0x01ff00"}},
		{"a long one", up(YE_K_FILE_ATTR, "/x").u32(YE_F_REQUEST, YE_AT_SET).str(YE_F_NAME, "user.x").field(YE_F_SIZE, u64s(500)).field(YE_F_VALUE, value(strings.Repeat("a", 63))),
			map[string]any{".Value": strings.Repeat("a", 63), ".ValueTruncated": true, ".ValueSize": 500.0}},
		{"setfattr -x", up(YE_K_FILE_ATTR, "/x").u32(YE_F_REQUEST, YE_AT_REMOVE).str(YE_F_NAME, "security.capability"), map[string]any{".Operation": "remove", ".Attribute": "security.capability"}},
		{"a secret in an attribute", up(YE_K_FILE_ATTR, "/x").u32(YE_F_REQUEST, YE_AT_SET).str(YE_F_NAME, "user.url").field(YE_F_SIZE, u64s(22)).field(YE_F_VALUE, value("https://u:hunter2@h/x\x00")),
			map[string]any{".Value": "https://u:[REDACTED]@h/x"}},
		{"chgrp", up(YE_K_FILE_CHOWN, "/x").field(YE_F_OWNER, u32s(0xffffffff, 7)), map[string]any{".NewOwnerUid": nil, ".NewOwnerName": nil, ".NewOwnerGid": 7.0}},
		{"a path with no start", newRec(YE_K_FILE_DELETE, 0, 9, 10, 9, 0).str(YE_F_UPATH, "a/b"), map[string]any{"FolderPath": "a/b", ".PathUnresolved": true}},
		{"exchange", newRec(YE_K_FILE_RENAME, 0, 9, 10, 9, 0).str(YE_F_UPATH, "/a").str(YE_F_UPATH2, "/b").u32(YE_F_FLAGS, 2), map[string]any{"FolderPath": "/b", "PreviousFolderPath": "/a", ".Exchanged": true}},
		{"dd if=/dev/sda1", newRec(YE_K_RAWDEV, 0, 9, 10, 9, 0).u32(YE_F_FLAGS, 0).u32(YE_F_REQUEST, 8<<20|1).ino(YE_F_PATH_INO, 5, 0, 1, 0x01021994, 0o060660).path(YE_F_PATH, "/dev/sda1", 0),
			map[string]any{"ActionType": "RawDeviceOpened", "FolderPath": "/dev/sda1", ".Device": "8:1", ".FileType": "block_device", ".OpenFlags": "O_RDONLY", "FileSize": nil}},
		{"any file read", newRec(YE_K_FILE_READ, 0, 9, 10, 9, 0).u32(YE_F_FLAGS, 0x80000).ino(YE_F_PATH_INO, 5, 99, 1, 0xef53, 0o100644).path(YE_F_PATH, "/etc/motd", 0),
			map[string]any{"ActionType": "FileRead", "FolderPath": "/etc/motd", "FileSize": 99.0, ".OpenFlags": "O_RDONLY|O_CLOEXEC", ".FileInode": "5", ".FileSystemType": "ext4"}},
	} {
		s, cp := testSensor(t)
		s.raw = true
		feed(t, s, c.r.bytes())
		ev := cp.events(t)
		if len(ev) != 1 {
			t.Errorf("%s: %d events, %d decode errors", c.name, len(ev), s.cnt.decodeErr)
			continue
		}
		wants(t, c.name, ev[0], c.want)
	}
}

// A process nobody has heard of: its number and its start are in the record, and that is enough to name it.
func TestUnknownActor(t *testing.T) {
	s, c := testSensor(t)
	feed(t, s, newRec(YE_K_FILE_DELETE, 0, 99, 4000, 77, 1000).str(YE_F_UPATH, "/tmp/x").bytes(), newRec(YE_K_EXIT, 0, 100, 4000, 77, 1000).u32(YE_F_EXIT, 0).bytes())
	ev := c.events(t)
	if len(ev) != 2 || ev[0]["InitiatingProcessUniqueId"] != s.uniqueID(4000, 77) || ev[1]["ProcessUniqueId"] != ev[0]["InitiatingProcessUniqueId"] || s.cnt.unknownActor != 1 {
		t.Errorf("%d unknown, %v", s.cnt.unknownActor, ev)
	}
}

// The details can be left out, and are there by default.
func TestDetail(t *testing.T) {
	run := func(conf string) map[string]any {
		s, c := configured(t, conf)
		feed(t, s, execRec(10, 1, 9, 9, 1000, "/usr/bin/x", "x"),
			newRec(YE_K_FILE_CREATE, 0, 9, 10, 9, 1000).ino(YE_F_PATH_INO, 77, 0, 1, 0xef53, 0o100644).u32(YE_F_FLAGS, 0x241).path(YE_F_PATH, "/srv/x", 0).bytes())
		return c.events(t)[1]
	}
	wants(t, "default", run(`{}`), map[string]any{".FileInode": "77", ".OpenFlags": "O_WRONLY|O_CREAT|O_TRUNC", ".ActorUid": 1000.0, ".FileOwnerUid": 0.0})
	wants(t, "balanced", run(`{"profile": "balanced"}`), map[string]any{".FileInode": nil, ".OpenFlags": nil, ".ActorUid": nil, "AdditionalFields": nil})
	wants(t, "balanced, full", run(`{"profile": "balanced", "detail": "full"}`), map[string]any{".FileInode": "77"})
	wants(t, "basic", run(`{"detail": "basic"}`), map[string]any{".FileInode": nil})
}

// The one path a file has from another mount namespace, and half a path, are not what a rule means.
func TestOddPaths(t *testing.T) {
	const conf = `{"filters": [{"name": "a", "action": "drop", "events": "FileCreated", "when": {"FolderPath": "/srv/*"}}, {"name": "b", "action": "drop", "events": "FileDeleted", "when": {"InitiatingProcessFolderPath": "/opt/agent"}}]}`
	file := func(p string, fl byte) []byte {
		return newRec(YE_K_FILE_CREATE, 0, 9, 10, 9, 0).ino(YE_F_PATH_INO, 5, 0, 1, 0xef53, 0o100644).path(YE_F_PATH, p, fl).bytes()
	}
	s, c := configured(t, conf)
	feed(t, s, file("/srv/a", 0), file("/srv/b", YE_PF_OTHERNS), file("/srv/c", YE_PF_TRUNC))
	ev := c.events(t)
	if len(ev) != 2 {
		t.Fatalf("%v", ev)
	}
	wants(t, "another namespace", ev[0], map[string]any{"FolderPath": "/srv/b", ".OtherMountNamespace": true})
	wants(t, "half a path", ev[1], map[string]any{"FolderPath": ".../srv/c", "FileName": "c", ".PathTruncated": true})
	// The same for the acting process, which was started from such a path.
	c.lines = nil
	feed(t, s, newRec(YE_K_EXEC, 0, 9, 11, 9, 0).ids(1, unsetID, unsetID, credSet{}).path(YE_F_EXE_PATH, "/opt/agent", YE_PF_OTHERNS).bytes(), execRec(12, 1, 9, 9, 0, "/opt/agent", "agent"))
	for _, pid := range []uint32{11, 12} {
		feed(t, s, newRec(YE_K_FILE_DELETE, 0, 9, pid, 9, 0).str(YE_F_UPATH, "/x").bytes())
	}
	if ev := c.events(t); len(ev) != 3 || ev[2]["InitiatingProcessId"] != 11.0 {
		t.Errorf("%v", ev)
	}
}

// Rules that tag: all that fit, on events that are written.
func TestTags(t *testing.T) {
	s, c := configured(t, `{"filters": [
		{"name": "1", "action": "tag", "tag": "identity", "when": {"FolderPath": "/etc/passwd"}},
		{"name": "2", "action": "tag", "tag": "identity", "when": {"FolderPath": "/etc/*"}},
		{"name": "3", "action": "tag", "tag": "root", "events": "FileDeleted", "when": {"InitiatingProcessId": 10}},
		{"name": "tmp", "action": "drop", "when": {"FolderPath": "/tmp/*"}}]}`)
	del := func(p string) []byte { return newRec(YE_K_FILE_DELETE, 0, 9, 10, 9, 0).str(YE_F_UPATH, p).bytes() }
	feed(t, s, del("/etc/passwd"), del("/srv/x"), del("/tmp/x"), createRec(10, "/srv/y"))
	ev := c.events(t)
	if len(ev) != 3 {
		t.Fatalf("%v", ev)
	}
	wants(t, "both", ev[0], map[string]any{".Tags": "identity,root", ".PathSource": "syscall_arg"})
	wants(t, "one", ev[1], map[string]any{".Tags": "root"})
	wants(t, "none", ev[2], map[string]any{".Tags": nil})
	if got := s.filt.json(true); got != `{"1":1,"2":1,"3":2}` {
		t.Errorf("counted %s", got)
	}
	if got := s.filt.dropped(); got != 1 {
		t.Errorf("%d dropped", got)
	}
	for _, bad := range []string{`{"filters": [{"name": "a b", "action": "tag", "events": "FileCreated"}]}`, `{"filters": [{"name": "a", "action": "drop", "tag": "x", "events": "FileCreated"}]}`} {
		if _, err := build(t, bad); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}

// Members of AdditionalFields can be left out of an output.
func TestDropMembers(t *testing.T) {
	st := mustBuild(t, `{"output": {"all": {"drop": ["AdditionalFields.ActorGid", "AdditionalFields.Old", "FileMode"]}}}`)
	for in, want := range map[string]string{
		`{"A":"x, \"ActorGid\":1}","ActorGid":5,"Old":{"uid":1,"x":[1,{"a":"}"}]},"New":{"uid":2},"T":true}`: `{"A":"x, \"ActorGid\":1}","New":{"uid":2},"T":true}`,
		`{"ActorGid":5}`:             ``,
		`{"Old":{"uid":1},"X":"\\"}`: `{"X":"\\"}`,
	} {
		if got := without(in, st.shapeFor("files").less); got != want {
			t.Errorf("%s\n  gives %s\n  want  %s", in, got, want)
		}
	}
	e := &Event{}
	e.S("ActionType", "X")
	e.S("AdditionalFields", `{"ActorGid":5}`)
	if got := string(renderAs(nil, e, false, st.shapeFor("files"))); got != `{"ActionType":"X"}` {
		t.Errorf("%s", got)
	}
	if _, err := build(t, `{"output": {"all": {"drop": ["AdditionalFields.Nothing"]}}}`); err == nil {
		t.Error("an unknown member was accepted")
	}
}

// The columns of the acting process are kept with their text; nothing old may stay in them.
func TestActorColumnsAreCurrent(t *testing.T) {
	s, c := testSensor(t)
	del := func(pid uint32, start uint64) []byte {
		return newRec(YE_K_FILE_DELETE, 0, 9, pid, start, 1000).str(YE_F_UPATH, "/x").bytes()
	}
	feed(t, s, execRec(100, 1, 5, 5, 1000, "/usr/bin/bash", "bash"), execRec(200, 100, 6, 7, 1000, "/usr/bin/su", "su"))
	c.lines = nil
	feed(t, s, del(200, 6), del(200, 6), del(200, 6))
	ev := c.events(t)
	for i, e := range ev {
		wants(t, "same", e, map[string]any{"InitiatingProcessFileName": "su", "InitiatingProcessParentFileName": "bash", "InitiatingProcessAccountName": "alice", "ReportId": ev[0]["ReportId"].(float64) + float64(i)})
	}
	if p := s.cache.get(200, 6); p.text == nil {
		t.Fatal("not kept: this test tests nothing")
	}
	// Another user.
	c.lines = nil
	creds := make([]byte, 32)
	feed(t, s, newRec(YE_K_CRED, 0, 9, 200, 6, 0).field(YE_F_CREDS, creds).bytes(), del(200, 6), del(200, 6))
	for _, e := range c.events(t) {
		wants(t, "after su", e, map[string]any{"InitiatingProcessAccountName": "root"})
	}
	// Another image, and a parent that has another image.
	c.lines = nil
	feed(t, s, execRec(100, 1, 5, 8, 1000, "/usr/bin/zsh", "zsh"))
	c.lines = nil
	feed(t, s, del(200, 6), del(200, 6))
	for _, e := range c.events(t) {
		wants(t, "another parent", e, map[string]any{"InitiatingProcessParentFileName": "zsh"})
	}
	// The other forms of the output are made from the columns, not from the text.
	c.lines = nil
	var plain, ascii []byte
	s.sinks = []Sink{sinkFunc(func(e *Event) { plain, ascii = render(nil, e, false), render(nil, e, true) })}
	feed(t, s, del(200, 6))
	if string(plain) != string(ascii) || e2(plain) != 1 {
		t.Errorf("%s\n%s", plain, ascii)
	}
}

func e2(b []byte) int { return strings.Count(string(b), `"InitiatingProcessFileName":`) }

func TestPolicyMessages(t *testing.T) {
	const enc = `62696E2F612062` // bin/a b
	arch, foreign, exit := "c000003e", "40000003", "60"
	if runtime.GOARCH == "arm64" {
		arch, foreign, exit = "c00000b7", "40000028", "93"
	}
	for _, c := range []struct {
		typ  uint32
		text string
		want map[string]any
	}{
		{audServiceStart, `pid=1 uid=0 auid=4294967295 ses=4294967295 msg='unit=sshd comm="systemd" exe="/usr/lib/systemd/systemd" hostname=? addr=? terminal=? res=success'`,
			map[string]any{"ActionType": "ServiceStarted", ".ServiceName": "sshd", ".Failed": nil, "InitiatingProcessId": 1.0, "LoginUid": nil}},
		{audServiceStop, `pid=1 uid=0 auid=4294967295 ses=4294967295 msg='unit=auditd comm="systemd" exe="/usr/lib/systemd/systemd" hostname=? addr=? terminal=? res=failed'`,
			map[string]any{"ActionType": "ServiceStopped", ".ServiceName": "auditd", ".Failed": true}},
		{audAvc, `avc:  denied  { read write } for  pid=77 comm="httpd" name="shadow" dev="dm-0" ino=99 scontext=system_u:system_r:httpd_t:s0 tcontext=system_u:object_r:shadow_t:s0 tclass=file permissive=0`,
			map[string]any{"ActionType": "SecurityPolicyDenied", ".Source": "selinux", ".Permissions": "read,write", ".SourceContext": "system_u:system_r:httpd_t:s0", ".TargetClass": "file", "FileName": "shadow", "FolderPath": nil, "InitiatingProcessFileName": "httpd", ".Permissive": nil}},
		{audAvc, `avc:  denied  { sys_admin } for  pid=77 comm="x" capability=21  scontext=a tcontext=b tclass=capability permissive=1`, map[string]any{".Capability": "cap_sys_admin", ".Permissive": true}},
		{audAvc, `avc:  granted  { setenforce } for  pid=77 comm="x" scontext=a tcontext=b tclass=security`, nil},
		{audUserAvc, `pid=1 uid=0 auid=4294967295 ses=4294967295 subj=x msg='avc:  denied  { start } for auid=1000 uid=1000 gid=1000 path="/usr/lib/systemd/system/x.service" cmdline="systemctl start x" scontext=u tcontext=s tclass=service permissive=0 exe="/usr/lib/systemd/systemd" sauid=0 hostname=? addr=? terminal=?'`,
			map[string]any{".Permissions": "start", "FolderPath": "/usr/lib/systemd/system/x.service", ".TargetClass": "service"}},
		{audUserAvc, `pid=1 uid=0 auid=4294967295 ses=4294967295 subj=x msg='avc:  denied  { start } for auid=1000 uid=1000 gid=1000 path="/usr/lib/systemd/system/x.service" cmdline="systemctl start x" permissive=1 scontext=mine tcontext=mine tclass=file " scontext=u tcontext=s tclass=service permissive=0 exe="/usr/lib/systemd/systemd" sauid=0 hostname=? addr=? terminal=?'`,
			map[string]any{".TargetClass": "service", ".SourceContext": "u", ".TargetContext": "s", ".Permissive": nil}},
		{audAvc, `apparmor="DENIED" operation="open" class="file" profile="/usr/sbin/cupsd" name=2F` + enc + ` pid=77 comm="cupsd" requested_mask="wr" denied_mask="w" fsuid=0 ouid=0`,
			map[string]any{".Source": "apparmor", ".Operation": "open", ".Permissions": "w", ".Profile": "/usr/sbin/cupsd", "FolderPath": "/bin/a b", "FileName": "a b"}},
		{audAvc, `apparmor="ALLOWED" operation="capable" class="cap" profile="x" pid=77 comm="x" capability=2  capname="dac_read_search"`, map[string]any{".Permissive": true, ".Capability": "dac_read_search"}},
		{audAvc, `apparmor="STATUS" operation="profile_remove" profile="unconfined" name="docker-default" pid=77 comm="apparmor_parser"`,
			map[string]any{"ActionType": "SecurityPolicyChanged", ".Operation": "profile_remove", ".Profile": "docker-default"}},
		{audSeccomp, `auid=1000 uid=1000 gid=1000 ses=3 pid=77 comm="x" exe="/opt/x" sig=31 arch=` + arch + ` syscall=` + exit + ` compat=0 ip=0x7f code=0x80000000`,
			map[string]any{".Source": "seccomp", ".SystemCall": "exit", ".Operation": "kill_process", ".Signal": 31.0, "LoginUid": 1000.0}},
		{audSeccomp, `auid=1000 uid=1000 gid=1000 ses=3 pid=77 comm="x" exe="/opt/x" sig=0 arch=` + foreign + ` syscall=1 compat=1 ip=0x7f code=0x7ffc0000`, map[string]any{".SystemCall": "exit", ".Operation": "log", ".Signal": nil}},
		{audMacStatus, `enforcing=0 old_enforcing=1 auid=1000 ses=3 enabled=1 old-enabled=1 lsm=selinux res=1`,
			map[string]any{"ActionType": "SecurityPolicyChanged", ".Operation": "set_enforcing", ".Value": "0", ".OldValue": "1", "LoginUid": 1000.0, "LoginSessionId": 3.0, "InitiatingProcessId": nil}},
		{audMacConfig, `bool=httpd_can_network val=1 old_val=0 auid=1000 ses=3`, map[string]any{".Setting": "httpd_can_network", ".Value": "1", ".OldValue": "0"}},
		{audMacLoad, `auid=1000 ses=3 lsm=selinux res=1`, map[string]any{".Operation": "policy_load"}},
		{audConfigChange, `op=set audit_enabled=0 old=1 auid=1000 ses=3 res=1`, map[string]any{"ActionType": "AuditConfigChanged", ".Operation": "set", ".Setting": "audit_enabled", ".Value": "0", ".OldValue": "1"}},
		{audConfigChange, `auid=1000 ses=3 op=remove_rule key="identity" list=4 res=1`, map[string]any{".Operation": "remove_rule", ".RuleKey": "identity"}},
		{audNetfilterCfg, `table=filter:9 family=2 entries=4 op=nft_unregister_rule pid=77 comm="nft"`, map[string]any{"ActionType": "FirewallRulesChanged", ".Table": "filter", ".Family": "ipv4", ".Entries": 4.0, ".Operation": "nft_unregister_rule", "InitiatingProcessFileName": "nft"}},
		{audNetfilterCfg, `table=x pid=1 comm="systemd" family=2 entries=0 op=nft_unregister_table y:7 family=1 entries=3 op=nft_register_table pid=77 subj=z comm="nft"`,
			map[string]any{".Table": `x pid=1 comm="systemd" family=2 entries=0 op=nft_unregister_table y`, ".Family": "inet", ".Entries": 3.0, ".Operation": "nft_register_table", "InitiatingProcessFileName": "nft"}},
		{audNetfilterCfg, `table=nat family=10 entries=5`, map[string]any{".Table": "nat", ".Family": "ipv6", "InitiatingProcessId": nil}},
		{audConfigChange, `auid=1000 ses=3 op=add_rule key="x" list=4 res=0`, map[string]any{".Operation": "add_rule", ".Failed": true}},
		{audPromiscuous, `dev=eth0 prom=0 old_prom=256 auid=1000 uid=0 gid=0 ses=3`, map[string]any{".Operation": "leave"}},
		{audPromiscuous, `dev=eth0 prom=256 old_prom=0 auid=1000 uid=0 gid=0 ses=3`, map[string]any{"ActionType": "PromiscuousModeChanged", ".Interface": "eth0", ".Operation": "enter", ".ActorUid": 0.0}},
	} {
		s, cp := testSensor(t)
		s.logon, s.users.ids = newLogons(true), map[string]uint32{}
		s.onAudit(auditFrame(c.typ, "audit(1700000000.123:456): "+c.text))
		ev := cp.events(t)
		if (c.want == nil) != (len(ev) == 0) {
			t.Errorf("%d %s: %d events", c.typ, c.text, len(ev))
			continue
		}
		if c.want != nil {
			wants(t, c.text, ev[0], c.want)
		}
	}
}

// The files keep to the space they are given: the oldest go first, and a sensor that has no room left
// counts what it cannot write.
func TestFileSpace(t *testing.T) {
	dir := t.TempDir()
	line := func(n int) *Event {
		e := &Event{}
		e.S("ActionType", "X")
		e.rid = 1
		e.S("x", strings.Repeat("a", n))
		return e
	}
	for _, h := range []string{"2026010100", "2026010101", "2026010102"} {
		if err := os.WriteFile(filepath.Join(dir, "events-"+h+".json"), make([]byte, 1<<20), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	os.WriteFile(filepath.Join(dir, "somebody-elses.json"), make([]byte, 1<<20), 0o640)
	fs, err := newFileSink(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	fs.max = 2560 << 10
	now := time.Now()
	fs.Write(line(1000), now)
	fs.Flush()
	left := fs.files()
	if fs.early != 1 || len(left) != 3 || left[0] != "events-2026010101.json" || fs.lost != 0 {
		t.Errorf("%d removed, left %v, %d lost", fs.early, left, fs.lost)
	}
	// Only the file being written is left, and it is full.
	fs.max = 100 << 10
	fs.looked = time.Time{}
	for i := 0; i < 20; i++ {
		fs.Write(line(10000), now)
		fs.Flush()
	}
	if n := len(fs.files()); n != 1 || fs.early != 3 || fs.lost < 8 || fs.lost > 12 || fs.LastErr() == nil {
		t.Errorf("%d files, %d removed, %d lost, %v", n, fs.early, fs.lost, fs.LastErr())
	}
	if _, err := os.Stat(filepath.Join(dir, "somebody-elses.json")); err != nil {
		t.Error("a file that is not the sensor's was removed")
	}
	fs.max, fs.looked = 0, time.Time{}
	fs.minFree = 1 << 60 // cut to a twentieth of the file system
	if _, floor := fs.room(); floor <= 0 || floor >= 1<<60 {
		t.Errorf("floor %d", floor)
	}
	was := fs.lost
	// Somebody has filled the disk. What is older than a day goes to make room, and nothing younger: that
	// would be what they did before.
	name := func(ago time.Duration) string {
		return "events-" + now.UTC().Add(-ago).Format("2006010215") + ".json"
	}
	for _, ago := range []time.Duration{2 * time.Hour, 23 * time.Hour, 25 * time.Hour, 48 * time.Hour} {
		os.WriteFile(filepath.Join(dir, name(ago)), make([]byte, 1000), 0o640)
	}
	fs.space = func() (int64, int64) { return 0, 1 << 20 }
	fs.early = 0
	fs.Write(line(10), now)
	fs.Flush()
	left = fs.files()
	if fs.early != 2 || len(left) != 3 || left[0] != name(23*time.Hour) || left[1] != name(2*time.Hour) || fs.lost != was+1 || fs.full == nil {
		t.Errorf("a full disk: %d removed, left %v, %d lost, %v", fs.early, left, fs.lost-was, fs.full)
	}
	was, fs.space, fs.looked = fs.lost, fs.room, time.Time{}
	fs.minFree = 1
	fs.Write(line(10), now)
	fs.Flush()
	if fs.lost != was || fs.full != nil {
		t.Errorf("there is room again and %d were lost: %v", fs.lost-was, fs.full)
	}
}

// On a small file system the space is used up long before the time for the next look has come.
func TestSmallDisk(t *testing.T) {
	dir := t.TempDir()
	fs, err := newFileSink(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	fs.minFree = 1
	const disk, floor = 8 << 20, 400 << 10
	written := func() (n int64) {
		for _, f := range fs.files() {
			if st, err := os.Stat(filepath.Join(dir, f)); err == nil {
				n += st.Size()
			}
		}
		return
	}
	looks := 0
	fs.space = func() (int64, int64) { looks++; return disk - written(), floor }
	fs.looked = time.Time{}
	e := &Event{}
	e.S("ActionType", "X")
	e.S("x", strings.Repeat("a", 1000))
	e.rid = 1
	now := time.Now()
	const events = 12000
	for i := 0; i < events; i++ {
		fs.Write(e, now)
		if i%5 == 0 {
			fs.Flush()
		}
	}
	fs.Flush()
	if n := written(); n > disk-floor || n < disk-floor-100<<10 || fs.lost == 0 || fs.lost > events-n/1100 || looks > 200 {
		t.Errorf("%d bytes written, %d events lost, looked %d times", n, fs.lost, looks)
	}
}

// Half a line at the end of the file, from a sensor that was killed, and an event of the hour before.
func TestFileContinues(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC().Truncate(time.Hour).Add(time.Minute)
	name := filepath.Join(dir, "events-"+now.Format("2006010215")+".json")
	os.WriteFile(name, []byte("{\"a\":1}\n{\"b\":"), 0o640)
	fs, _ := newFileSink(dir, 0)
	e := &Event{}
	e.S("ActionType", "X")
	e.rid = 1
	fs.Write(e, now)
	fs.Write(e, now.Add(-10*time.Minute)) // late: goes with the others
	fs.Close()
	b, _ := os.ReadFile(name)
	if want := "{\"a\":1}\n{\"b\":\n{\"ActionType\":\"X\"}\n{\"ActionType\":\"X\"}\n"; string(b) != want {
		t.Errorf("%q, want %q", b, want)
	}
	if n := len(fs.files()); n != 1 {
		t.Errorf("%d files", n)
	}
}

// What a process puts into names may be anything, and the line that comes of it is JSON, of a size that what
// follows can take, in every form.
func TestMembersFit(t *testing.T) {
	for _, ch := range []string{"\x01", "\xff", "\"", "a", "\u2028", "é"} {
		long := strings.Repeat(ch, 4090/len(ch))
		s, _ := testSensor(t)
		feed(t, s, execRec(100, 1, 5e9, 5e9, 1000, "/usr/bin/python3", "python3"),
			newRec(YE_K_FILE_SYMLINK, YE_FL_USERNS, 8e9, 100, 5e9, 1000).str(YE_F_NAME, long).str(YE_F_UPATH, "/tmp/x").bytes())
		v, _ := s.ev.Get("AdditionalFields")
		if to, ok := jsonMember(v, "SymlinkTarget"); !ok || len(to) < 1500 || len(v) > maxText+1000 {
			t.Errorf("%q: %d bytes of the target in %d", ch, len(to), len(v))
		}
		if _, ok := jsonMember(v, "UserNamespace"); !ok {
			t.Errorf("%q: what stands behind the long member is gone", ch)
		}
		for _, sh := range []*shape{nil, {objects: true}, {objects: true, ecs: true}} {
			if line := renderAs(nil, &s.ev, false, sh); !json.Valid(line) {
				t.Errorf("%q: not JSON: %.300s", ch, line)
			}
		}
	}
	var a af
	for i := range 100 {
		a.S("M"+strconv.Itoa(i), strings.Repeat("\x01", 5000))
	}
	if !json.Valid([]byte(a.String())) || len(a.b) > maxMembers+maxText+100*400 {
		t.Errorf("%d bytes for many long members", len(a.b))
	}
	// A heartbeat with the hits of hundreds of rules.
	var rules strings.Builder
	for i := range 300 {
		fmt.Fprintf(&rules, "-w /opt/application%d/config -p wa -k T1562.%03d_config_changes_app\n", i, i)
	}
	s, c := configured(t, fromRules(t, rules.String()))
	n := 0
	for _, r := range s.filt.rules {
		if r.tag != "" {
			n++
			r.hits = int64(n)
		}
	}
	s.heartbeat("interval", time.Now())
	ev := c.events(t)
	v, _ := ev[len(ev)-1]["_af"].(map[string]any)
	by, _ := v["TaggedByRule"].(map[string]any)
	sum := 0.0
	for _, x := range by {
		sum += x.(float64)
	}
	if len(by) != maxRuleCounts+1 || sum != float64(n*(n+1)/2) || v["KernelSubmitted"] == nil {
		t.Errorf("%d rules in the heartbeat, %v hits of %d", len(by), sum, n*(n+1)/2)
	}
}

// Nobody pushes out the processes of others by starting many, or a few with long command lines.
func TestCacheShares(t *testing.T) {
	for _, memory := range []bool{false, true} {
		c := newCache(1000)
		if memory {
			c = newCache(0)
			c.maxBytes = 1 << 20
		}
		for i := range uint32(200) {
			c.put(&Proc{Pid: 1 + i, Start: 1, Known: true, LoginUID: unsetID})
		}
		for i := range uint32(5000) { // a login that has a user namespace, and with it many ids
			p := &Proc{Pid: 1000 + i, Start: 1, CmdLine: strings.Repeat("x", 4000), Known: true, LoginUID: 1000}
			p.Creds[0] = 100000 + i
			c.put(p)
			c.keep(p, []field{{k: "x", s: strings.Repeat("y", 100)}}, "")
		}
		left := 0
		for i := range uint32(200) {
			if c.get(1+i, 1) != nil {
				left++
			}
		}
		n, bytes := 0, 0
		for _, s := range c.shares {
			n, bytes = n+s.n, bytes+s.bytes
		}
		if left != 200 || c.evictions == 0 || n != c.size() || bytes != c.bytes || len(c.shares) != 2 {
			t.Errorf("memory %v: %d of 200 processes of services left, %d entries and %d bytes in the shares of %d and %d", memory, left, n, bytes, c.size(), c.bytes)
		}
		for _, p := range c.byKey {
			c.drop(p)
		}
		if len(c.shares) != 0 || c.bytes != 0 {
			t.Errorf("%d shares and %d bytes of an empty cache", len(c.shares), c.bytes)
		}
	}
}

// Whoever starts processes decides how long their command lines are.
func TestCacheMemory(t *testing.T) {
	c := newCache(0)
	c.maxBytes = 1 << 20
	for i := uint32(1); i <= 2000; i++ {
		c.put(&Proc{Pid: i, Start: 1, CmdLine: strings.Repeat("x", 4000), Known: true})
	}
	sum := 0
	for _, p := range c.byKey {
		sum += p.size
	}
	if c.bytes > 1<<20 || c.bytes != sum || c.size() < 150 || c.evictions == 0 || c.get(2000, 1) == nil {
		t.Errorf("%d bytes counted, %d there, %d entries, %d given up", c.bytes, sum, c.size(), c.evictions)
	}
	n := c.size()
	c.put(&Proc{Pid: 2000, Start: 1, CmdLine: "y"}) // in place of the old one
	if c.size() != n || c.get(2000, 1).CmdLine != "y" {
		t.Errorf("%d entries, were %d", c.size(), n)
	}
}

// A clock that is set back by hours must not keep a window open that long.
func TestRepeatsAfterClockChange(t *testing.T) {
	s, c := configured(t, `{"repeats": {"DnsQuery": "10s"}}`)
	q := func(ts uint64) []byte {
		return newRec(YE_K_DNS, 0, ts, 10, 9, 0).sock(2, 1000, 53, nil, []byte{127, 0, 0, 53}).field(YE_F_DNS, dnsMsg(1, "a")).bytes()
	}
	feed(t, s, q(1e9), q(2e9))
	s.clock.offset -= int64(5 * time.Hour)
	feed(t, s, q(20e9))
	if n := len(c.lines); n != 2 {
		t.Errorf("%d events, want 2", n)
	}
}

// The values are those of the kernel's headers: x86 as in asm-generic/fcntl.h, ARM with four at other places.
func TestOpenFlagText(t *testing.T) {
	defer func() { openBits = openFlagBits(armFlags) }()
	for _, c := range []struct {
		arm  bool
		v    uint64
		want string
	}{
		{false, 0x8000, "O_RDONLY"}, // what a 64-bit program gets without asking
		{false, 0x98800, "O_RDONLY|O_NONBLOCK|O_DIRECTORY|O_CLOEXEC"},
		{false, 0x410002, "O_RDWR|O_TMPFILE"},
		{false, 0x105001, "O_WRONLY|O_SYNC|O_DIRECT"},
		{false, 0x1001, "O_WRONLY|O_DSYNC"},
		{false, 0x2020000, "O_RDONLY|O_NOFOLLOW|0x2000000"},
		{true, 0x84000, "O_RDONLY|O_DIRECTORY|O_CLOEXEC"},
		{true, 0x38001, "O_WRONLY|O_DIRECT|O_NOFOLLOW"},
		{true, 0x404002, "O_RDWR|O_TMPFILE"},
	} {
		openBits = openFlagBits(c.arm)
		if got := openFlagText(c.v); got != c.want {
			t.Errorf("arm %v, %#x: %s, want %s", c.arm, c.v, got, c.want)
		}
	}
	if n, x := sysName(59, false), sysName(59|x32Bit, false); n != x || strings.HasPrefix(n, "syscall_") {
		t.Errorf("call 59 is %s, and %s in an x32 program", n, x)
	}
}
