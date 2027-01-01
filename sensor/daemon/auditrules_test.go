// auditrules_test.go: rules of auditd in, a configuration out, and the events that carry the key.
package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditRules(t *testing.T) {
	for _, c := range []struct{ rule, state, events, less, left string }{
		{"-D", "nothing to do", "", "", ""},
		{"-b 8192", "nothing to do", "", "", ""},
		{"-e 2", "nothing to do", "", "", ""},
		{"--backlog_wait_time 60000", "nothing to do", "", "", ""},
		{"-a task,never", "nothing to do", "", "", ""},
		{"-a always,exclude -F msgtype=CWD", "nothing to do", "", "", ""},
		{"-a always,task", "nothing to do", "", "", ""},
		{"-a never,task -F uid=1000", "nothing to do", "", "", ""},
		{"-a never,io_uring -S openat", "nothing to do", "", "", ""},
		{"-W /etc/passwd -p wa -k x", "not understood", "", "", ""},
		{"-d always,exit -S mount", "not understood", "", "", ""},
		{"-S mount -k x", "not understood", "", "", ""},
		{"-a always,filesystem -F fstype=tracefs", "not understood", "", "", ""},
		{"-w /srv/with a space -p wa -k x", "not understood", "", "", ""},
		{`-w /srv/with\ a\ space -p x -k x`, "covered", "ProcessCreated,FileAccessDenied", "", ""},
		{"-w", "not covered", "", "the path", ""},
		{"-w /etc/passwd -p wa -k identity", "covered", "FileCreated,FileModified,FileDeleted,FileRenamed,DirectoryCreated,DirectoryDeleted,FileModeChanged,FileOwnerChanged,FileAttributesChanged,FileCapabilitiesChanged,FileAccessDenied", "", ""},
		{"-w /etc/passwd -p r", "covered", "SensitiveFileRead,FileAccessDenied", "", ""},
		{"-w /etc/ -p r", "partly", "SensitiveFileRead,FileAccessDenied", "further down", ""},
		{"-a always,exit -F path=/usr/bin/su -F perm=x -F auid>=1000 -F auid!=unset -k p", "covered", "ProcessCreated,FileAccessDenied", "", ""},
		{"-a always,exit -F arch=b64 -S unlink,unlinkat,rename -F auid>=1000 -F auid!=4294967295 -k delete", "covered", "FileDeleted,FileAccessDenied,DirectoryDeleted,FileRenamed", "", ""},
		{"-a exit,always -F arch=b64 -S openat -F exit=-EACCES -k access", "covered", "FileAccessDenied", "", ""},
		{"-a always,exit -F arch=b64 -S openat -F exit=-13 -k access", "covered", "FileAccessDenied", "", ""},
		{"-a always,exit -F arch=b64 -S openat -F success=0 -k access", "partly", "FileAccessDenied", "not other errors", ""},
		{"-a always,exit -F arch=b64 -S openat -F exit=-ENOENT -k x", "not covered", "", "ENOENT", ""},
		{"-a always,exit -F arch=b64 -S openat -F success=1 -F auid>=1000 -k read", "partly", "FileCreated,FileModified,FileRead,RawDeviceOpened", "files in /proc and /sys", ""},
		{"-w /dev/sda -p rw -k disk", "partly", "RawDeviceOpened,SensitiveFileRead,FileCreated,FileModified,FileDeleted,FileRenamed,DirectoryCreated,DirectoryDeleted,FileAccessDenied", "of the devices", ""},
		{"-a always,exit -F arch=b64 -S openat -F a2&0100 -F success=1 -k create", "partly", "FileCreated", "files in /proc and /sys", ""},
		{"-a always,exit -F arch=b64 -S openat -F a2&01003 -F success=1 -k modify", "partly", "FileCreated,FileModified,RawDeviceOpened", "files in /proc and /sys", ""},
		{"-a always,exit -F arch=b64 -F a2&0100 -S openat -F exit=-EACCES -k create", "covered", "FileAccessDenied", "", ""},
		{"-a always,exit -F arch=b64 -S mprotect -F a2&4 -k m", "covered", "SystemCall", "", "-F a2&4"},
		{"-a always,exit -F arch=b64 -S prctl -F a0=22", "covered", "SystemCall", "", ""},
		{"-a always,exit -F arch=b64 -S clone -F a0&0x7C020000 -k ns", "covered", "NamespaceChanged", "", ""},
		{"-a always,exit -F arch=b64 -S clone -k new", "partly", "ProcessCreated", "starts no program", ""},
		{"-a always,exit -F arch=b64 -S ptrace -F a0=0x4 -k inject", "partly", "ProcessTraced,OperationDenied", "after it has attached", ""},
		{"-a always,exit -F arch=b64 -S ptrace -k inject", "partly", "ProcessTraced,OperationDenied", "after it has attached", ""},
		{"-a always,exit -F arch=b64 -S ptrace -F a0=0x10 -k inject", "covered", "ProcessTraced,OperationDenied", "", ""},
		{"-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -k setuid", "covered", "ProcessCreated,FileAccessDenied", "", ""},
		{"-a always,exit -F arch=b64 -S execve -F euid=0 -k rootcmd", "covered", "ProcessCreated,FileAccessDenied", "", "-F euid=0"},
		{"-a always,exit -F arch=b64 -S kill -F a1=9 -k kill", "partly", "ProcessSignaled,OperationDenied", "to itself", ""},
		{"-a always,exit -F arch=b64 -S socket -k s", "partly", "RawSocketCreated,OperationDenied", "raw and packet", ""},
		{"-a always,exit -F arch=b64 -F a0=2 -S socket -k s", "partly", "RawSocketCreated,OperationDenied", "raw and packet", "-F a0=2"},
		{"-a always,exit -F arch=b64 -S ioctl -k s", "partly", "FileAttributesChanged,TerminalInputInjected,FileAccessDenied", "chattr", ""},
		{"-a always,exit -F arch=b64 -S bpf -k s", "partly", "BpfProgramLoaded,OperationDenied", "loading a program", ""},
		{"-a always,exit -F arch=b64 -S adjtimex,settimeofday -k t", "partly", "SystemTimeChanged,OperationDenied", "do not set the clock", ""},
		{"-a always,exit -F arch=b64 -S setuid -k ids", "partly", "CredentialsChanged,OperationDenied", "leave the ids as they are", ""},
		{"-a always,io_uring -S openat -k ring", "partly", "FileCreated,FileModified,FileRead,RawDeviceOpened,FileAccessDenied", "Linux 6.0", ""},
		{"-a always,io_uring -S unlinkat,connect -k ring", "partly", "FileDeleted,DirectoryDeleted,FileAccessDenied", "no other operation", ""},
		{"-a always,io_uring -S connect -k ring", "not covered", "", "io_uring", ""},
		{"-w /proc/sys/kernel/panic -p w -k p", "covered", "FileCreated,FileModified,FileDeleted,FileRenamed,DirectoryCreated,DirectoryDeleted,FileAccessDenied", "", ""},
		{"-w /proc/sys/ -p w -k p", "partly", "FileCreated,FileModified,FileDeleted,FileRenamed,DirectoryCreated,DirectoryDeleted,FileAccessDenied", "watch.write", ""},
		{"-a always,exit -S open -F exit= -k x", "partly", "FileCreated,FileModified,FileRead,RawDeviceOpened,FileAccessDenied", "files in /proc and /sys", "-F exit="},
		{"-a always,exit -F arch=b64 -S clock_settime -F a0=0x0 -k time", "covered", "SystemTimeChanged,OperationDenied", "", ""},
		{"-a always,exit -F arch=b64 -S connect -k net", "partly", "ConnectionSuccess,ConnectionFailed,UnixSocketConnected,OperationDenied", "unix sockets", ""},
		{"-a always,exit -S all -F uid=0 -k all", "not covered", "", "every system call", ""},
		{"-a always,exit -F arch=b32 -S all -k 32", "partly", "", "Compat32", ""},
		{"-a always,exit -F arch!=b64 -S all -F uid>0 -k 32", "partly", "", "Compat32", ""},
		{"-a always,exit -F arch=b64 -S nosuchcall -k x", "not covered", "", "no such call", ""},
		{"-a never,exit -F arch=b64 -S sethostname,setdomainname -F uid=0 -F subj_type=x_t", "not carried over", "HostnameChanged", "", "-F subj_type=x_t"},
		{"-a never,exit -F arch=b64 -S sethostname,setdomainname -F uid=0", "covered", "HostnameChanged", "", ""},
		{"-a never,exit -F arch=b64 -S sethostname -F uid=0", "not carried over", "", "", ""},
		{"-a never,exit -F arch=b64 -S adjtimex -F uid=0", "not carried over", "", "", ""},
		{"-a never,exit -F arch=b64 -S symlinkat -F uid=1000", "not carried over", "", "", ""},
		{"-a never,exit -F arch=b64 -S setgid -F uid=1000", "not carried over", "", "", ""},
		{"-a never,exit -F arch=b64 -S ptrace -F a0=4", "not carried over", "ProcessTraced", "", "-F a0=4"},
		{"-a never,exit -F arch=b64 -S execve,execveat -F exe=/usr/bin/x", "not carried over", "", "", ""},
		{"-a never,exit -F arch=b64 -S mprotect,madvise -F exe=/usr/bin/x", "covered", "SystemCall", "", ""},
		{"-a never,exit -S all -F uid=0", "not carried over", "", "", ""},
		{"-a never,exit -F arch=b32 -S all", "not carried over", "", "", "every 32-bit call"},
		{"-a never,exit -F path=/srv/x -F perm=r", "covered", "SensitiveFileRead,FileRead", "", ""},
		{"-a never,exit -F dir=/dev/shm", "covered", "RawDeviceOpened,SensitiveFileRead,FileRead,FileCreated,FileModified,FileDeleted,FileRenamed,DirectoryCreated,DirectoryDeleted,ProcessCreated,FileModeChanged,FileOwnerChanged,FileAttributesChanged,FileCapabilitiesChanged", "", ""},
		{"-a never,exit -F path=/dev/sda -F perm=r", "partly", "SensitiveFileRead,FileRead", "", ""},
		{"-w /srv/*.key -p r -k x", "not covered", "", "the path", ""},
		{"-a never,filesystem -F fstype=tracefs", "nothing to do", "", "", ""},
		{"-a always,exit -F arch=b64 -S mount -F obj_type=x -k m", "partly", "FileSystemMounted,OperationDenied", "make-private", "-F obj_type=x"},
		{"-a always,exit -F arch=b64 -S umount2 -k m", "covered", "FileSystemUnmounted,OperationDenied", "", ""},
		{"rubbish", "not understood", "", "", ""},
	} {
		r := parseAuditRule("x:1", c.rule)
		r.check()
		if got := strings.Join(r.events, ","); r.state() != c.state || got != c.events || !strings.Contains(strings.Join(r.less, ";"), c.less) || (c.less == "") != (len(r.less) == 0) || (r.setting+r.strange == "" && strings.Join(r.left, ";") != c.left) {
			t.Errorf("%s\n  %s: %s\n  missing %q, no counterpart %q", c.rule, r.state(), got, r.less, r.left)
		}
	}
}

const someRules = `## a comment
-D
-w /etc/passwd -p wa -k identity
-w /etc/shadow -p wa -k identity
-w /srv/secret/ -p rwa -k secret
-w /srv/one -p r -k one
-a always,exit -F arch=b64 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b32 -S chmod,fchmod,fchmodat -F auid>=1000 -F auid!=unset -k perm_mod
-a always,exit -F arch=b64 -S openat -F exit=-EACCES -F auid>=1000 -F auid!=unset -k access
-a always,exit -F arch=b64 -S sethostname -k locale
-a always,exit -F path=/usr/bin/sudo -F perm=x -k priv
-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -k setuid
-a always,exit -F arch=b64 -S mprotect -k mem
-a never,exit -F path=/srv/noise -F perm=wa
-a always,exit -F arch=b64 -S openat -F success=1 -F auid>=1000 -F auid!=unset -k reads
-a always,exit -F arch=b64 -S rmdir -F auid!=unset -k people
`

func fromRules(t *testing.T, rules string) string {
	t.Helper()
	var out bytes.Buffer
	if err := fromAudit([]string{"-"}, strings.NewReader(rules), &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// The keys arrive where auditd would have put them, and nowhere else.
func TestAuditRulesOnEvents(t *testing.T) {
	conf := fromRules(t, someRules)
	s, c := configured(t, conf)
	if !strings.Contains(conf, `"FileRead": true`) || !strings.Contains(conf, `"syscalls": ["default", "mprotect"]`) || !s.watch.reads("/srv/secret/x") || !s.watch.reads("/srv/one") {
		t.Errorf("not switched on:\n%s", conf)
	}
	login := func(pid uint32, login, uid, euid uint32, exe string) []byte {
		return newRec(YE_K_EXEC, 0, 9, pid, 9, uid).ids(1, login, 5, credSet{uid, 0, uid, 0, euid, 0, euid, 0}).path(YE_F_EXE_PATH, exe, 0).field(YE_F_ARGV, []byte("x\x00")).str(YE_F_FILENAME, exe).bytes()
	}
	feed(t, s, login(1000, 1000, 1000, 1000, "/usr/bin/bash"), login(20, 2000, 2000, 2000, "/usr/bin/bash"), login(11, unsetID, 0, 0, "/usr/sbin/cron"))
	tags := func(b []byte) any {
		t.Helper()
		c.lines = nil
		feed(t, s, b)
		ev := c.events(t)
		if len(ev) == 0 {
			return "none written"
		}
		m, _ := ev[0]["_af"].(map[string]any)
		if m["Tags"] == nil {
			return ""
		}
		return m["Tags"]
	}
	path := func(kind uint8, pid uint32, p string) *rec { return newRec(kind, 0, 9, pid, 9, 0).str(YE_F_UPATH, p) }
	for _, x := range []struct {
		what string
		b    []byte
		want any
	}{
		{"passwd deleted", path(YE_K_FILE_DELETE, 11, "/etc/passwd").bytes(), "identity"},
		{"passwd moved away", path(YE_K_FILE_RENAME, 11, "/etc/passwd").str(YE_F_UPATH2, "/tmp/p").bytes(), "identity"},
		{"passwd nearly moved away", newRec(YE_K_FILE_DENIED, 0, 9, 11, 9, 0).call(YE_SC_RENAMEAT, nr(t, "renameat"), -13).str(YE_F_UPATH, "/etc/passwd").str(YE_F_UPATH2, "/tmp/p").bytes(), "identity"},
		{"passwd replaced", path(YE_K_FILE_RENAME, 11, "/etc/npasswd").str(YE_F_UPATH2, "/etc/passwd").bytes(), "identity"},
		{"another file", path(YE_K_FILE_DELETE, 11, "/etc/passwd-").bytes(), ""},
		{"a directory", path(YE_K_FILE_DELETE, 11, "/srv/secret/a/b").bytes(), "secret"},
		{"chmod by a user", path(YE_K_FILE_CHMOD, 1000, "/home/a/x").u32(YE_F_MODE, 0o700).bytes(), "perm_mod"},
		{"chmod by another user", path(YE_K_FILE_CHMOD, 20, "/home/a/x").u32(YE_F_MODE, 0o700).bytes(), "perm_mod"},
		{"rmdir by a user", path(YE_K_RMDIR, 1000, "/home/a/d").bytes(), "people"},
		{"rmdir by a service", path(YE_K_RMDIR, 11, "/home/a/d").bytes(), ""},
		{"chmod by a service", path(YE_K_FILE_CHMOD, 11, "/home/a/x").u32(YE_F_MODE, 0o700).bytes(), ""},
		{"a refused open of a user", newRec(YE_K_FILE_DENIED, 0, 9, 1000, 9, 1000).call(YE_SC_OPENAT, nr(t, "openat"), -13, 0, 0, 0).str(YE_F_UPATH, "/root/x").bytes(), "access"},
		{"a refused unlink of a user", newRec(YE_K_FILE_DENIED, 0, 9, 1000, 9, 1000).call(YE_SC_UNLINKAT, nr(t, "unlinkat"), -13, 0, 0, 0).str(YE_F_UPATH, "/root/x").bytes(), ""},
		{"sethostname refused", newRec(YE_K_OP_DENIED, 0, 9, 1000, 9, 1000).call(YE_SC_SETHOSTNAME, nr(t, "sethostname"), -1).bytes(), "locale"},
		{"something else refused", newRec(YE_K_OP_DENIED, 0, 9, 1000, 9, 1000).call(YE_SC_CHROOT, nr(t, "chroot"), -1).bytes(), ""},
		{"sudo", login(12, 1000, 1000, 0, "/usr/bin/sudo"), "priv,setuid"},
		{"sudo by root", login(13, 1000, 0, 0, "/usr/bin/sudo"), "priv"},
		{"mprotect", newRec(YE_K_SYSOP, 0, 9, 11, 9, 0).call(YE_SC_OTHER, nr(t, "mprotect"), 0, 1, 2, 3).bytes(), "mem"},
		{"a rule that says never", path(YE_K_FILE_DELETE, 11, "/srv/noise").bytes(), "none written"},
		{"read by a user", newRec(YE_K_FILE_READ, 0, 9, 1000, 9, 0).u32(YE_F_FLAGS, 0).path(YE_F_PATH, "/etc/motd", 0).bytes(), "reads"},
		{"read by a service", newRec(YE_K_FILE_READ, 0, 9, 11, 9, 0).u32(YE_F_FLAGS, 0).path(YE_F_PATH, "/etc/motd", 0).bytes(), "none written"},
	} {
		got := tags(x.b)
		if got != x.want {
			t.Errorf("%s: %v, want %v", x.what, got, x.want)
		}
	}
}

func TestAuditRulesFiles(t *testing.T) {
	dir := t.TempDir()
	run := func(paths ...string) (string, error) {
		var out bytes.Buffer
		err := fromAudit(paths, strings.NewReader("No rules\n"), &out, io.Discard)
		return out.String(), err
	}
	for _, p := range []string{dir, filepath.Join(dir, "none"), "-"} {
		if out, err := run(p); err == nil || out != "" {
			t.Errorf("%s: %v, %q", p, err, out)
		}
	}
	os.WriteFile(filepath.Join(dir, "20-b.rules"), []byte("-w /b -p wa -k b\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "10-a.rules"), []byte("-w /a -p wa -k a\r\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "c.rules.bak"), []byte("-w /c -p wa -k c\n"), 0o600)
	out, err := run(dir)
	if err != nil || !strings.Contains(out, "10-a.rules:1") || strings.Index(out, "10-a.rules:1") > strings.Index(out, "20-b.rules:1") || strings.Contains(out, "/c") || !strings.Contains(out, `"tag": "a"`) {
		t.Errorf("%v\n%s", err, out)
	}
}

// A rule that says never takes away what auditd left out, and nothing more.
func TestAuditRulesNever(t *testing.T) {
	event := func(action string, kv ...string) *Event {
		e := &Event{}
		e.S("ActionType", action)
		e.act = actionIndex[action]
		var a af
		for i := 0; i < len(kv); i += 2 {
			if m, ok := strings.CutPrefix(kv[i], "AdditionalFields."); ok {
				a.S(m, kv[i+1])
			} else {
				e.S(kv[i], kv[i+1])
			}
		}
		e.S("AdditionalFields", a.String())
		return e
	}
	for _, x := range []struct {
		rules string
		e     *Event
		want  bool
	}{
		{"-a never,exit -F path=/srv/x -F perm=wa", event("FileDeleted", "FolderPath", "/srv/x"), true},
		{"-a never,exit -F path=/srv/x -F perm=wa", event("FileDeleted", "FolderPath", "/srv/y"), false},
		{"-a never,exit -F path=/srv/x -F perm=wa", event("FileAccessDenied", "FolderPath", "/srv/x", "AdditionalFields.Operation", "openat"), false},
		// The first rule that fits counts.
		{"-w /etc/shadow -p rwa -k id\n-a never,exit -F path=/etc/shadow -F perm=r", event("SensitiveFileRead", "FolderPath", "/etc/shadow"), false},
		{"-a never,exit -F path=/etc/shadow -F perm=r\n-w /etc/shadow -p rwa -k id", event("SensitiveFileRead", "FolderPath", "/etc/shadow"), true},
		{"-w /etc/shadow -p rwa -k id\n-A never,exit -F path=/etc/shadow -F perm=r", event("SensitiveFileRead", "FolderPath", "/etc/shadow"), true},
		{"-a always,exit -S all -F uid=0 -k all\n-a never,exit -F path=/etc/shadow -F perm=r", event("SensitiveFileRead", "FolderPath", "/etc/shadow"), false},
		{"-w /etc/passwd -p wa -k id\n-a never,exit -F path=/srv/x -F perm=wa", event("FileDeleted", "FolderPath", "/srv/x"), true},
		{"-w /srv/ -p wa -k id\n-a never,exit -F path=/srv/x -F perm=wa", event("FileDeleted", "FolderPath", "/srv/x"), false},
		{"-w /srv/x/y -p wa -k id\n-a never,exit -F dir=/srv/x -F perm=wa", event("FileDeleted", "FolderPath", "/srv/x/z"), false},
		{"-w /etc/passwd -p wa -k id\n-a never,exit -F path=/srv/x -F perm=wa", event("FileRenamed", "FolderPath", "/srv/x", "PreviousFolderPath", "/etc/passwd"), false},
		{"-w /etc/passwd -p wa -k id\n-a never,exit -F path=/srv/x -F perm=wa", event("FileCreated", "FolderPath", "/srv/x"), true},
		{"-w /etc/passwd -p wa -k id\n-a never,exit -F path=/srv/x -F perm=wa", event("FileCreated", "FolderPath", "/srv/x", "AdditionalFields.HardLinkOf", "/etc/passwd"), false},
		// Only the calls it names, and only in the table it names.
		{"-a never,exit -F arch=b64 -S symlinkat -F uid=1000", event("FileCreated", "FolderPath", "/home/u/x", "AdditionalFields.ActorUid", "1000"), false},
		{"-a never,exit -F arch=b64 -S umount2", event("FileSystemUnmounted", "FolderPath", "/mnt"), true},
		{"-a never,exit -F arch=b64 -S umount2", event("FileSystemUnmounted", "FolderPath", "/mnt", "AdditionalFields.Compat32", "true"), false},
		{"-a never,exit -F arch=b32 -S umount,umount2", event("FileSystemUnmounted", "FolderPath", "/mnt"), false},
		{"-a never,exit -F arch=b32 -S umount,umount2", event("FileSystemUnmounted", "FolderPath", "/mnt", "AdditionalFields.Compat32", "true"), true},
		{"-a never,exit -F arch=b64 -S mprotect,madvise", event("SystemCall", "AdditionalFields.SystemCall", "madvise"), true},
		{"-a never,exit -F arch=b64 -S mprotect,madvise", event("SystemCall", "AdditionalFields.SystemCall", "personality"), false},
		// A login id that is not there is the largest there is.
		{"-a never,exit -F path=/srv/x -F perm=w -F auid>=1000", event("FileDeleted", "FolderPath", "/srv/x"), true},
		{"-a never,exit -F path=/srv/x -F perm=w -F auid>=1000", event("FileDeleted", "FolderPath", "/srv/x", "LoginUid", "999"), false},
		{"-a never,exit -F path=/srv/x -F perm=w -F auid>=1000 -F auid!=unset", event("FileDeleted", "FolderPath", "/srv/x"), false},
		{"-a never,exit -F path=/srv/x -F perm=w -F auid>=1000 -F auid!=unset", event("FileDeleted", "FolderPath", "/srv/x", "LoginUid", "1000"), true},
	} {
		s, _ := configured(t, fromRules(t, x.rules))
		if got := s.filt.drop(x.e); got != x.want {
			t.Errorf("%s\n  %s dropped: %v", x.rules, render(nil, x.e, false), got)
		}
	}
}

// What a rule asks for has to be switched on, every key has to arrive, and one that had to be changed is said.
func TestAuditRulesSwitchOn(t *testing.T) {
	conf := fromRules(t, "-w /proc/sys/net/ipv4/conf/all/accept_redirects -p wa -k net\n-a always,exit -F arch=b64 -S mount -k first -F key=a,b\n-a never,exit -F arch=b64 -S mprotect\n-a always,exit -F path=/srv/x -F perm=w -F auid>=1000 -k late\n-W /srv/x\n")
	s, c := configured(t, conf)
	if !s.watch.writes("/proc/sys/net/ipv4/conf/all/accept_redirects") || !s.watch.writes("/proc/sys/kernel/core_pattern") {
		t.Error("a switch of the kernel is not watched")
	}
	if !strings.Contains(conf, `"syscalls": ["default"]`) {
		t.Error("a call that nothing asks for is written down")
	}
	if !strings.Contains(conf, `the tag for the key "a,b" is a_b`) || !strings.Contains(conf, "not understood: 1") {
		t.Errorf("not said:\n%s", conf)
	}
	feed(t, s, newRec(YE_K_SYSOP, 0, 9, 11, 9, 0).call(YE_SC_MOUNT, nr(t, "mount"), 0, 0, 0, 0).path(YE_F_PATH, "/mnt", 0).bytes(),
		newRec(YE_K_FILE_DELETE, 0, 9, 11, 9, 0).str(YE_F_UPATH, "/srv/x").bytes())
	ev := c.events(t)
	if len(ev) != 2 {
		t.Fatalf("%d events", len(ev))
	}
	for i, want := range []string{"first,a_b", "late"} {
		if m, _ := ev[i]["_af"].(map[string]any); m["Tags"] != want {
			t.Errorf("tags %v, want %s", m["Tags"], want)
		}
	}
}

// Whatever stands in a file of rules, what comes out can be read, or nothing does.
func FuzzAuditRules(f *testing.F) {
	for _, l := range strings.Split(someRules, "\n") {
		f.Add(l)
	}
	f.Add("-a always,exit -F path=/\" -F perm=rwxa -k a\"b\\c\x01 -F a0=9 -S 59")
	f.Add("-w * -p r -k x")
	f.Add("-w / -k " + strings.Repeat("c", 200))
	f.Add("-a always,exit -F arch!=b64 -S all -F uid>0 -F egid!=5 -F exe=/x -k 32")
	f.Add("-A never,exit -F a1&= -F arch=b32 -S 5,all -k a -F key=b,c -F auid>1 -F auid!=2 -F exit=")
	f.Add(`-w /a\ b\\ -p rwxa -k x -a never,io_uring`)
	f.Fuzz(func(t *testing.T, line string) {
		var out bytes.Buffer
		if err := fromAudit([]string{"-"}, strings.NewReader(line), &out, io.Discard); err != nil && strings.Contains(err.Error(), "please report") {
			t.Fatalf("%q: %v", line, err)
		}
	})
}

// Columns with a number in them can be compared with more and less.
func TestNumberPatterns(t *testing.T) {
	for _, c := range []struct {
		col, pat, val string
		want          bool
	}{
		{"LoginUid", ">=1000", "1000", true}, {"LoginUid", ">=1000", "999", false}, {"LoginUid", ">1000", "1000", false}, {"LoginUid", ">1000", "1001", true},
		{"FileSize", "<=5", "5", true}, {"FileSize", "<5", "5", false}, {"FileSize", "< 5", "4", true}, {"AdditionalFields.Signal", ">=9", "9", true},
		{"AdditionalFields.Signal", ">=9", "SIGKILL", false}, {"ProcessCommandLine", ">=5", "7", false}, {"ProcessCommandLine", ">=5", ">=5", true},
	} {
		p, err := newPattern(c.col, c.pat)
		if err != nil || p.match(c.val) != c.want {
			t.Errorf("%s %s with %s: %v, %v", c.col, c.pat, c.val, !c.want, err)
		}
	}
	for _, bad := range []string{">=", ">=x", ">9223372036854775807", "<-9223372036854775808", ">>1"} {
		if _, err := newPattern("LoginUid", bad); err == nil {
			t.Errorf("%s was accepted", bad)
		}
	}
}
