package main

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

// auditFrame is what ye-kern sends for one message: the type and the text.
func auditFrame(typ uint32, text string) []byte {
	b := make([]byte, 4, 4+len(text)+1)
	binary.LittleEndian.PutUint32(b, typ)
	return append(append(b, text...), 0)
}

func logonSensor(t testing.TB) (*Sensor, *capture) {
	s, c := testSensor(t)
	s.logon = newLogons(true)
	s.users.ids = map[string]uint32{"root": 0, "alice": 1000}
	return s, c
}

const ssn = "audit(1790000100.250:77): pid=812 uid=0 auid=1000 ses=9 subj=system_u:system_r:sshd_t:s0-s0:c0.c1023 msg='"

// One logon over ssh as Debian and RHEL report it: the messages of PAM, of sshd itself and of
// the kernel together are one event.
func TestLogonOverSSH(t *testing.T) {
	s, c := logonSensor(t)
	feed(t, s, newRec(YE_K_EXEC, 0, 5, 812, 5, 0).ids(1, unsetID, unsetID, credSet{}).path(YE_F_EXE_PATH, "/usr/sbin/sshd", 0).
		ino(YE_F_EXE_INO, 1, 1, 1, 0xef53, 0o100755).field(YE_F_ARGV, argv("sshd: alice [priv]")).bytes())
	c.lines = nil
	for _, m := range []struct {
		typ  uint32
		text string
	}{
		{audUserLogin, `audit(1790000099.000:70): pid=812 uid=0 auid=4294967295 ses=4294967295 msg='op=login acct="alice" exe="/usr/sbin/sshd" hostname=? addr=192.0.2.7 terminal=ssh res=failed'`},
		{audUserAuth, `audit(1790000100.000:71): pid=812 uid=0 auid=4294967295 ses=4294967295 msg='op=pubkey acct="alice" exe="/usr/sbin/sshd" hostname=? addr=192.0.2.7 terminal=? res=failed'`},
		{audUserAcct, `audit(1790000100.100:72): pid=812 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:accounting grantors=pam_unix acct="alice" exe="/usr/sbin/sshd" hostname=192.0.2.7 addr=192.0.2.7 terminal=ssh res=success'`},
		{audLogin, `audit(1790000100.200:73): pid=812 uid=0 old-auid=4294967295 auid=1000 tty=(none) old-ses=4294967295 ses=9 res=1`},
		{audUserStart, ssn + `op=PAM:session_open grantors=pam_selinux,pam_unix acct="alice" exe="/usr/sbin/sshd" hostname=192.0.2.7 addr=192.0.2.7 terminal=ssh res=success'`},
		{audUserLogin, ssn + `op=login id=1000 exe="/usr/sbin/sshd" hostname=? addr=192.0.2.7 terminal=/dev/pts/0 res=success'`},
		{audUserStart, ssn + `op=login id=1000 exe="/usr/sbin/sshd" hostname=? addr=192.0.2.7 terminal=/dev/pts/0 res=success'`},
	} {
		s.onAudit(auditFrame(m.typ, m.text))
	}
	s.logonTick(time.Unix(1790000500, 0), false)
	ev := c.events(t)
	// The key that was not taken and the question for the methods were steps of one logon that worked.
	if len(ev) != 1 || ev[0]["ActionType"] != "LogonSuccess" {
		t.Fatalf("events: %v", ev)
	}
	e, a := ev[0], ev[0]["_af"].(map[string]any)
	for k, v := range map[string]any{"AccountName": "alice", "AccountUid": 1000.0, "LogonType": "RemoteInteractive", "RemoteIP": "192.0.2.7",
		"InitiatingProcessFileName": "sshd", "InitiatingProcessId": 812.0, "LoginSessionId": 9.0, "LoginUid": 1000.0, "TimeGenerated": "2026-09-21T14:15:00.250Z"} {
		if e[k] != v {
			t.Errorf("%s is %v, want %v", k, e[k], v)
		}
	}
	if a["Source"] != "audit" || a["Terminal"] != "ssh" || a["ClaimedExe"] != nil {
		t.Errorf("AdditionalFields: %v", a)
	}
	// The shell of the session is started: the session is known, no second logon.
	feed(t, s, execRecSes(900, 812, 9, "/bin/bash"))
	s.logonTick(time.Unix(1790009999, 0), true)
	if n := len(c.events(t)); n != 2 { // the exec itself
		t.Errorf("%d events after the shell, want 2: %v", n, c.events(t)[1:])
	}
}

func execRecSes(pid, ppid, ses uint32, exe string) []byte {
	return newRec(YE_K_EXEC, 0, 100, pid, 99, 1000).ids(ppid, 1000, ses, credSet{1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000}).
		path(YE_F_EXE_PATH, exe, 0).ino(YE_F_EXE_INO, 2, 2, 1, 0xef53, 0o100755).field(YE_F_ARGV, argv(exe)).bytes()
}

// Failed logons: PAM's word is an event at once; what only sshd reports becomes one event with
// the number of attempts when the connection has ended without a logon.
func TestLogonFailures(t *testing.T) {
	s, c := logonSensor(t)
	s.onAudit(auditFrame(audUserAuth, `audit(1790000100.000:1): pid=50 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:authentication grantors=? acct="root" exe="/usr/sbin/sshd" hostname=203.0.113.9 addr=203.0.113.9 terminal=ssh res=failed'`))
	for i := 0; i < 3; i++ {
		s.onAudit(auditFrame(audUserLogin, `audit(1790000101.000:2): pid=51 uid=0 auid=4294967295 ses=4294967295 msg='op=login acct="oracle" exe="/usr/sbin/sshd" hostname=? addr=203.0.113.10 terminal=ssh res=failed'`))
	}
	ev := c.events(t)
	if len(ev) != 1 || ev[0]["AccountName"] != "root" || ev[0]["RemoteIP"] != "203.0.113.9" || ev[0]["_af"].(map[string]any)["FailureReason"] != "authentication" {
		t.Fatalf("PAM's failure: %v", ev)
	}
	s.logonTick(time.Unix(1790000102, 0), false)
	if len(c.lines) != 1 {
		t.Fatal("sshd's attempts were reported before the connection ended")
	}
	// sshd says of the attempt PAM has reported that it failed, too: one attempt, not two.
	s.onAudit(auditFrame(audUserLogin, `audit(1790000101.500:2): pid=50 uid=0 auid=4294967295 ses=4294967295 msg='op=login acct="root" exe="/usr/sbin/sshd" hostname=? addr=203.0.113.9 terminal=ssh res=failed'`))
	if len(s.logon.failing) != 1 {
		t.Errorf("%d attempts are open, want the one of process 51", len(s.logon.failing))
	}
	s.cache.pid(51).exitedAt = 1
	s.logonTick(time.Unix(1790000103, 0), false)
	ev = c.events(t)
	if len(ev) != 2 || ev[1]["AccountName"] != "oracle" || ev[1]["RemoteIP"] != "203.0.113.10" || ev[1]["_af"].(map[string]any)["Attempts"] != 3.0 {
		t.Fatalf("sshd's attempts: %v", ev[1:])
	}
	// sudo refused: the command is there, without the password in it.
	s.onAudit(auditFrame(audUserCmd, `audit(1790000104.000:3): pid=60 uid=1000 auid=1000 ses=4 msg='cwd="/home/alice" cmd=6D7973716C202D2D70617373776F72643D68756E74657232 exe="/usr/bin/sudo" terminal=pts/0 res=failed'`))
	last := c.events(t)[2]
	cmd, _ := last["_af"].(map[string]any)["Command"].(string)
	if last["ActionType"] != "LogonFailed" || !strings.HasPrefix(cmd, "mysql --password=") || strings.Contains(cmd, "hunter2") {
		t.Errorf("a refused sudo: %v", last)
	}
}

// A program in a container can send audit messages with its default capabilities. The kernel's
// part of the message names it all the same, and what it claims to be is shown as a claim.
func TestLogonForged(t *testing.T) {
	s, c := logonSensor(t)
	feed(t, s, newRec(YE_K_EXEC, 0, 5, 700, 5, 0).ids(1, unsetID, unsetID, credSet{}).path(YE_F_EXE_PATH, "/tmp/forge", 0).
		path(YE_F_CGROUP, "/system.slice/docker-"+strings.Repeat("ab", 32)+".scope", 0).ino(YE_F_EXE_INO, 1, 1, 1, 0xef53, 0o100755).field(YE_F_ARGV, argv("/tmp/forge")).bytes())
	c.lines = nil
	s.onAudit(auditFrame(audUserStart, `audit(1790000100.000:1): pid=700 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:session_open grantors=pam_unix acct="alice" exe="/usr/sbin/sshd" hostname=1.1.1.1 addr=1.1.1.1 terminal=ssh res=success' pid=1 uid=5 exe="/x"`))
	e := c.events(t)[0]
	if e["InitiatingProcessFolderPath"] != "/tmp/forge" || e["InitiatingProcessId"] != 700.0 || e["ContainerId"] != strings.Repeat("ab", 32) ||
		e["_af"].(map[string]any)["ClaimedExe"] != "/usr/sbin/sshd" || e["LogonType"] != "Other" {
		t.Errorf("forged message: %v", e)
	}
}

// Without audit messages a new session number is a logon; the sessions that were there at start
// are not.
func TestLogonBySession(t *testing.T) {
	s, c := logonSensor(t)
	feed(t, s, newRec(YE_K_SNAP, 0, 5, 300, 5, 1000).ids(1, 1000, 4, credSet{}).path(YE_F_EXE_PATH, "/bin/bash", 0).ino(YE_F_EXE_INO, 1, 1, 1, 0xef53, 0o100755).bytes(),
		newRec(YE_K_SNAP, 0, 5, 400, 6, 0).ids(1, unsetID, unsetID, credSet{}).path(YE_F_EXE_PATH, "/usr/sbin/sshd", 0).ino(YE_F_EXE_INO, 1, 1, 1, 0xef53, 0o100755).bytes(),
		execRecSes(301, 300, 4, "/bin/ls"), execRecSes(401, 400, 11, "/bin/bash"), execRecSes(402, 401, 11, "/bin/id"))
	s.logonTick(time.Now().Add(time.Hour), false)
	var got []map[string]any
	for _, e := range c.events(t) {
		if e["ActionType"] == "LogonSuccess" {
			got = append(got, e)
		}
	}
	if len(got) != 1 || got[0]["AccountName"] != "alice" || got[0]["LoginSessionId"] != 11.0 || got[0]["LogonType"] != "RemoteInteractive" ||
		got[0]["_af"].(map[string]any)["Source"] != "session_id" {
		t.Errorf("logons by session number: %v", got)
	}
}

// Account changes, with the several messages of shadow-utils for one change.
func TestAccountEvents(t *testing.T) {
	s, c := logonSensor(t)
	h := func(ms string) string { return "audit(1790000100." + ms + ":1): pid=80 uid=0 auid=1000 ses=4 msg='" }
	for _, m := range []struct {
		typ  uint32
		text string
	}{
		{audAddGroup, h("001") + `op=adding group acct="mallory" exe="/usr/sbin/useradd" hostname=? addr=? terminal=pts/0 res=success'`},
		{audAddUser, h("002") + `op=adding user acct="mallory" exe="/usr/sbin/useradd" hostname=? addr=? terminal=pts/0 res=success'`},
		{audAddUser, h("003") + `op=adding home directory acct="mallory" exe="/usr/sbin/useradd" hostname=? addr=? terminal=pts/0 res=success'`},
		{audUserMgmt, h("004") + `op=add-user-to-group grp="wheel" acct="mallory" exe="/usr/sbin/usermod" hostname=? addr=? terminal=pts/0 res=success'`},
		{audChauthtok, h("005") + `op=PAM:chauthtok grantors=pam_unix acct="mallory" exe="/usr/bin/passwd" hostname=? addr=? terminal=pts/0 res=success'`},
		{audDelUser, h("006") + `op=deleting user acct="mallory" exe="/usr/sbin/userdel" hostname=? addr=? terminal=pts/0 res=success'`},
	} {
		s.onAudit(auditFrame(m.typ, m.text))
	}
	want := []string{"SecurityGroupCreated", "UserAccountCreated", "UserAccountAddedToLocalGroup", "PasswordChangeAttempt", "UserAccountDeleted"}
	ev := c.events(t)
	if len(ev) != len(want) {
		t.Fatalf("%d events, want %d: %v", len(ev), len(want), ev)
	}
	for i, w := range want {
		if ev[i]["ActionType"] != w || ev[i]["AccountName"] != "mallory" {
			t.Errorf("event %d: %v, want %s", i, ev[i], w)
		}
	}
	if ev[2]["_af"].(map[string]any)["GroupName"] != "wheel" {
		t.Errorf("no group name: %v", ev[2])
	}
}

func TestParseAudit(t *testing.T) {
	m, ok := parseAudit([]byte(`audit(1.500:3): user pid=1 uid=0 auid=0 ses=1 msg='op=adding user to group acct=6120622263 grp="beef" exe="/a b" hostname=? res=success'`))
	if !ok || m.msg["op"] != "adding user to group" || m.msg["acct"] != `a b"c` || m.msg["grp"] != "beef" || m.msg["exe"] != "/a b" || m.msg["hostname"] != "" || m.msg["res"] != "success" {
		t.Errorf("%v %+v", ok, m)
	}
	if m.t != time.Unix(1, 5e8).UTC() {
		t.Errorf("time %v", m.t)
	}
	for _, bad := range []string{"", "audit(", "audit(x): a=b", "audit(1.2:3)", "type=USER"} {
		if _, ok := parseAudit([]byte(bad)); ok {
			t.Errorf("%q was taken for a message", bad)
		}
	}
}

// Whatever arrives, the module neither fails nor writes something that is not JSON.
func FuzzAudit(f *testing.F) {
	f.Add(uint32(audUserStart), ssn+`op=PAM:session_open acct="alice" exe="/usr/sbin/sshd" addr=1.2.3.4 res=success'`)
	f.Add(uint32(audUserLogin), ssn+`op=login acct=616C696365 addr=::1 res=failed'`)
	f.Add(uint32(audAddUser), ssn+`op=adding user acct="`)
	f.Add(uint32(audLogin), `audit(1.1:1): pid=1 uid=0 auid=5 ses=7 res=1`)
	f.Fuzz(func(t *testing.T, typ uint32, text string) {
		s, c := logonSensor(t)
		s.onAudit(auditFrame(typ, text))
		s.logonTick(time.Now(), true)
		c.events(t)
	})
}

// The login id is set once, by whoever is the first to do it. A service that writes one itself has
// logged nobody on.
func TestLoginUidForged(t *testing.T) {
	s, c := logonSensor(t)
	exe := func(pid, uid uint32, p string) []byte {
		return newRec(YE_K_EXEC, 0, 5, pid, 5, uid).ids(1, unsetID, unsetID, credSet{uid, uid, uid, uid, uid, uid, uid, uid}).path(YE_F_EXE_PATH, p, 0).
			ino(YE_F_EXE_INO, 1, 1, 1, 0xef53, 0o100755).field(YE_F_ARGV, argv(p)).bytes()
	}
	feed(t, s, exe(700, 33, "/usr/sbin/apache2"), exe(701, 33, "/tmp/sshd"))
	c.lines = nil
	s.onAudit(auditFrame(audLogin, `audit(1790000100.200:73): pid=700 uid=33 old-auid=4294967295 auid=1000 tty=(none) old-ses=4294967295 ses=20 res=1`))
	// Without the kernel's message: the first program of a session, behind something that only has the name of a login program.
	feed(t, s, execRecSes(901, 701, 21, "/bin/bash"))
	s.logonTick(time.Now().Add(time.Hour), false)
	var got []map[string]any
	for _, e := range c.events(t) {
		switch e["ActionType"] {
		case "LogonSuccess":
			t.Errorf("a logon: %v", e)
		case "LoginUidSet":
			got = append(got, e)
		}
	}
	if len(got) != 2 || got[0]["LogonType"] != nil || got[1]["LogonType"] != nil {
		t.Fatalf("%v", got)
	}
	for _, e := range got {
		if ses := e["LoginSessionId"]; e["AccountName"] != "alice" || ses != 20.0 && ses != 21.0 || ses == 20.0 && e["InitiatingProcessFileName"] != "apache2" {
			t.Errorf("%v", e)
		}
	}
}

// Sessions nobody can follow any more are counted, and the count is an event.
func TestLogonTableFull(t *testing.T) {
	s, c := logonSensor(t)
	p := &Proc{Pid: 5}
	for i := uint32(0); i < maxFollowed+7; i++ {
		s.logon.wait(i, &newSession{p: p, uid: 0, from: "audit_login", t: time.Unix(1790000000, 0)})
	}
	s.logonTick(time.Unix(1790000000, 0), false)
	ev := c.events(t)
	if len(ev) != 1 || ev[0]["ActionType"] != "SensorDropped" || ev[0]["_af"].(map[string]any)["Reason"] != "logon_table_full" || ev[0]["_af"].(map[string]any)["Count"] != 7.0 {
		t.Errorf("%v", ev)
	}
	// The same for connections whose failed attempts cannot be followed.
	s, c = logonSensor(t)
	for i := uint32(1); i <= maxFollowed+3; i++ {
		s.logon.attempt(i, p, auditMsg{t: time.Unix(1790000000, 0)})
	}
	s.logonTick(time.Unix(1790000001, 0), false)
	ev = c.events(t)
	if len(ev) != 1 || ev[0]["_af"].(map[string]any)["Reason"] != "logon_table_full" || ev[0]["_af"].(map[string]any)["Count"] != 3.0 {
		t.Errorf("attempts: %v", ev)
	}
}

// Two changes to one account are two events, and what usermod reports as a change of the password
// is one only if it is.
func TestAccountChanges(t *testing.T) {
	s, c := logonSensor(t)
	for i, m := range []struct{ typ, op, res string }{
		{"1108", "changing uid", "success"}, {"1108", "changing user shell", "success"}, {"1108", "changing user shell", "success"},
		{"1108", "PAM:chauthtok", "failed"}, {"1108", "PAM:chauthtok", "success"}, {"1108", "changing password", "success"}, {"1108", "changing password expiry", "success"},
	} {
		s.onAudit(auditFrame(audChauthtok, "audit(1790000100.00"+string(rune('0'+i))+`:1): pid=50 uid=0 auid=1000 ses=4 msg='op=`+strings.ReplaceAll(m.op, " ", "-")+` acct="alice" exe="/usr/sbin/usermod" hostname=? addr=? terminal=pts/0 res=`+m.res+`'`))
	}
	var got []string
	for _, e := range c.events(t) {
		got = append(got, e["ActionType"].(string))
	}
	if want := "UserAccountModified UserAccountModified PasswordChangeAttempt PasswordChangeAttempt PasswordChangeAttempt UserAccountModified"; strings.Join(got, " ") != want {
		t.Errorf("%s\nwant %s", strings.Join(got, " "), want)
	}
}

func TestSamePlace(t *testing.T) {
	for _, c := range []struct {
		a, b string
		same bool
	}{{"/bin/su", "/usr/bin/su", true}, {"/usr/sbin/sshd", "/usr/sbin/sshd (deleted)", true}, {"/usr/sbin/sshd", "/tmp/sshd", false}, {"/bin/x", "/sbin/x", false}} {
		if (samePlace(c.a) == samePlace(c.b)) != c.same {
			t.Errorf("%s, %s: want %v", c.a, c.b, c.same)
		}
	}
	if systemProgram("/usr/local/sbin/sshd") || systemProgram("/tmp/usr/sbin/sshd") || !systemProgram("/sbin/agetty") {
		t.Error("systemProgram")
	}
}
