// logon.go: who logged on, who failed to, and what happened to the accounts.
//
// The source is what user space programs report to the kernel's audit system: PAM reports every
// authentication and every session, sshd its failed attempts, useradd and passwd what they
// changed. ye-kern listens to the copies the kernel sends to every reader (kern/audit.c); no
// audit rule is set and auditd is neither needed nor disturbed. A message looks like this:
//
//	audit(1700000000.123:456): pid=812 uid=0 auid=1000 ses=3 subj=... msg='op=PAM:session_open
//	grantors=pam_unix acct="anna" exe="/usr/sbin/sshd" hostname=192.0.2.7 addr=192.0.2.7
//	terminal=ssh res=success'
//
// What can be trusted in it: everything in front of msg= was written by the kernel (the process
// id, the user id, the login id and the session). What is inside the quotes is the word of the
// program that sent it, and any program with CAP_AUDIT_WRITE can send one, root in a Docker
// container with its default capabilities included. So the acting process of the event comes
// from the kernel's part and the process table, never from exe=, and an exe= that is not what
// that process runs is reported (ClaimedExe).
//
// The login id is no proof either. The kernel lets a process whose login id was never set, which is
// every service, write any number there, once, and gives it a session number for it. A login
// program does that as root. A login id that a process without root gave itself is therefore not
// written as a logon but as what it is: LoginUidSet.
//
// Without these messages (auditing switched off, no CAP_AUDIT_READ, a network namespace of its
// own) LogonSuccess is still possible, with less in it: the kernel numbers login sessions, and
// the first program with a new session number means that somebody logged on, provided that a login
// program of the system is behind it.
package main

import (
	"encoding/hex"
	"net"
	"path"
	"strconv"
	"strings"
	"time"
)

// The message types (include/uapi/linux/audit.h) that are looked at here.
const (
	audLogin      = 1006
	audUserAuth   = 1100
	audUserAcct   = 1101
	audUserMgmt   = 1102
	audUserStart  = 1105
	audUserEnd    = 1106
	audChauthtok  = 1108
	audUserErr    = 1109
	audUserLogin  = 1112
	audUserLogout = 1113
	audAddUser    = 1114
	audDelUser    = 1115
	audAddGroup   = 1116
	audDelGroup   = 1117
	audUserCmd    = 1123
	audGrpMgmt    = 1132
	audGrpChauth  = 1133
)

// logons is the state of the module.
type logons struct {
	on       bool
	messages int64                  // audit messages received, all types ye-kern passes on
	sessions map[uint32]bool        // login sessions a LogonSuccess was written for, or that were there at start
	waiting  map[uint32]*newSession // sessions seen by number whose PAM message may still come
	failing  map[uint32]*failedTry  // by process id: attempts sshd reported, until it is clear what became of them
	recent   map[string]time.Time   // account changes just reported: the tools report one change several times
	pamSaid  map[uint32]time.Time   // by process id: PAM reported a failure for it, so sshd's own message about it is the second
	nameless []*lateName            // changes of accounts whose name is not in the files yet
	noRoom   int64                  // sessions and attempts that were not followed because a table was full, since the last report
}

const (
	maxFollowed = 4096 // entries in each of the tables above
	maxNameless = 256  // account events that wait for a name; one more is written without
)

type newSession struct {
	p    *Proc
	uid  uint32
	from string // what gave the session away: "audit_login" or "session_id"
	self bool   // the process gave itself the login id, and was not root
	t    time.Time
}

type failedTry struct {
	acct, addr string
	p          *Proc
	n          int64
	last       time.Time
	uid        uint32
}

// lateName is an account event that waits for the name that belongs to its number. useradd and
// groupadd report the new account before they put the new file in its place.
type lateName struct {
	id           uint32
	group, isNew bool
	t            time.Time
	write        func(name string)
}

func newLogons(on bool) *logons {
	return &logons{on: on, sessions: map[uint32]bool{}, waiting: map[uint32]*newSession{}, failing: map[uint32]*failedTry{}, recent: map[string]time.Time{},
		pamSaid: map[uint32]time.Time{}}
}

// auditMsg is one message taken apart. head has the kernel's own part, msg the program's.
type auditMsg struct {
	t    time.Time
	head map[string]string
	msg  map[string]string
	raw  string // the text behind the time stamp
}

// parseAudit takes a message apart. Values are written in three ways: in double quotes, as bare
// words, and as hex digits where a value has a space, a quote or a byte that is not printable
// (the kernel's and libaudit's convention). Only the names that can be encoded are decoded, or
// an account called "beef" would turn into two bytes.
func parseAudit(b []byte) (auditMsg, bool) {
	var m auditMsg
	s := strings.TrimRight(string(b), "\x00\n")
	if !strings.HasPrefix(s, "audit(") {
		return m, false
	}
	stamp, rest, ok := strings.Cut(s[6:], "): ")
	if !ok {
		if stamp, rest, ok = strings.Cut(s[6:], "):"); !ok {
			return m, false
		}
	}
	sec, frac, _ := strings.Cut(stamp, ".")
	ms, _, _ := strings.Cut(frac, ":")
	n, err := strconv.ParseInt(sec, 10, 64)
	if err != nil {
		return m, false
	}
	k, _ := strconv.ParseInt(ms, 10, 64)
	m.t = time.Unix(n, k*int64(time.Millisecond)).UTC()
	m.raw = rest
	head, msg, _ := strings.Cut(rest, " msg='")
	m.head = auditPairs(head)
	// The program's part ends at the last quote: a value inside may have one of its own.
	if i := strings.LastIndexByte(msg, '\''); i >= 0 {
		msg = msg[:i]
	}
	m.msg = auditPairs(msg)
	return m, true
}

var encodable = map[string]bool{"acct": true, "exe": true, "cmd": true, "cwd": true, "grp": true, "new_group": true,
	"comm": true, "name": true, "path": true, "profile": true, "key": true, "unit": true, "peer": true, "target": true, "dir": true}

// auditPairs splits name=value pairs. The first one of a name counts: what follows may have been
// put there by whoever chose a value. op= is the exception in form: "op=adding user to group" has
// bare spaces, so it runs up to the next name.
func auditPairs(s string) map[string]string {
	out := map[string]string{}
	for i := 0; i < len(s); {
		for i < len(s) && (s[i] == ' ' || s[i] == ',') {
			i++
		}
		j := i
		for j < len(s) && s[j] != '=' && s[j] != ' ' {
			j++
		}
		if j >= len(s) || s[j] != '=' {
			i = j
			continue
		}
		name := s[i:j]
		i = j + 1
		var v string
		quoted := i < len(s) && s[i] == '"'
		if quoted {
			e := strings.IndexByte(s[i+1:], '"')
			if e < 0 {
				e = len(s) - i - 1
			}
			v = s[i+1 : i+1+e]
			i += e + 2
		} else {
			e := i
			for e < len(s) && s[e] != ' ' {
				e++
			}
			if name == "op" { // take in the words that are not name=value
				for e < len(s) {
					w := e + 1
					x := w
					for x < len(s) && s[x] != ' ' {
						x++
					}
					if x > len(s) || w >= len(s) || strings.IndexByte(s[w:x], '=') >= 0 {
						break
					}
					e = x
				}
			}
			v = s[i:e]
			i = e
			if encodable[name] && len(v) >= 2 && len(v)%2 == 0 {
				if d, err := hex.DecodeString(v); err == nil && isUpperHex(v) {
					v = strings.TrimRight(string(d), "\x00")
				}
			}
		}
		if v == "?" || v == "(null)" || v == "(none)" {
			v = ""
		}
		if _, dup := out[name]; !dup {
			out[name] = v
		}
	}
	return out
}

func isUpperHex(s string) bool {
	return strings.Trim(s, "0123456789ABCDEF") == ""
}

func auditNum(m map[string]string, k string) uint32 {
	n, err := strconv.ParseUint(m[k], 10, 32)
	if err != nil {
		return unsetID
	}
	return uint32(n)
}

// logonType says what kind of session it is, from the program that opened it: the values of the
// LogonType column of Defender's DeviceLogonEvents, and Elevation for a program that runs
// something as another user inside a session that exists already.
func logonType(prog, terminal string) string {
	switch strings.TrimSuffix(prog, "-session") {
	case "sshd", "dropbear", "xrdp-sesman", "in.telnetd", "telnetd", "mosh-server":
		return "RemoteInteractive"
	case "cron", "crond", "atd", "anacron", "fcron", "cronie":
		return "Batch"
	case "systemd", "(systemd)", "systemd-user":
		return "Service"
	case "sudo", "su", "runuser", "pkexec", "doas", "polkit-agent-helper-1", "sg", "newgrp":
		return "Elevation"
	case "vsftpd", "proftpd", "smbd", "dovecot", "auth", "cockpit", "nginx", "httpd", "apache2", "pure-ftpd":
		return "Network"
	case "login", "gdm", "sddm", "sddm-helper", "lightdm", "agetty", "greetd", "ly":
		return "Interactive"
	}
	if strings.HasPrefix(prog, "gdm-") {
		return "Interactive"
	}
	return "Other"
}

// onAudit handles one frame: the type and the text.
func (s *Sensor) onAudit(b []byte) {
	if s.logon == nil || !s.logon.on || len(b) < 4 {
		return
	}
	l := s.logon
	typ := le.Uint32(b[0:4])
	m, ok := parseAudit(b[4:])
	if !ok {
		s.cnt.decodeErr++
		return
	}
	l.messages++
	if s.policyMessage(typ, m) {
		return
	}
	pid, uid, ses := auditNum(m.head, "pid"), auditNum(m.head, "uid"), auditNum(m.head, "ses")
	p := s.cache.pid(pid)
	if p == nil {
		p = s.cache.unknown(pid, 0, s.users.name(uid))
	}
	failed := m.msg["res"] == "failed" || m.msg["res"] == "0"
	op := m.msg["op"]
	switch typ {
	case audLogin:
		// The kernel gave out a session number. What PAM says about it comes a moment later, on
		// a host whose PAM reports at all.
		if auditNum(m.head, "res") == 1 && ses != unsetID {
			l.wait(ses, &newSession{p: p, uid: auditNum(m.head, "auid"), from: "audit_login", self: uid != 0, t: m.t})
		}
	case audUserAuth, audUserAcct:
		if failed && !strings.HasPrefix(op, "PAM:") {
			l.attempt(pid, p, m) // sshd about a key it did not take: the next one may do (RHEL)
		} else if failed {
			delete(l.failing, pid)
			if len(l.pamSaid) >= maxFollowed {
				l.pamSaid = map[uint32]time.Time{}
			}
			l.pamSaid[pid], l.pamSaid[p.PPid] = m.t, m.t // sshd asks PAM in a child for some methods
			s.logonEvent("LogonFailed", m, p, uid, ses, reasonOf(op, typ))
		} else if typ == audUserAuth && op != "pubkey" && op != "key" {
			delete(l.failing, pid) // the attempts before it were tries of one successful logon
			delete(l.pamSaid, pid)
		}
	case audUserStart:
		if !strings.HasPrefix(op, "PAM:session_open") {
			return // sshd's own second message about the same session (RHEL)
		}
		if failed {
			s.logonEvent("LogonFailed", m, p, uid, ses, "session")
			return
		}
		delete(l.failing, pid)
		if ses != unsetID {
			delete(l.waiting, ses)
			l.remember(ses)
		}
		s.logonEvent("LogonSuccess", m, p, uid, ses, "")
	case audUserEnd:
		if strings.HasPrefix(op, "PAM:session_close") && !failed {
			s.logonEvent("LogonSessionEnded", m, p, uid, ses, "")
		}
	case audUserLogin:
		// sshd reports every method that did not work, the first question of every client (which
		// methods are there?) and every key it offered included. A failure is only reported when
		// the connection ends without a logon.
		if failed {
			l.attempt(pid, p, m)
		} else {
			delete(l.failing, pid)
		}
	case audUserCmd:
		if failed { // sudo said no. What it allowed is in the process events
			s.logonEvent("LogonFailed", m, p, uid, ses, "command_not_allowed")
		}
	case audUserErr:
		if failed {
			s.logonEvent("LogonFailed", m, p, uid, ses, "error")
		}
	default:
		s.accountEvent(typ, op, m, p, uid, ses, failed)
	}
}

// attempt notes a method that did not work on a connection that is still open.
func (l *logons) attempt(pid uint32, p *Proc, m auditMsg) {
	if t, ok := l.pamSaid[pid]; ok && recent(m.t, t, failGrace) {
		return
	}
	f := l.failing[pid]
	if f == nil {
		if len(l.failing) >= maxFollowed {
			l.noRoom++
			return
		}
		f = &failedTry{p: p, uid: auditNum(m.msg, "id")}
		l.failing[pid] = f
	}
	f.n++
	f.last = m.t
	if a := m.msg["acct"]; a != "" {
		f.acct = a
	}
	if a := m.msg["addr"]; a != "" {
		f.addr = a
	}
}

// reasonOf turns the step of PAM that failed into a word.
func reasonOf(op string, typ uint32) string {
	if v, ok := strings.CutPrefix(op, "PAM:"); ok {
		return v // authentication, accounting, bad_ident
	}
	if typ == audUserAcct {
		return "accounting"
	}
	return "authentication"
}

// wait notes a session that nobody has reported yet. The kernel's own message about it knows
// more than its number in a process does.
func (l *logons) wait(ses uint32, w *newSession) {
	if l.sessions[ses] {
		return
	}
	if old := l.waiting[ses]; old != nil {
		if old.from == "session_id" && w.from == "audit_login" {
			w.t = old.t
			l.waiting[ses] = w
		}
		return
	}
	if len(l.waiting) >= maxFollowed {
		l.noRoom++
		return
	}
	l.waiting[ses] = w
}

// remember keeps the sessions that were reported. The numbers are never used twice until the next
// boot, so the set is only bounded against a host with very many logons.
func (l *logons) remember(ses uint32) {
	if len(l.sessions) >= 65536 {
		l.sessions = map[uint32]bool{}
	}
	l.sessions[ses] = true
}

// logonEvent writes one of the logon event types from a message.
func (s *Sensor) logonEvent(action string, m auditMsg, p *Proc, uid, ses uint32, reason string) {
	e := s.begin(action, m.t)
	acct := m.msg["acct"]
	e.S("AccountName", acct)
	if id := auditNum(m.msg, "id"); id != unsetID {
		e.I("AccountUid", int64(id))
	} else if id, ok := s.users.id(acct); ok {
		e.I("AccountUid", int64(id))
	}
	prog := p.FileName
	if prog == "" || !p.Known {
		prog = path.Base(m.msg["exe"])
	}
	lt := logonType(prog, m.msg["terminal"])
	e.S("LogonType", lt)
	addr := m.msg["addr"]
	if ip := net.ParseIP(addr); ip != nil {
		e.S("RemoteIP", ip.String())
	}
	var a af
	a.S("Source", "audit")
	if reason != "" {
		a.S("FailureReason", reason)
	}
	if v := m.msg["terminal"]; v != "" {
		a.S("Terminal", v)
	}
	if v := m.msg["hostname"]; v != "" && v != addr {
		a.S("RemoteDeviceName", v)
	}
	if v := m.msg["grantors"]; v != "" {
		a.S("PamModules", v)
	}
	if v := m.msg["cmd"]; v != "" {
		a.S("Command", s.red.apply(v))
	}
	s.claimed(&a, m, p)
	s.addActorIds(e, p, m, ses)
	e.AF(&a)
	s.emit(e, m.t)
}

// claimed notes a program that calls itself something else than what it was started from. An
// upgrade replaces the file of a running program, and /bin and /usr/bin are one directory on most
// systems: neither makes a difference.
func (s *Sensor) claimed(a *af, m auditMsg, p *Proc) {
	exe := m.msg["exe"]
	if exe != "" && p.Known && p.FolderPath != "" && p.FolderPath != unknown && samePlace(exe) != samePlace(p.FolderPath) {
		a.S("ClaimedExe", exe)
	}
}

// samePlace brings the path of a program into one form: without the note that the file was
// deleted, and with /usr in front of the directories that moved there.
func samePlace(p string) string {
	p = strings.TrimSuffix(p, " (deleted)")
	for _, d := range []string{"/bin/", "/sbin/", "/lib/", "/lib64/"} {
		if strings.HasPrefix(p, d) {
			return "/usr" + p
		}
	}
	return p
}

// systemProgram reports whether a program is where the system keeps its own, which only root
// can write.
func systemProgram(p string) bool {
	return strings.HasPrefix(samePlace(p), "/usr/") && !strings.HasPrefix(p, "/usr/local/")
}

// openedBy finds the login program behind the first program of a new session: its parent, or one
// further up, since a login program works through children of its own. nil when there is none. Not
// every program that has to do with accounts opens sessions: sudo keeps the one it is in, a web server
// has none, and systemd is the ancestor of everything, so it counts only as the first program itself,
// which the user's own systemd is.
func (s *Sensor) openedBy(p *Proc) *Proc {
	q := p
	for i := 0; i < 4 && q != nil; i++ {
		if systemProgram(q.FolderPath) && !q.odd {
			switch logonType(q.FileName, "") {
			case "RemoteInteractive", "Interactive", "Batch":
				if q != p {
					return q
				}
			case "Service":
				if q == p {
					return q
				}
			}
		}
		q = s.cache.pid(q.PPid)
	}
	return nil
}

// addActorIds is addActor with the login id and session of the message, which are newer than
// what the process table has: a login program gets them after it was started.
func (s *Sensor) addActorIds(e *Event, p *Proc, m auditMsg, ses uint32) {
	q := *p
	if v := auditNum(m.head, "auid"); v != unsetID {
		q.LoginUID = v
	}
	if ses != unsetID {
		q.Session = ses
	}
	if q.LoginUID != p.LoginUID || q.Session != p.Session {
		q.changed()
	}
	s.addActor(e, &q)
}

// accountEvent writes what was done to an account or a group. The tools of shadow-utils send
// several messages for one change (the user, its group, its home directory), each with an op of its
// own; what is about the same account from the same process within two seconds is one event.
func (s *Sensor) accountEvent(typ uint32, op string, m auditMsg, p *Proc, uid, ses uint32, failed bool) {
	action := ""
	lop := strings.ReplaceAll(strings.ToLower(op), "-", " ")
	switch typ {
	case audAddUser:
		action = "UserAccountCreated"
	case audDelUser:
		action = "UserAccountDeleted"
	case audAddGroup:
		action = "SecurityGroupCreated"
	case audDelGroup:
		action = "SecurityGroupDeleted"
	case audChauthtok, audGrpChauth:
		// usermod and chage report with this type whatever they change about an account: the uid,
		// the shell, when the password ends.
		action = "UserAccountModified"
		if op == "" || strings.Contains(lop, "chauthtok") || strings.Contains(lop, "password") || strings.Contains(lop, "passwd") {
			action = "PasswordChangeAttempt"
			for _, w := range []string{"expir", "aging", "inactiv", "lock", "minimum", "maximum", "warn", "last change"} {
				if strings.Contains(lop, w) {
					action = "UserAccountModified"
				}
			}
		}
	case audUserMgmt, audGrpMgmt:
		action = "UserAccountModified"
	default:
		return
	}
	if strings.Contains(lop, "group") && (strings.Contains(lop, "user") || strings.Contains(lop, "member")) {
		switch {
		case strings.Contains(lop, "add"):
			action = "UserAccountAddedToLocalGroup"
		case strings.Contains(lop, "delet"), strings.Contains(lop, "remov"):
			action = "UserAccountRemovedFromLocalGroup"
		}
	}
	acct, grp := m.msg["acct"], m.msg["grp"]
	if grp == "" {
		grp = m.msg["new_group"]
	}
	// libaudit writes the name or the number, not both: RHEL's groupadd, passwd and userdel give
	// the number. In a message about a group both mean the group, unless it names one besides.
	id := auditNum(m.msg, "id")
	aboutGroup := grp == "" && (typ == audAddGroup || typ == audDelGroup || typ == audGrpMgmt || typ == audGrpChauth)
	// The files are the host's: what a number means in a container they do not say.
	gone := action == "UserAccountDeleted" || action == "SecurityGroupDeleted"
	wait := false
	if acct == "" && id != unsetID && p.ContainerID == "" {
		acct = s.users.changed(id, aboutGroup, gone)
		wait = acct == "" && !gone && !failed && len(s.logon.nameless) < maxNameless
	}
	// Two different changes are two events: the operation is part of what makes a message the same,
	// except for the additions that every new account comes with.
	what := lop
	if action != "UserAccountModified" && action != "PasswordChangeAttempt" {
		what = ""
	}
	// It is remembered by name and by number, because one of its messages can have the one and the
	// next the other.
	whom, seen := []string{acct}, false
	if id != unsetID {
		whom = []string{strconv.Itoa(int(id)), acct}
	}
	if len(s.logon.recent) >= 1024 {
		s.logon.recent = map[string]time.Time{}
	}
	for i, w := range whom {
		if w == "" && i > 0 {
			break
		}
		key := strings.Join([]string{action, w, grp, what, strconv.FormatBool(failed), strconv.Itoa(int(p.Pid))}, "\x00")
		if last, ok := s.logon.recent[key]; ok && recent(m.t, last, 2*time.Second) {
			seen = true
			continue
		}
		s.logon.recent[key] = m.t
	}
	if seen {
		return
	}

	q := *p // as it is now, for the event that waits
	write := func(acct string) { s.writeAccount(action, op, acct, grp, id, aboutGroup, failed, m, &q, ses) }
	if wait {
		isNew := action == "UserAccountCreated" || action == "SecurityGroupCreated"
		s.logon.nameless = append(s.logon.nameless, &lateName{id: id, group: aboutGroup, isNew: isNew, t: m.t, write: write})
		return
	}
	write(acct)
}

func (s *Sensor) writeAccount(action, op, acct, grp string, id uint32, aboutGroup, failed bool, m auditMsg, p *Proc, ses uint32) {
	if aboutGroup {
		grp = acct
	}
	e := s.begin(action, m.t)
	e.S("AccountName", acct)
	if id != unsetID && !aboutGroup {
		e.I("AccountUid", int64(id))
	}
	if ip := net.ParseIP(m.msg["addr"]); ip != nil {
		e.S("RemoteIP", ip.String())
	}
	var a af
	a.S("Source", "audit")
	a.S("Operation", op)
	if grp != "" {
		a.S("GroupName", grp)
	}
	if id != unsetID && aboutGroup {
		a.I("GroupId", int64(id))
	}
	if failed {
		a.T("Failed")
	}
	s.claimed(&a, m, p)
	s.addActorIds(e, p, m, ses)
	e.AF(&a)
	s.emit(e, m.t)
}

// sessionSeen is told of every program that is started (live) and of every process that was there
// at start. A session number that nobody has reported yet is a logon.
func (s *Sensor) sessionSeen(p *Proc, live bool, t time.Time) {
	l := s.logon
	if l == nil || !l.on || p.Session == unsetID || p.Session == 0 || l.sessions[p.Session] {
		return
	}
	if !live {
		l.remember(p.Session)
		return
	}
	if l.waiting[p.Session] == nil {
		l.wait(p.Session, &newSession{p: p, uid: p.LoginUID, from: "session_id", t: t})
	}
}

// How long the module waits for PAM's message before it writes what it has, and for sshd to end
// or succeed after a failed method.
const (
	logonGrace = 3 * time.Second
	nameGrace  = 5 * time.Second   // for a tool to put the new account into the file
	failGrace  = 130 * time.Second // sshd gives a client 120 s (LoginGraceTime)
)

// logonTick writes what has waited long enough. With all set (the sensor stops) nothing waits.
func (s *Sensor) logonTick(now time.Time, all bool) {
	l := s.logon
	if l == nil || !l.on {
		return
	}
	wait := l.nameless[:0]
	for _, w := range l.nameless {
		over := all || !recent(now, w.t, nameGrace)
		// What there is no more when the time is up may have been deleted meanwhile, but a new
		// account does not get the name of an earlier one.
		name := s.users.changed(w.id, w.group, over && !w.isNew)
		if name == "" && !over {
			wait = append(wait, w)
			continue
		}
		w.write(name)
	}
	clear(l.nameless[len(wait):])
	l.nameless = wait
	for ses, w := range l.waiting {
		if !all && recent(now, w.t, logonGrace) {
			continue
		}
		delete(l.waiting, ses)
		if l.sessions[ses] {
			continue
		}
		l.remember(ses)
		// The program that opened the session is the one that logged the user on: the process
		// itself for the kernel's message, one of its ancestors for the first program of a session.
		opener := w.p
		if w.from == "session_id" {
			if opener = s.openedBy(w.p); opener == nil {
				opener, w.self = w.p, true
			}
		}
		action := "LogonSuccess"
		if w.self {
			action = "LoginUidSet"
		}
		e := s.begin(action, w.t)
		e.S("AccountName", s.users.name(w.uid))
		e.I("AccountUid", int64(w.uid))
		if !w.self {
			e.S("LogonType", logonType(opener.FileName, ""))
		}
		var a af
		a.S("Source", w.from)
		q := *w.p
		q.Session, q.LoginUID = ses, w.uid
		q.changed()
		s.addActor(e, &q)
		e.AF(&a)
		s.emit(e, w.t)
	}
	for pid, f := range l.failing {
		if all || !recent(now, f.last, failGrace) || f.p.exitedAt != 0 {
			delete(l.failing, pid)
			s.triesEvent(f)
		}
	}
	for k, t := range l.recent {
		if !recent(now, t, time.Minute) {
			delete(l.recent, k)
		}
	}
	for k, t := range l.pamSaid {
		if !recent(now, t, failGrace) {
			delete(l.pamSaid, k)
		}
	}
	if l.noRoom > 0 {
		n := l.noRoom
		l.noRoom = 0
		s.dropped("logon_table_full", n, "", now)
	}
}

// triesEvent writes the failed attempts of one connection as one event.
func (s *Sensor) triesEvent(f *failedTry) {
	e := s.begin("LogonFailed", f.last)
	e.S("AccountName", f.acct)
	if f.uid != unsetID {
		e.I("AccountUid", int64(f.uid))
	}
	e.S("LogonType", logonType(f.p.FileName, ""))
	if ip := net.ParseIP(f.addr); ip != nil {
		e.S("RemoteIP", ip.String())
	}
	var a af
	a.S("Source", "audit")
	a.S("FailureReason", "no_method_succeeded")
	a.I("Attempts", f.n)
	s.addActor(e, f.p)
	e.AF(&a)
	s.emit(e, f.last)
}
