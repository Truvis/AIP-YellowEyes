// policy.go: what the kernel and systemd themselves report to the audit system, besides logons
// (logon.go): what SELinux, AppArmor or a seccomp filter refused, changes of their policies, of the
// audit rules and of the firewall, services started and stopped, and network cards that listen to
// everything.
//
// Most of these messages are sent whether anybody has asked for auditing or not. Three need it switched
// on (auditctl -s says "enabled 1"): changes of the audit rules, of the firewall, and of a card's mode.
// None needs a rule.
package main

import (
	"path"
	"runtime"
	"strconv"
	"strings"
)

const (
	audUserAvc      = 1107
	audServiceStart = 1130
	audServiceStop  = 1131
	audConfigChange = 1305
	audNetfilterCfg = 1325
	audSeccomp      = 1326
	audAvc          = 1400
	audMacLoad      = 1403
	audMacStatus    = 1404
	audMacConfig    = 1405
	audPromiscuous  = 1700
)

// policyMessage writes the event for one of the types above. false: it is none of them.
func (s *Sensor) policyMessage(typ uint32, m auditMsg) bool {
	switch typ {
	case audServiceStart, audServiceStop:
		s.serviceEvent(typ, m)
	case audUserAvc:
		s.avcEvent(m, m.msg, "selinux") // a program asked on behalf of another: systemd, D-Bus
	case audAvc:
		if _, ok := m.head["apparmor"]; ok {
			s.apparmorEvent(m)
		} else {
			s.avcEvent(m, m.head, "selinux")
		}
	case audSeccomp:
		s.seccompEvent(m)
	case audMacLoad, audMacStatus, audMacConfig:
		s.macEvent(typ, m)
	case audConfigChange:
		s.auditConfigEvent(m)
	case audNetfilterCfg:
		s.firewallEvent(m)
	case audPromiscuous:
		s.promiscEvent(m)
	default:
		return false
	}
	return true
}

// policyEmit ends such an event. The acting process is the one the message names, if it names one:
// some of them say only which login session was behind it.
func (s *Sensor) policyEmit(e *Event, a *af, m auditMsg) {
	pid, uid := auditNum(m.head, "pid"), auditNum(m.head, "uid")
	if pid != unsetID && pid != 0 {
		p := s.cache.pid(pid)
		if p == nil {
			account := ""
			if uid != unsetID {
				account = s.users.name(uid)
			}
			p = s.cache.unknown(pid, 0, account)
			if p.FileName == "" { // gone already: the message has the first 15 bytes of what it called itself
				p.FileName, p.odd = m.head["comm"], true
			}
		}
		s.addActorIds(e, p, m, auditNum(m.head, "ses"))
	} else {
		if v := auditNum(m.head, "auid"); v != unsetID {
			e.I("LoginUid", int64(v))
		}
		if v := auditNum(m.head, "ses"); v != unsetID {
			e.I("LoginSessionId", int64(v))
		}
		if uid != unsetID {
			a.I("ActorUid", int64(uid))
		}
	}
	e.AF(a)
	s.emit(e, m.t)
}

// put adds the values of a message that are there, under other names.
func (a *af) put(from map[string]string, names ...string) {
	for i := 0; i+1 < len(names); i += 2 {
		if v := from[names[i]]; v != "" {
			a.S(names[i+1], v)
		}
	}
}

func (s *Sensor) serviceEvent(typ uint32, m auditMsg) {
	action := "ServiceStarted"
	if typ == audServiceStop {
		action = "ServiceStopped"
	}
	e := s.begin(action, m.t)
	var a af
	a.S("Source", "audit")
	a.put(m.msg, "unit", "ServiceName")
	if m.msg["res"] == "failed" {
		a.T("Failed")
	}
	s.policyEmit(e, &a, m)
}

// avcEvent is about a refusal by SELinux:
//
//	avc:  denied  { read write } for  pid=1234 comm="httpd" name="shadow" dev="dm-0" ino=99
//	scontext=system_u:system_r:httpd_t:s0 tcontext=system_u:object_r:shadow_t:s0 tclass=file permissive=0
func (s *Sensor) avcEvent(m auditMsg, v map[string]string, source string) {
	i := strings.Index(m.raw, "avc:")
	if i < 0 {
		return
	}
	rest := strings.TrimLeft(m.raw[i+4:], " ")
	if !strings.HasPrefix(rest, "denied") { // granted: the policy asked for a note; received: a notice of a new policy
		return
	}
	e := s.begin("SecurityPolicyDenied", m.t)
	var a af
	a.S("Source", source)
	if from, to := strings.IndexByte(rest, '{'), strings.IndexByte(rest, '}'); from >= 0 && to > from {
		a.S("Permissions", strings.Join(strings.Fields(rest[from+1:to]), ","))
	}
	// systemd puts the command line of whoever asked in front of these, and that can say anything: the last
	// ones are the real ones.
	for _, n := range []string{"tclass", "scontext", "tcontext", "permissive"} {
		if x := lastPair(m.raw, n); x != "" {
			v[n] = x
		}
	}
	objectName(e, &a, v["path"], v["name"])
	a.put(v, "tclass", "TargetClass", "scontext", "SourceContext", "tcontext", "TargetContext", "dest", "DestinationPort", "src", "SourcePort", "capability", "CapabilityNumber")
	if n := auditNum(v, "capability"); int(n) < len(capNames) {
		a.S("Capability", "cap_"+capNames[n])
	}
	if v["permissive"] == "1" {
		a.T("Permissive") // it was only noted: the domain or the whole system is not enforcing
	}
	s.policyEmit(e, &a, m)
}

// objectName puts the thing that access to was refused into the columns for a file when it is one.
func objectName(e *Event, a *af, full, name string) {
	switch {
	case strings.HasPrefix(full, "/"):
		e.S("FileName", path.Base(full))
		e.S("FolderPath", full)
	case full != "":
		a.S("ObjectName", full)
	case strings.HasPrefix(name, "/"):
		e.S("FileName", path.Base(name))
		e.S("FolderPath", name)
	case name != "":
		e.S("FileName", name) // SELinux has the last part of the path only
	}
}

// apparmorEvent is the same for AppArmor, whose messages say as well when a profile was loaded.
func (s *Sensor) apparmorEvent(m auditMsg) {
	v, op := m.head, m.head["operation"]
	kind := v["apparmor"]
	switch kind {
	case "STATUS":
		if !strings.HasPrefix(op, "profile_") {
			return
		}
		e := s.begin("SecurityPolicyChanged", m.t)
		var a af
		a.S("Source", "apparmor")
		a.S("Operation", op)
		a.put(v, "name", "Profile", "namespace", "ProfileNamespace")
		if v["error"] != "" && v["error"] != "0" {
			a.T("Failed")
		}
		s.policyEmit(e, &a, m)
		return
	case "DENIED", "ALLOWED":
	default: // AUDIT, HINT, KILLED, ERROR
		if kind != "KILLED" {
			return
		}
	}
	e := s.begin("SecurityPolicyDenied", m.t)
	var a af
	a.S("Source", "apparmor")
	a.S("Operation", op)
	objectName(e, &a, v["name"], "")
	mask := v["denied_mask"]
	if mask == "" {
		mask = v["denied"]
	}
	a.S("Permissions", mask)
	a.put(v, "profile", "Profile", "class", "TargetClass", "capname", "Capability", "peer", "PeerProfile", "target", "TargetProfile", "info", "Info", "signal", "SignalName",
		"family", "Family", "sock_type", "SocketType")
	if kind == "ALLOWED" {
		a.T("Permissive")
	}
	s.policyEmit(e, &a, m)
}

// What a seccomp filter does (include/uapi/linux/seccomp.h, SECCOMP_RET_*), by the upper half of the code.
var seccompActions = map[uint64]string{0x8000: "kill_process", 0: "kill_thread", 0x3: "trap", 0x5: "errno", 0x7fc0: "user_notify", 0x7ff0: "trace", 0x7ffc: "log"}

func (s *Sensor) seccompEvent(m auditMsg) {
	v := m.head
	e := s.begin("SecurityPolicyDenied", m.t)
	var a af
	a.S("Source", "seccomp")
	if code, err := strconv.ParseUint(strings.TrimPrefix(v["code"], "0x"), 16, 32); err == nil {
		if n := seccompActions[code>>16]; n != "" {
			a.S("Operation", n)
			if n == "log" {
				a.T("Permissive")
			}
		}
	}
	if nr := auditNum(v, "syscall"); nr != unsetID {
		arch := v["arch"]
		compat := (runtime.GOARCH == "amd64" && arch == "40000003") || (runtime.GOARCH == "arm64" && arch == "40000028")
		a.S("SystemCall", sysName(nr, compat))
	}
	if sig := auditNum(v, "sig"); sig != unsetID && sig != 0 {
		a.I("Signal", int64(sig))
	}
	s.policyEmit(e, &a, m)
}

func (s *Sensor) macEvent(typ uint32, m auditMsg) {
	v := m.head
	e := s.begin("SecurityPolicyChanged", m.t)
	var a af
	src := v["lsm"]
	if src == "" {
		src = "selinux"
	}
	a.S("Source", src)
	switch typ {
	case audMacLoad:
		a.S("Operation", "policy_load")
	case audMacStatus:
		a.S("Operation", "set_enforcing")
		a.put(v, "enforcing", "Value", "old_enforcing", "OldValue")
	case audMacConfig:
		a.S("Operation", "set_boolean")
		a.put(v, "bool", "Setting", "val", "Value", "old_val", "OldValue")
	}
	if v["res"] == "0" {
		a.T("Failed")
	}
	s.policyEmit(e, &a, m)
}

// The switches of the audit system itself.
var auditSettings = []string{"audit_enabled", "audit_pid", "audit_failure", "audit_backlog_limit", "audit_backlog_wait_time", "audit_rate_limit"}

func (s *Sensor) auditConfigEvent(m auditMsg) {
	v := m.head
	e := s.begin("AuditConfigChanged", m.t)
	var a af
	op := v["op"]
	for _, n := range auditSettings {
		if x, ok := v[n]; ok {
			if op == "" {
				op = "set"
			}
			a.S("Setting", n)
			a.S("Value", x)
			a.S("OldValue", v["old"])
			break
		}
	}
	a.S("Operation", strings.Trim(op, `"`))
	a.put(v, "key", "RuleKey", "path", "RulePath", "dir", "RulePath")
	if v["res"] == "0" {
		a.T("Failed")
	}
	s.policyEmit(e, &a, m)
}

// lastPair returns the value behind the last name= of a message, up to the next space.
func lastPair(raw, name string) string {
	i := strings.LastIndex(raw, " "+name+"=")
	if i < 0 {
		return ""
	}
	v, _, _ := strings.Cut(raw[i+len(name)+2:], " ")
	return strings.TrimRight(v, "'")
}

// The protocol families of netfilter (include/uapi/linux/netfilter.h, NFPROTO_*).
var netfilterFamily = map[string]string{"0": "unspec", "1": "inet", "2": "ipv4", "3": "arp", "5": "netdev", "7": "bridge", "10": "ipv6"}

func (s *Sensor) firewallEvent(m auditMsg) {
	// The name of a table is what somebody has called it, with whatever they like in it. All the kernel has to
	// say itself comes behind it, and begins with the family.
	table := ""
	if i := strings.LastIndex(m.raw, " family="); i >= 0 {
		if _, t, ok := strings.Cut(m.raw[:i], "table="); ok {
			table, m.head = t, auditPairs(m.raw[i:])
		}
	}
	v := m.head
	if table == "" {
		table = v["table"]
	}
	e := s.begin("FirewallRulesChanged", m.t)
	var a af
	a.put(v, "op", "Operation")
	if i := strings.LastIndexByte(table, ':'); i > 0 { // nftables: with the number of the generation, which is new each time
		table = table[:i]
	}
	if table != "" {
		a.S("Table", table)
	}
	if f := netfilterFamily[v["family"]]; f != "" {
		a.S("Family", f)
	}
	if n := auditNum(v, "entries"); n != unsetID {
		a.I("Entries", int64(n))
	}
	s.policyEmit(e, &a, m)
}

func (s *Sensor) promiscEvent(m auditMsg) {
	v := m.head
	e := s.begin("PromiscuousModeChanged", m.t)
	var a af
	a.put(v, "dev", "Interface")
	if v["prom"] == "0" {
		a.S("Operation", "leave")
	} else {
		a.S("Operation", "enter")
	}
	s.policyEmit(e, &a, m)
}
