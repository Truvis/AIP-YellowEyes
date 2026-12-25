// ecs.go: the same event in the names of the Elastic Common Schema, for a destination that has
// its detections written against those.
//
// The field names, their meaning and the allowed values of the categorization fields follow the
// ECS reference (https://www.elastic.co/docs/reference/ecs). What ECS has no field for goes under
// "yelloweye": the ActionType as the rest of this kit writes it, AdditionalFields as an object,
// and every column without a counterpart. ECS user fields: user.* is who acted (the real user
// id of the process), not the effective user.
package main

import (
	"strings"
)

// ecsType is the categorization of an event type: event.category, event.type, event.outcome.
type ecsType struct{ cat, typ, outcome string }

var ecsTypes = map[string]ecsType{
	"ProcessCreated": {"process", "start", ""}, "ProcessExited": {"process", "end", ""}, "ProcessTraced": {"process", "access", ""},
	"ProcessMemoryWritten": {"process", "change", ""}, "MemfdCreated": {"process", "info", ""}, "CredentialsChanged": {"process", "change", ""},
	"NamespaceChanged": {"process", "change", ""}, "RootDirectoryChanged": {"process", "change", ""}, "IoUringCreated": {"process", "info", ""},
	"FileCreated": {"file", "creation", ""}, "FileModified": {"file", "change", ""}, "FileDeleted": {"file", "deletion", ""},
	"FileRenamed": {"file", "change", ""}, "FileModeChanged": {"file", "change", ""}, "FileOwnerChanged": {"file", "change", ""},
	"FileCapabilitiesChanged": {"file", "change", ""}, "SensitiveFileRead": {"file", "access", ""},
	"ConnectionSuccess": {"network", "connection", "success"}, "ConnectionFailed": {"network", "connection", "failure"},
	"InboundConnectionAccepted": {"network", "connection", "success"}, "ListeningConnectionCreated": {"network", "start", ""},
	"DnsQuery": {"network", "protocol", ""}, "RawSocketCreated": {"network", "info", ""},
	"BpfProgramLoaded": {"driver", "start", ""}, "KernelModuleLoaded": {"driver", "start", ""}, "KernelModuleUnloaded": {"driver", "end", ""},
	"KexecLoaded": {"driver", "start", ""}, "FileSystemMounted": {"host", "change", ""}, "FileSystemUnmounted": {"host", "change", ""},
	"SystemTimeChanged": {"host", "change", ""}, "HostnameChanged": {"host", "change", ""},
	"LogonSuccess": {"authentication", "start", "success"}, "LogonFailed": {"authentication", "start", "failure"}, "LogonSessionEnded": {"authentication", "end", ""},
	"LoginUidSet":           {"process", "change", ""},
	"PasswordChangeAttempt": {"iam", "change", ""}, "UserAccountCreated": {"iam", "creation", ""}, "UserAccountDeleted": {"iam", "deletion", ""},
	"UserAccountModified": {"iam", "change", ""}, "UserAccountAddedToLocalGroup": {"iam", "change", ""}, "UserAccountRemovedFromLocalGroup": {"iam", "change", ""},
	"SecurityGroupCreated": {"iam", "creation", ""}, "SecurityGroupDeleted": {"iam", "deletion", ""},
	"FileAttributesChanged": {"file", "change", ""}, "FileTimesChanged": {"file", "change", ""}, "DirectoryCreated": {"file", "creation", ""},
	"DirectoryDeleted": {"file", "deletion", ""}, "FileRead": {"file", "access", ""}, "RawDeviceOpened": {"file", "access", ""}, "FileOpenedByHandle": {"file", "access", ""}, "FileAccessDenied": {"file", "access", "failure"},
	"OperationDenied": {"process", "access", "failure"}, "SystemCall": {"process", "info", ""}, "ProcessMemoryRead": {"process", "access", ""},
	"ProcessSignaled": {"process", "access", ""}, "TerminalInputInjected": {"process", "change", ""}, "UnixSocketConnected": {"network", "connection", "success"},
	"ServiceStarted": {"host", "info", ""}, "ServiceStopped": {"host", "info", ""}, "SecurityPolicyDenied": {"process", "access", "failure"},
	"SecurityPolicyChanged": {"configuration", "change", ""}, "AuditConfigChanged": {"configuration", "change", ""}, "FirewallRulesChanged": {"configuration", "change", ""},
	"PromiscuousModeChanged": {"configuration", "change", ""},
	"SensorHeartbeat":        {"host", "info", ""}, "SensorDropped": {"host", "info", ""},
}

// ecsField places one column. The entries of a list are sorted so that the fields of one object
// stand together: the writer opens and closes objects as the path changes.
type ecsField struct {
	path   string // with dots, as the reference writes it
	column string // a column, or AdditionalFields.Name
}

// About the process that is the subject (ProcessCreated and ProcessExited).
var ecsSubject = []ecsField{
	{"process.pid", "ProcessId"}, {"process.entity_id", "ProcessUniqueId"}, {"process.name", "FileName"}, {"process.executable", "FolderPath"},
	{"process.command_line", "ProcessCommandLine"}, {"process.start", "ProcessCreationTime"}, {"process.working_directory", "ProcessCurrentDirectory"},
	{"process.exit_code", "AdditionalFields.ExitCode"}, {"process.hash.sha256", "SHA256"},
	{"process.parent.pid", "InitiatingProcessId"}, {"process.parent.entity_id", "InitiatingProcessUniqueId"}, {"process.parent.name", "InitiatingProcessFileName"},
	{"process.parent.executable", "InitiatingProcessFolderPath"}, {"process.parent.command_line", "InitiatingProcessCommandLine"},
	{"process.parent.start", "InitiatingProcessCreationTime"}, {"process.parent.hash.sha256", "InitiatingProcessSHA256"},
	{"user.id", "AccountUid"}, {"user.name", "AccountName"},
}

// About the process that did something (every other event), and what it did it to.
var ecsActor = []ecsField{
	{"process.pid", "InitiatingProcessId"}, {"process.entity_id", "InitiatingProcessUniqueId"}, {"process.name", "InitiatingProcessFileName"},
	{"process.executable", "InitiatingProcessFolderPath"}, {"process.command_line", "InitiatingProcessCommandLine"},
	{"process.start", "InitiatingProcessCreationTime"}, {"process.hash.sha256", "InitiatingProcessSHA256"},
	{"process.parent.pid", "InitiatingProcessParentId"}, {"process.parent.name", "InitiatingProcessParentFileName"},
	{"user.name", "InitiatingProcessAccountName"},
	{"file.name", "FileName"}, {"file.path", "FolderPath"}, {"file.mode", "FileMode"}, {"file.size", "FileSize"}, {"file.target_path", "AdditionalFields.SymlinkTarget"},
	{"dns.question.name", "RemoteUrl"}, {"dns.question.type", "AdditionalFields.QueryType"},
	{"network.transport", "Protocol"},
}

// Where the two ends of a connection go: by direction, as seen from this host.
var ecsOut = []ecsField{{"source.ip", "LocalIP"}, {"source.port", "LocalPort"}, {"destination.ip", "RemoteIP"}, {"destination.port", "RemotePort"}}
var ecsIn = []ecsField{{"source.ip", "RemoteIP"}, {"source.port", "RemotePort"}, {"destination.ip", "LocalIP"}, {"destination.port", "LocalPort"}}

// Logons are about the account, not about the user of the program that reports them.
var ecsLogon = []ecsField{{"process.pid", "InitiatingProcessId"}, {"process.entity_id", "InitiatingProcessUniqueId"}, {"process.name", "InitiatingProcessFileName"},
	{"process.executable", "InitiatingProcessFolderPath"}, {"process.command_line", "InitiatingProcessCommandLine"},
	{"user.id", "AccountUid"}, {"user.name", "AccountName"}, {"group.name", "AdditionalFields.GroupName"}, {"source.ip", "RemoteIP"}}

// On every event.
var ecsCommon = []ecsField{{"host.name", "DeviceName"}, {"host.id", "DeviceId"}, {"agent.version", "SensorVersion"}, {"container.id", "ContainerId"}}

// ecsPlaced tells which columns the lists above place, for the three kinds of events. Every other
// column goes under "yelloweye", with its own name: ECS having no field for something is no reason
// to lose it.
func ecsPlaced(lists ...[]ecsField) map[string]bool {
	m := map[string]bool{"TimeGenerated": true, "ReportId": true, "AdditionalFields": true}
	for _, l := range append(lists, ecsCommon) {
		for _, f := range l {
			m[f.column] = true
		}
	}
	return m
}

var (
	ecsInSubject = ecsPlaced(ecsSubject)
	ecsInLogon   = ecsPlaced(ecsLogon)
	ecsInActor   = ecsPlaced(ecsActor)
	ecsInFlow    = ecsPlaced(ecsActor, ecsOut)
)

// The outermost names this file writes.
var ecsUsed = func() map[string]bool {
	m := map[string]bool{"@timestamp": true, "ecs": true, "event": true, "agent": true, "yelloweye": true}
	for _, l := range [][]ecsField{ecsSubject, ecsActor, ecsOut, ecsIn, ecsLogon, ecsCommon} {
		for _, f := range l {
			head, _, _ := strings.Cut(f.path, ".")
			m[head] = true
		}
	}
	return m
}()

// ecsWriter writes nested objects from a sequence of dotted paths.
type ecsWriter struct {
	b     []byte
	open  []string // the objects that are open
	comma bool     // something was written into the innermost one
	ascii bool
}

// at brings the writer to the object that a path's last part goes into and writes its name.
func (w *ecsWriter) at(path string) {
	depth := strings.Count(path, ".")
	same := 0
	for rest := path; same < depth && same < len(w.open); same++ {
		head, tail, _ := strings.Cut(rest, ".")
		if w.open[same] != head {
			break
		}
		rest = tail
	}
	w.close(same)
	rest := path
	for i := 0; i < same; i++ {
		_, rest, _ = strings.Cut(rest, ".")
	}
	for {
		head, tail, more := strings.Cut(rest, ".")
		if w.comma {
			w.b = append(w.b, ',')
		}
		w.b = append(w.b, '"')
		w.b = append(w.b, head...)
		w.b = append(w.b, '"', ':')
		w.comma = true
		if !more {
			return
		}
		w.b = append(w.b, '{')
		w.open = append(w.open, head)
		w.comma = false
		rest = tail
	}
}

func (w *ecsWriter) close(to int) {
	for len(w.open) > to {
		w.b = append(w.b, '}')
		w.open = w.open[:len(w.open)-1]
		w.comma = true
	}
}

func (w *ecsWriter) str(path, v string) {
	if v != "" {
		w.at(path)
		w.b = appendJSONString(w.b, v, w.ascii)
	}
}

// put writes the columns of a list that the event has. ids are text in ECS (keyword).
func (w *ecsWriter) put(e *Event, list []ecsField) {
	for i := range list {
		p, c := list[i].path, list[i].column
		if strings.HasPrefix(c, "AdditionalFields.") {
			if v, ok := columnText(e, c); ok {
				w.at(p)
				if c == "AdditionalFields.ExitCode" {
					w.b = append(w.b, v...)
				} else {
					w.b = appendJSONString(w.b, v, w.ascii)
				}
			}
			continue
		}
		f := e.find(c)
		if f == nil {
			continue
		}
		w.at(p)
		switch {
		case p == "user.id":
			v, _ := columnText(e, c)
			w.b = appendJSONString(w.b, v, w.ascii)
		case p == "network.transport":
			w.b = appendJSONString(w.b, strings.ToLower(f.s), w.ascii)
		default:
			w.b = appendValue(w.b, f, w.ascii)
		}
	}
}

// renderECS writes an event as one nested JSON object.
func renderECS(dst []byte, e *Event, ascii bool, sh *shape) []byte {
	action, _ := e.Get("ActionType")
	t := ecsTypes[action]
	w := ecsWriter{b: append(dst, '{'), ascii: ascii, open: make([]string, 0, 4)}
	ts, _ := e.Get("TimeGenerated")
	w.str("@timestamp", ts)
	w.str("ecs.version", "8.17.0")
	w.str("event.kind", "event")
	w.at("event.category")
	w.b = append(append(append(w.b, `["`...), t.cat...), `"]`...)
	w.at("event.type")
	w.b = append(append(append(w.b, `["`...), t.typ...), `"]`...)
	w.str("event.action", action)
	w.str("event.outcome", t.outcome)
	w.str("event.provider", "yelloweye")
	if f := e.find("ReportId"); f != nil {
		w.at("event.sequence")
		w.b = appendValue(w.b, f, ascii)
	}
	w.str("agent.type", "yelloweye")
	w.put(e, ecsCommon[2:3]) // agent.version stands next to agent.type
	w.put(e, ecsCommon[:2])
	w.put(e, ecsCommon[3:])
	placed := ecsInActor
	switch {
	case t.cat == "process" && (action == "ProcessCreated" || action == "ProcessExited"):
		placed = ecsInSubject
		w.put(e, ecsSubject)
	case t.cat == "authentication" || t.cat == "iam":
		placed = ecsInLogon
		w.put(e, ecsLogon)
	default:
		w.put(e, ecsActor)
		switch action {
		case "InboundConnectionAccepted", "ListeningConnectionCreated":
			placed = ecsInFlow
			w.str("network.direction", "ingress")
			w.put(e, ecsIn)
		case "ConnectionSuccess", "ConnectionFailed", "DnsQuery":
			placed = ecsInFlow
			w.str("network.direction", "egress")
			w.put(e, ecsOut)
		}
	}
	for i := range e.f {
		if f := &e.f[i]; !placed[f.k] {
			w.at("yelloweye." + f.k)
			w.b = appendValue(w.b, f, ascii)
		}
	}
	if v, ok := e.Get("AdditionalFields"); ok {
		w.at("yelloweye.AdditionalFields")
		w.b = appendRaw(w.b, v, ascii)
	}
	w.close(0)
	for i := range sh.add {
		w.at(sh.add[i].k)
		w.b = appendValue(w.b, &sh.add[i], ascii)
	}
	w.close(0)
	return append(w.b, '}')
}
