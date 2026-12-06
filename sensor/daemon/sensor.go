// sensor.go: turn kernel records into Defender-profile events.
//
// Column names and required fields follow sentinel/table.json and sentinel/contract.json.
// Semantics worth knowing when writing detections:
//   - FolderPath of a process is the executed file as the kernel resolved it (always
//     absolute). ExecPath is the string that was passed to exec (may be relative or /dev/fd/N).
//   - InitiatingProcess* of ProcessCreated is the parent at exec time. For every other event
//     it is the acting process, with the image and command line captured at its exec.
//   - File deletes, renames and path-based chmods carry AdditionalFields.PathSource =
//     "syscall_arg": the name is what the process passed, made absolute. Creates, fchmod and
//     everything about processes and sockets come from kernel objects.
package main

import (
	"net"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// How to read this file
//
// A record from the kernel goes through handle(), which picks the handler for its kind:
//   process   onSnapshot and onFork (both only update the process cache), onExec, onExit
//   file      onFile
//   network   onNet
//   kernel    onKernel
//   notice    onNotice
// A handler that writes an event calls begin() for the columns every event has, adds its own,
// adds the acting process with addActor() and hands the event to emit(), which numbers it and
// gives it to every output.
//
// Who did it: a record names a process by its id and start time. The cache (proc.go) maps
// that pair to the image and command line seen when the process was started, so an event says
// what the process was started as and not what it calls itself later. A process the cache does
// not know (it is older than the sensor and there was no snapshot, or its fork or exec record
// was lost) gets a placeholder, and the heartbeat counts it (UnknownActors).
//
// Everything here runs in the one goroutine that reads frames (the loop in main.go). The
// members of Sensor that other goroutines touch are the atomic ones.

// sensorVersion goes into every event (SensorVersion). The loader has a number of its own
// (YE_KERN_VERSION) and the wire format a third (YE_ABI_VERSION).
const sensorVersion = "ref-0.5.0"

// The file name of a dynamic loader: ld-linux-x86-64.so.2, ld-2.31.so, ld-musl-x86_64.so.1,
// ld64.so.2. When the image that was executed is the loader itself, the program that really
// runs is its first argument, and the event says so (IsLoaderExec).
var loaderRe = regexp.MustCompile(`^(ld-[^/ ]*\.so[^/ ]*|ld64\.so\.\d+)$`)

// The name of every record kind. actionOf, next, says what the names are used for.
var kindName = map[uint8]string{
	YE_K_EXEC: "ProcessCreated", YE_K_EXIT: "ProcessExited", YE_K_FORK: "Fork", YE_K_SNAP: "Snapshot",
	YE_K_FILE_CREATE: "FileCreated", YE_K_FILE_DELETE: "FileDeleted", YE_K_FILE_RENAME: "FileRenamed",
	YE_K_FILE_CHMOD: "FileModeChanged", YE_K_FILE_LINK: "FileLinked", YE_K_FILE_SYMLINK: "FileSymlinked", YE_K_TCP_CONNECT: "ConnectionSuccess", YE_K_TCP_FAIL: "ConnectionFailed",
	YE_K_TCP_LISTEN: "ListeningConnectionCreated", YE_K_TCP_ACCEPT: "InboundConnectionAccepted",
	YE_K_MEMFD: "MemfdCreated", YE_K_PTRACE: "ProcessTraced", YE_K_CRED: "CredentialsChanged",
	YE_K_BPF_LOAD: "BpfProgramLoaded", YE_K_KMOD: "KernelModuleLoaded", YE_K_NOTICE: "Notice",
}

// actionOf is the ActionType an event of this kind is written with. kindName is how the kind
// is called in loss accounting (ByKind in SensorDropped). The two agree, except that a hard
// link and a symlink are both written as FileCreated, and that Fork, Snapshot and Notice never
// appear as an ActionType.
func actionOf(kind uint8) string {
	if kind == YE_K_FILE_LINK || kind == YE_K_FILE_SYMLINK {
		return "FileCreated"
	}
	return kindName[kind]
}

// className names the syscall classes a notice can be about. Only the classes whose event
// rests on the return value alone can be the subject of a syscall_skipped notice, hence the
// short list.
var className = map[uint32]string{YE_SC_UNLINK: "unlink", YE_SC_UNLINKAT: "unlinkat", YE_SC_RENAME: "rename",
	YE_SC_RENAMEAT: "renameat", YE_SC_CHMOD: "chmod", YE_SC_FCHMOD: "fchmod", YE_SC_FCHMODAT: "fchmodat", YE_SC_PTRACE: "ptrace",
	YE_SC_LINK: "link", YE_SC_LINKAT: "linkat", YE_SC_SYMLINK: "symlink", YE_SC_SYMLINKAT: "symlinkat"}

// Why a connection attempt failed, for the error numbers a connect ends with in practice. 0 is
// a socket that went to CLOSE with no error set. Any other number is written as Errno.
var errnoName = map[int32]string{0: "aborted", 101: "ENETUNREACH", 104: "ECONNRESET", 110: "ETIMEDOUT", 111: "ECONNREFUSED", 113: "EHOSTUNREACH"}

// The names of BPF program types by number (enum bpf_prog_type in the kernel's uapi header).
// A number beyond the end of this list is written as ProgTypeId.
var progTypes = []string{"unspec", "socket_filter", "kprobe", "sched_cls", "sched_act", "tracepoint", "xdp", "perf_event",
	"cgroup_skb", "cgroup_sock", "lwt_in", "lwt_out", "lwt_xmit", "sock_ops", "sk_skb", "cgroup_device", "sk_msg",
	"raw_tracepoint", "cgroup_sock_addr", "lwt_seg6local", "lirc_mode2", "sk_reuseport", "flow_dissector",
	"cgroup_sysctl", "raw_tracepoint_writable", "cgroup_sockopt", "tracing", "struct_ops", "ext", "lsm", "sk_lookup",
	"syscall", "netfilter"}

// counters are the daemon's own totals since it started. written: events given to the outputs.
// decodeErr: records that could not be decoded or that made a handler fail (DecodeErrors).
// unknownActor: events from a process the cache had no history of (UnknownActors). suppressed:
// events of the daemon's own self-check that were recognized and not written (health.go).
// panics: records whose handler panicked; each is also counted in decodeErr.
type counters struct {
	written, decodeErr, unknownActor, suppressed, panics int64
}

// Sensor is the state of the daemon between records: who we are (host), how to turn kernel
// time into wall time (clock), who the processes are (cache), where events go (sinks), what
// ye-kern said about itself (hello and the members after it), and the numbers the heartbeat
// compares from one stats frame to the next (the prev* members).
type Sensor struct {
	host           hostInfo
	clock          bootClock
	users          users
	cache          *Cache
	red            *redactor
	hasher         *hasher
	sinks          []Sink
	seq            int64
	ev             Event
	cnt            counters
	started        time.Time
	hello          string
	asked          string     // modules asked for
	modules        string     // modules running (the same, unless the kernel could not load one)
	missing        string     // asked for and not running: none of the module's programs is loaded
	missingProgs   string     // kernel programs asked for and not loaded (a module can run without one of its programs)
	missingActions string     // the event types that cannot arrive because of that
	snapshot       string     // full, lite or none: how processes older than the sensor were learned
	kernErr        *kernFatal // why ye-kern gave up, if it said
	kernCode       int        // ye-kern's exit code, once it has ended

	dumpReq   atomic.Int64 // SIGUSR1: print the state at the next statistics frame. The number of the request waiting, 0 if none
	dumpSeq   atomic.Int64 // requests so far
	lastFrame atomic.Int64 // unix nanoseconds of the last frame read from ye-kern

	prev        []uint64 // last kernel counters seen
	prevMiss    uint64
	missUnknown bool // the kernel would not report recursion misses
	prevUnacct  uint64
	prevCnt     counters
	prevLost    int64
	ringHigh    uint64
	ringSize    uint64
	lastBeat    time.Time
	beatEvery   time.Duration
	lastSweep   time.Time
	lastOutLog  time.Time

	canary canary

	pidNs    string // host, own or unknown: the PID namespace this daemon runs in (see procView)
	kpid     uint32 // this daemon's process id as the kernel numbers it; 0: not known yet
	kpidFrom string // what kpid rests on: "here" (the namespace link), "procfs" (--procfs) or "event" (the self-check)
}

// begin starts an event: the columns every event carries, in a fixed order. s.ev is reused for
// every event, so an event that is started and not emitted costs nothing and leaves no trace.
// t is the wall time of the event (TimeGenerated).
func (s *Sensor) begin(action string, t time.Time) *Event {
	e := &s.ev
	e.Reset()
	e.S("TimeGenerated", isoTime(t))
	e.S("DeviceName", s.host.Name)
	e.S("DeviceId", s.host.DeviceID)
	e.S("SensorBootId", s.host.Session)
	e.S("SensorVersion", sensorVersion)
	e.S("ActionType", action)
	e.I("ReportId", 0) // numbered in emit, so suppressed events leave no gap
	return e
}

// The position of ReportId among the columns begin() adds. It is 6 as long as none of the
// strings in front of it is empty, because Event.S leaves an empty string out; the host name
// and the device id are the two that come from outside (loadHost in host.go). output.go uses
// the same position (see there).
const reportIDField = 6

// emit numbers the event and gives it to every output. ReportId counts up by one per event
// written, across all event types, since the daemon started; together with SensorBootId it
// lets a reader of the table see that events are missing. An output that cannot deliver does
// not stop the others: it counts what it lost (outputLost).
func (s *Sensor) emit(e *Event, t time.Time) {
	s.seq++
	e.f[reportIDField].n = s.seq
	t = t.UTC() // sinks name files and stamp messages from this: never local time
	for _, k := range s.sinks {
		k.Write(e, t) // a sink counts what it could not deliver: see Lost
	}
	s.cnt.written++
}

// outputLost is the number of events the sinks could not deliver, over all sinks.
func (s *Sensor) outputLost() int64 {
	var n int64
	for _, k := range s.sinks {
		n += k.Lost()
	}
	return n
}

// actor returns the process a record belongs to, creating a placeholder if the sensor has
// no history for it. The key is (process id, start time), never the process id alone: ids
// are reused, and a record from a new process must not be given the old one's identity.
func (s *Sensor) actor(r *Record) *Proc {
	if p := s.cache.get(r.Tgid, r.Start); p != nil {
		return p
	}
	s.cnt.unknownActor++
	return s.cache.unknown(r.Tgid, r.Start, s.users.name(r.UID))
}

// addActor adds the InitiatingProcess columns: the acting process as the cache knows it. For a
// placeholder most of them are empty and the parent columns are left out, since nothing is
// known about its parent. The parent's file name is looked up by process id alone: the record
// does not carry the parent's start time. The audit login id and session appear only when set.
func (s *Sensor) addActor(e *Event, p *Proc) {
	e.S("InitiatingProcessFileName", p.FileName)
	e.S("InitiatingProcessFolderPath", p.FolderPath)
	e.I("InitiatingProcessId", int64(p.Pid))
	e.S("InitiatingProcessCommandLine", p.CmdLine)
	e.S("InitiatingProcessCreationTime", p.CreationTime)
	e.S("InitiatingProcessUniqueId", p.UniqueID)
	e.S("InitiatingProcessAccountName", p.Account)
	if p.Known {
		e.I("InitiatingProcessParentId", int64(p.PPid))
		if pp := s.cache.pid(p.PPid); pp != nil {
			e.S("InitiatingProcessParentFileName", pp.FileName)
		}
	}
	if p.LoginUID != unsetID {
		e.I("LoginUid", int64(p.LoginUID))
	}
	if p.Session != unsetID {
		e.I("LoginSessionId", int64(p.Session))
	}
}

// uniqueID names one image of one process: boot id, process id and a time in base 36. The
// time is the start time of the process for an entry made from a fork or the snapshot, and the
// time of the exec for an image started by exec. A process that replaces its image therefore
// gets a new id, and ProcessCreated links it to the old one (PreviousProcessUniqueId).
func (s *Sensor) uniqueID(pid uint32, ts uint64) string {
	return s.host.BootID + ":" + strconv.FormatUint(uint64(pid), 10) + ":" + strconv.FormatUint(ts, 36)
}

// octal formats the permission bits of a mode (the low 12) as at least four octal digits.
func octal(mode uint32) string {
	o := strconv.FormatUint(uint64(mode&07777), 8)
	for len(o) < 4 {
		o = "0" + o
	}
	return o
}

// joinArgv turns the NUL-separated argument area into one line. ambiguous reports that the
// line cannot be split back into the same arguments (an empty argument, or whitespace inside
// one); nargs is the real count. At exec every argument ends in exactly one NUL, so exactly
// one is removed from the end (exact); a running process may have rewritten and padded the
// area, so for snapshots all trailing NULs go.
func joinArgv(b []byte, exact, truncated bool) (line string, ambiguous bool, nargs int) {
	if exact {
		if !truncated && len(b) > 0 && b[len(b)-1] == 0 {
			b = b[:len(b)-1]
		} else if len(b) == 0 {
			return "", false, 0
		}
	} else {
		for len(b) > 0 && b[len(b)-1] == 0 {
			b = b[:len(b)-1]
		}
		if len(b) == 0 {
			return "", false, 0
		}
	}
	out := make([]byte, len(b))
	nargs = 1
	argStart := 0
	for i, c := range b {
		switch {
		case c == 0:
			if i == argStart {
				ambiguous = true // an empty argument
			}
			out[i] = ' '
			nargs++
			argStart = i + 1
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			ambiguous = true // whitespace inside an argument
			out[i] = c
		default:
			out[i] = c
		}
	}
	if argStart == len(b) && !truncated {
		ambiguous = true // the last argument is empty
	}
	return string(out), ambiguous, nargs
}

// nonUTF8 reports whether any of the strings holds bytes that are not UTF-8. Such bytes are
// written as a backslash, x and two hex digits by the encoder (jsonenc.go), and the event gets
// the NonUtf8 marker so that a reader can tell those four characters from literal text.
func nonUTF8(ss ...string) bool {
	for _, s := range ss {
		if !utf8.ValidString(s) {
			return true
		}
	}
	return false
}

// image fills a Proc from the fields exec and snapshot records share: the ids (struct ye_ids),
// the executed file and its inode, the command line. It returns what onExec needs beyond the
// Proc. A file with a link count of 0 was deleted and is marked so in FolderPath. A kernel
// thread has no file: its name in square brackets stands in. The command line is redacted
// before it is stored, so the cache never holds a secret the rules know.
func (s *Sensor) image(r *Record, p *Proc) (exe Path, ino inoInfo, argvAmbiguous bool, nargs int) {
	if b, ok := r.bytes(YE_F_IDS); ok && len(b) >= 48 {
		p.PPid = le.Uint32(b[0:4])
		p.LoginUID = le.Uint32(b[4:8])
		p.Session = le.Uint32(b[8:12])
		p.Creds, _ = credsFrom(b[16:48])
	}
	exe, _ = r.path(YE_F_EXE_PATH)
	ino, _ = r.inode(YE_F_EXE_INO)
	p.FolderPath = exe.Full
	p.FileName = exe.Name
	if exe.Full != "" && ino.Nlink == 0 {
		p.FolderPath += " (deleted)"
	}
	if r.Flags&YE_FL_KTHREAD != 0 {
		p.FileName = "[" + r.str(YE_F_COMM) + "]"
	}
	if b, ok := r.bytes(YE_F_ARGV); ok {
		var line string
		line, argvAmbiguous, nargs = joinArgv(b, r.Kind == YE_K_EXEC, r.Flags&YE_FL_ARGV_TRUNC != 0)
		p.CmdLine = s.red.apply(line)
	} else if r.Flags&YE_FL_NOARGV != 0 {
		// Snapshot on a kernel that cannot copy another process's argv: /proc has it. Cut to
		// the 4095 bytes that the kernel programs capture at most, so both ways give the same.
		if b, ok := s.cache.proc.read(r.Tgid, "/cmdline"); ok {
			if len(b) > 4095 {
				b = b[:4095]
			}
			line, _, _ := joinArgv(b, false, false)
			p.CmdLine = s.red.apply(line)
		}
	}
	p.Account = s.users.name(p.Creds[0])
	p.Known = true
	return
}

// onSnapshot learns a process that was running before the sensor. No event is written: the
// process did not start now. Its entry is what later events from it are attributed with.
func (s *Sensor) onSnapshot(r *Record) {
	if s.cache.get(r.Tgid, r.Start) != nil {
		return // it exec'd or forked while the snapshot ran: the live record wins
	}
	p := &Proc{Pid: r.Tgid, Start: r.Start}
	s.image(r, p)
	p.Execd = true
	p.CreationTime = isoTime(s.clock.wall(r.Start))
	p.UniqueID = s.uniqueID(r.Tgid, r.Start)
	s.cache.put(p)
}

// onFork learns a new process from its parent's fork. No event is written (the event for a
// new program is the exec). The child starts as a copy of the forker's entry, since it runs
// the same image with the same command line until it execs, under its own id, parent and
// start time. Without an entry for the forker the child is a placeholder that is at least
// known to exist, with the account of the forker's user id.
func (s *Sensor) onFork(r *Record) {
	b, ok := r.bytes(YE_F_CHILD)
	if !ok || len(b) < 16 {
		s.cnt.decodeErr++
		return
	}
	child := &Proc{Pid: le.Uint32(b[0:4]), PPid: le.Uint32(b[4:8]), Start: le.Uint64(b[8:16]), LoginUID: unsetID, Session: unsetID}
	if parent := s.cache.get(r.Tgid, r.Start); parent != nil {
		c := *parent // the child runs the forker's image until it execs
		c.Pid, c.PPid, c.Start = child.Pid, child.PPid, child.Start
		c.Execd, c.exitedAt = false, 0
		child = &c
	} else {
		child.Account = s.users.name(r.UID)
	}
	child.Known = true
	child.CreationTime = isoTime(s.clock.wall(child.Start))
	child.UniqueID = s.uniqueID(child.Pid, child.Start)
	s.cache.put(child)
}

// onExec writes ProcessCreated and replaces the cache entry of the process: from here on its
// events carry the new image. old is what the process was running before, if the sensor knew
// it. The parent columns are filled from the cache by the parent's process id.
func (s *Sensor) onExec(r *Record) {
	t := s.clock.wall(r.TS)
	old := s.cache.get(r.Tgid, r.Start)
	p := &Proc{Pid: r.Tgid, Start: r.Start, Execd: true}
	exe, ino, ambiguous, nargs := s.image(r, p)
	p.CreationTime = isoTime(t)
	p.UniqueID = s.uniqueID(r.Tgid, r.TS)
	s.cache.put(p)

	filename := r.str(YE_F_FILENAME)
	interp := r.str(YE_F_INTERP)
	cwd, _ := r.path(YE_F_CWD)

	e := s.begin("ProcessCreated", t)
	e.S("FileName", p.FileName)
	e.S("FolderPath", p.FolderPath)
	if sum := s.hasher.sum(exe.Full, ino); sum != "" {
		e.S("SHA256", sum)
	}
	e.I("FileSize", int64(ino.Size))
	e.S("FileMode", octal(ino.Mode))
	e.I("ProcessId", int64(p.Pid))
	argvMissing := p.CmdLine == ""
	if argvMissing { // exec with an empty argv, or one that could not be read: the column is never empty
		p.CmdLine = p.FileName
	}
	e.S("ProcessCommandLine", p.CmdLine)
	e.S("ProcessCreationTime", p.CreationTime)
	e.S("ProcessUniqueId", p.UniqueID)
	e.S("ProcessComm", r.str(YE_F_COMM))
	e.S("ExecPath", filename)
	e.S("ProcessCurrentDirectory", cwd.Full)
	e.S("ProcessTty", r.str(YE_F_TTY))
	e.B("IsMemfdExec", exe.Pseudo && strings.HasPrefix(exe.Name, "memfd:"))
	e.B("IsLoaderExec", loaderRe.MatchString(exe.Name))
	e.S("AccountName", p.Account)
	e.I("AccountUid", int64(p.Creds[0]))
	if p.LoginUID != unsetID {
		e.I("LoginUid", int64(p.LoginUID))
	}
	if p.Session != unsetID {
		e.I("LoginSessionId", int64(p.Session))
	}
	e.I("InitiatingProcessId", int64(p.PPid))
	if pp := s.cache.pid(p.PPid); pp != nil {
		e.S("InitiatingProcessFileName", pp.FileName)
		e.S("InitiatingProcessFolderPath", pp.FolderPath)
		e.S("InitiatingProcessCommandLine", pp.CmdLine)
		e.S("InitiatingProcessCreationTime", pp.CreationTime)
		e.S("InitiatingProcessUniqueId", pp.UniqueID)
		e.S("InitiatingProcessAccountName", pp.Account)
		if pp.Known {
			e.I("InitiatingProcessParentId", int64(pp.PPid))
			if gp := s.cache.pid(pp.PPid); gp != nil {
				e.S("InitiatingProcessParentFileName", gp.FileName)
			}
		}
	}
	var a af
	if p.Creds[4] != p.Creds[0] {
		a.I("EffectiveUid", int64(p.Creds[4]))
	}
	if interp != "" && interp != filename { // a script: the image is the interpreter
		script := filename
		if !strings.HasPrefix(script, "/") && cwd.Full != "" {
			script = path.Clean(cwd.Full + "/" + script)
		}
		a.S("ScriptPath", script)
	}
	if old != nil && old.Execd { // exec without a fork: this pid was running another image
		a.S("PreviousFileName", old.FileName)
		a.S("PreviousProcessUniqueId", old.UniqueID)
	}
	if r.Flags&YE_FL_ARGV_TRUNC != 0 {
		a.T("ArgvTruncated")
		if n, ok := r.u32(YE_F_ARGV_LEN); ok {
			a.I("ArgvBytes", int64(n)) // how long the command line really was
		}
	}
	if r.Flags&YE_FL_UFAULT != 0 {
		a.T("ArgvUnavailable")
	} else if argvMissing {
		a.T("ArgvEmpty")
	}
	if nonUTF8(p.CmdLine, p.FolderPath, filename) {
		a.T("NonUtf8") // \xNN in a string stands for a raw byte; without this flag it is literal text
	}
	if ambiguous {
		a.I("ArgCount", int64(nargs)) // an argument was empty or held whitespace: the joined line is ambiguous
	}
	if exe.Trunc || cwd.Trunc {
		a.T("PathTruncated")
	}
	e.S("AdditionalFields", a.String())
	s.emit(e, t)
}

// onExit writes ProcessExited. The wait status is taken apart the way wait(2) defines it: a
// signal number in the low seven bits, with 0x80 for a core dump, or else the exit code in
// the next byte. An exit of a process the cache does not know is still written, with the ids
// from the record. The cache entry stays for a short while (Cache.exit).
func (s *Sensor) onExit(r *Record) {
	t := s.clock.wall(r.TS)
	p := s.cache.get(r.Tgid, r.Start)
	e := s.begin("ProcessExited", t)
	var a af
	if code, ok := r.u32(YE_F_EXIT); ok {
		if sig := code & 0x7f; sig != 0 {
			a.I("Signal", int64(sig))
			if code&0x80 != 0 {
				a.T("CoreDumped")
			}
		} else {
			a.I("ExitCode", int64((code>>8)&0xff))
		}
	}
	if p == nil {
		s.cnt.unknownActor++
		e.I("ProcessId", int64(r.Tgid))
		e.S("ProcessUniqueId", s.uniqueID(r.Tgid, r.Start))
	} else {
		e.S("FileName", p.FileName)
		e.S("FolderPath", p.FolderPath)
		e.I("ProcessId", int64(p.Pid))
		e.S("ProcessCreationTime", p.CreationTime)
		e.S("ProcessUniqueId", p.UniqueID)
		e.I("InitiatingProcessId", int64(p.PPid))
		s.cache.exit(p, r.TS)
	}
	e.S("AdditionalFields", a.String())
	s.emit(e, t)
}

// userPath makes a path the process passed absolute: against its root when it is chrooted,
// against the cwd or dirfd when it is relative. Symlinks and ".." are resolved textually,
// which is the best that can be done once the object is gone. ok is false when the path is
// relative and the record has nothing to start it from; the event then gets PathUnresolved.
func userPath(r *Record, upID, baseID uint16) (full string, ok bool) {
	up := r.str(upID)
	base, _ := r.path(baseID)
	root, _ := r.path(YE_F_ROOT)
	switch {
	case strings.HasPrefix(up, "/"):
		full = path.Clean(up)
		if root.Full != "" && root.Full != "/" {
			full = path.Clean(root.Full + full)
		}
		return full, true
	case base.Full != "":
		if up == "" {
			return base.Full, true
		}
		return path.Clean(base.Full + "/" + up), true
	}
	return up, false
}

// onFile writes the events of the file module. Where the name comes from differs by kind, and
// the event says which: a create and an fchmod are named from the file object the kernel
// holds (YE_F_PATH), everything else from the string the process passed, made absolute by
// userPath and marked PathSource syscall_arg. The daemon's own self-check files are recognized
// here and consumed (isCanary in health.go) before any process is looked up.
func (s *Sensor) onFile(r *Record) {
	t := s.clock.wall(r.TS)
	var a af
	var p *Proc
	e := s.begin(actionOf(r.Kind), t)
	switch r.Kind {
	case YE_K_FILE_CREATE:
		pt, err := r.path(YE_F_PATH)
		if err != nil || pt.Full == "" {
			s.cnt.decodeErr++
			return
		}
		if s.isCanary(r.Tgid, pt.Name, 1) {
			return
		}
		p = s.actor(r)
		ino, _ := r.inode(YE_F_PATH_INO)
		e.S("FileName", pt.Name)
		e.S("FolderPath", pt.Full)
		e.S("FileMode", octal(ino.Mode))
		if pt.Trunc {
			a.T("PathTruncated")
		}
		if nonUTF8(pt.Full) {
			a.T("NonUtf8")
		}
		if r.Flags&YE_FL_UNNAMED != 0 {
			a.T("Unnamed") // O_TMPFILE: a file with no name in that directory's filesystem, until something links it
		}
	case YE_K_FILE_LINK:
		oldp, ok1 := userPath(r, YE_F_UPATH, YE_F_BASE)
		newp, ok2 := userPath(r, YE_F_UPATH2, YE_F_BASE2)
		p = s.actor(r)
		e.S("FileName", path.Base(newp))
		e.S("FolderPath", newp)
		a.S("PathSource", "syscall_arg")
		a.S("HardLinkOf", oldp)
		if !ok1 || !ok2 {
			a.T("PathUnresolved")
		}
		if nonUTF8(oldp, newp) {
			a.T("NonUtf8")
		}
	case YE_K_FILE_SYMLINK:
		newp, ok := userPath(r, YE_F_UPATH, YE_F_BASE)
		target := r.str(YE_F_NAME)
		p = s.actor(r)
		e.S("FileName", path.Base(newp))
		e.S("FolderPath", newp)
		a.S("PathSource", "syscall_arg")
		a.S("SymlinkTarget", target) // as written: a symlink's target is text, not a resolved path
		if !ok {
			a.T("PathUnresolved")
		}
		if nonUTF8(newp, target) {
			a.T("NonUtf8")
		}
	case YE_K_FILE_DELETE, YE_K_FILE_CHMOD:
		full, src := "", "syscall_arg"
		if pt, err := r.path(YE_F_PATH); err == nil && pt.Full != "" { // fchmod: named by the file object
			full, src = pt.Full, ""
		} else {
			var ok bool
			if full, ok = userPath(r, YE_F_UPATH, YE_F_BASE); !ok {
				a.T("PathUnresolved")
			}
		}
		if r.Kind == YE_K_FILE_DELETE && s.isCanary(r.Tgid, path.Base(full), 2) {
			return
		}
		p = s.actor(r)
		if nonUTF8(full) {
			a.T("NonUtf8")
		}
		e.S("FileName", path.Base(full))
		e.S("FolderPath", full)
		if r.Kind == YE_K_FILE_CHMOD {
			mode, _ := r.u32(YE_F_MODE)
			e.S("FileMode", octal(mode))
		}
		if src != "" {
			a.S("PathSource", src)
		}
	case YE_K_FILE_RENAME:
		oldp, ok1 := userPath(r, YE_F_UPATH, YE_F_BASE)
		newp, ok2 := userPath(r, YE_F_UPATH2, YE_F_BASE2)
		p = s.actor(r)
		if nonUTF8(oldp, newp) {
			a.T("NonUtf8")
		}
		e.S("FileName", path.Base(newp))
		e.S("FolderPath", newp)
		e.S("PreviousFileName", path.Base(oldp))
		e.S("PreviousFolderPath", oldp)
		a.S("PathSource", "syscall_arg")
		if !ok1 || !ok2 {
			a.T("PathUnresolved")
		}
	}
	if r.Flags&YE_FL_COMPAT != 0 {
		a.T("Compat32")
	}
	if r.Flags&YE_FL_UFAULT != 0 {
		a.T("PathUnreadable")
	}
	if r.Flags&YE_FL_FILTERED != 0 {
		// The process runs under a seccomp filter or a tracer, and either can make a syscall
		// report success without it having happened. Run with --verify-entry to know.
		a.T("SyscallFiltered")
	}
	s.addActor(e, p)
	e.S("AdditionalFields", a.String())
	s.emit(e, t)
}

// ipString formats a socket address. fam is the socket family (2: IPv4, in the first four
// bytes). An IPv4-mapped IPv6 address (::ffff:a.b.c.d, what a dual-stack socket holds for an
// IPv4 peer) comes out as the IPv4 address: net.IP does that.
func ipString(fam uint16, b [16]byte) string {
	if fam == 2 {
		return net.IP(b[:4]).String()
	}
	return net.IP(b[:]).String()
}

// onNet writes the four TCP events. A listening socket has no remote end, so those two columns
// are left out for it. The acting process comes from the record's header, which for an
// outgoing connection is the process that started the connect (the kernel side keeps it for
// the outcome).
func (s *Sensor) onNet(r *Record) {
	sk, ok := r.sock(YE_F_SOCK)
	if !ok {
		s.cnt.decodeErr++
		return
	}
	t := s.clock.wall(r.TS)
	p := s.actor(r)
	e := s.begin(kindName[r.Kind], t)
	var a af
	if r.Kind != YE_K_TCP_LISTEN {
		e.S("RemoteIP", ipString(sk.Family, sk.RAddr))
		e.I("RemotePort", int64(sk.RPort))
	}
	e.S("LocalIP", ipString(sk.Family, sk.LAddr))
	e.I("LocalPort", int64(sk.LPort))
	e.S("Protocol", "Tcp")
	if r.Kind == YE_K_TCP_FAIL {
		code, _ := r.u32(YE_F_ERR)
		if n, ok := errnoName[int32(code)]; ok {
			a.S("Error", n)
		} else {
			a.I("Errno", int64(int32(code)))
		}
	}
	if r.Flags&YE_FL_COMPAT != 0 {
		a.T("Compat32")
	}
	s.addActor(e, p)
	e.S("AdditionalFields", a.String())
	s.emit(e, t)
}

// onKernel writes the events of the kernel module: memfd, ptrace, credential changes, BPF
// program loads, module loads. Two of them can end without an event: a credential record that
// changes nothing, and one for a process without a known baseline.
func (s *Sensor) onKernel(r *Record) {
	t := s.clock.wall(r.TS)
	p := s.actor(r)
	var a af
	e := s.begin(kindName[r.Kind], t)
	switch r.Kind {
	case YE_K_MEMFD:
		pt, _ := r.path(YE_F_PATH)
		flags, _ := r.u32(YE_F_FLAGS)
		e.S("FileName", pt.Name)
		a.I("Flags", int64(flags))
		if r.Flags&YE_FL_OBJ_MISMATCH != 0 {
			// memfd_create returned a descriptor, but what was at that number when the kernel
			// program looked was not a memfd: another thread replaced it, or the return value
			// did not come from the kernel. Either way it is not named after a stranger.
			a.T("ObjectMismatch")
		}
	case YE_K_PTRACE:
		// TargetPid is always the process being traced and TracerPid the one tracing.
		arg, _ := r.u32(YE_F_TARGET)
		req, _ := r.u32(YE_F_REQUEST)
		if req == 0 { // the caller asks to be traced by its parent
			a.S("Request", "PTRACE_TRACEME")
			a.I("TargetPid", int64(p.Pid))
			a.S("TargetFileName", p.FileName)
			a.I("TracerPid", int64(p.PPid))
			if tp := s.cache.pid(p.PPid); tp != nil {
				a.S("TracerFileName", tp.FileName)
			}
			break
		}
		if req == 16 {
			a.S("Request", "PTRACE_ATTACH")
		} else {
			a.S("Request", "PTRACE_SEIZE")
		}
		a.I("TracerPid", int64(p.Pid))
		if b, ok := r.bytes(YE_F_PROC); ok && len(b) >= 16 {
			// Taken from the task the kernel linked to the tracer, so it is the host pid even
			// when the caller sits in a pid namespace and passed a different number.
			tgid, tid := le.Uint32(b[0:4]), le.Uint32(b[4:8])
			a.I("TargetPid", int64(tgid))
			if tid != tgid {
				a.I("TargetTid", int64(tid))
			}
			if tp := s.cache.get(tgid, le.Uint64(b[8:16])); tp != nil {
				a.S("TargetFileName", tp.FileName)
				a.S("TargetProcessUniqueId", tp.UniqueID)
			}
		} else {
			a.I("TargetPidArgument", int64(arg)) // as passed, in the caller's pid namespace
			a.T("TargetUnresolved")
		}
	case YE_K_CRED:
		b, _ := r.bytes(YE_F_CREDS)
		now, ok := credsFrom(b)
		if !ok || now == p.Creds {
			return // nothing changed (or one of several threads applying the same change)
		}
		old := p.Creds
		p.Creds = now
		p.Account = s.users.name(now[0])
		if !p.Known {
			return // no baseline to compare with: learn the value, report nothing
		}
		e.S("AccountName", p.Account)
		e.I("AccountUid", int64(now[0]))
		a.Raw("Old", credJSON(old))
		a.Raw("New", credJSON(now))
	case YE_K_BPF_LOAD:
		if r.Flags&YE_FL_OBJ_MISMATCH != 0 {
			a.T("ObjectMismatch") // the returned descriptor did not hold a BPF program when looked at
			break
		}
		b, _ := r.bytes(YE_F_PROG)
		if len(b) >= 8 {
			a.I("ProgId", int64(le.Uint32(b[0:4])))
			ty := le.Uint32(b[4:8])
			if int(ty) < len(progTypes) {
				a.S("ProgType", progTypes[ty])
			} else {
				a.I("ProgTypeId", int64(ty))
			}
		}
		a.S("ProgName", r.str(YE_F_NAME))
	case YE_K_KMOD:
		a.S("ModuleName", r.str(YE_F_NAME))
	}
	if r.Flags&YE_FL_COMPAT != 0 {
		a.T("Compat32")
	}
	if r.Flags&YE_FL_FILTERED != 0 {
		a.T("SyscallFiltered")
	}
	s.addActor(e, p)
	e.S("AdditionalFields", a.String())
	s.emit(e, t)
}

// credJSON formats the eight ids as a JSON object, for the Old and New members of
// CredentialsChanged.
func credJSON(c credSet) string {
	var a af
	for i, k := range [...]string{"uid", "gid", "suid", "sgid", "euid", "egid", "fsuid", "fsgid"} {
		a.I(k, int64(c[i]))
	}
	return a.String()
}

// onNotice turns a kernel-side notice into a SensorDropped event that names the process it is
// about. The totals are reported separately from the counters; this adds the "who". Count is
// 0 for the start of rate limiting (the numbers follow in the rate_limit events) and 1 for a
// single skipped or mismatched call.
func (s *Sensor) onNotice(r *Record) {
	b, ok := r.bytes(YE_F_NOTICE)
	if !ok || len(b) < 8 {
		s.cnt.decodeErr++
		return
	}
	code, about := le.Uint32(b[0:4]), le.Uint32(b[4:8])
	var a af
	switch code {
	case YE_N_RATE_LIMIT: // the counts follow in the rate_limit events
		a.S("Reason", "rate_limit_started")
		a.I("Count", 0)
		a.S("About", kindName[uint8(about)])
	case YE_N_SKIPPED:
		a.S("Reason", "syscall_skipped")
		a.I("Count", 1)
		a.S("About", className[about])
	case YE_N_MISMATCH:
		a.S("Reason", "object_mismatch")
		a.I("Count", 1)
		a.S("About", kindName[uint8(about)])
	default:
		s.cnt.decodeErr++
		return
	}
	t := s.clock.wall(r.TS)
	e := s.begin("SensorDropped", t)
	s.addActor(e, s.actor(r))
	e.S("AdditionalFields", a.String())
	s.emit(e, t)
}

// handle dispatches one record. A record that makes a handler panic is counted and skipped:
// one malformed or unexpected record must not be able to stop the sensor.
func (s *Sensor) handle(r *Record) {
	defer func() {
		if recover() != nil {
			s.cnt.panics++
			s.cnt.decodeErr++
		}
	}()
	switch r.Kind {
	case YE_K_SNAP:
		s.onSnapshot(r)
	case YE_K_FORK:
		s.onFork(r)
	case YE_K_EXEC:
		s.onExec(r)
	case YE_K_EXIT:
		s.onExit(r)
	case YE_K_FILE_CREATE, YE_K_FILE_DELETE, YE_K_FILE_RENAME, YE_K_FILE_CHMOD, YE_K_FILE_LINK, YE_K_FILE_SYMLINK:
		s.onFile(r)
	case YE_K_TCP_CONNECT, YE_K_TCP_FAIL, YE_K_TCP_LISTEN, YE_K_TCP_ACCEPT:
		s.onNet(r)
	case YE_K_MEMFD, YE_K_PTRACE, YE_K_CRED, YE_K_BPF_LOAD, YE_K_KMOD:
		s.onKernel(r)
	case YE_K_NOTICE:
		s.onNotice(r)
	default:
		s.cnt.decodeErr++
	}
}
