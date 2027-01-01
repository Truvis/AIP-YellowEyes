// auditrules.go: yelloweyed --from-audit PATH. It reads the rules of auditd, says for each one which
// events of this sensor stand for it, and writes the configuration that goes with them.
//
// What a rule of auditd asks for is mostly there without one: the profile verbose reports every file
// created, written, deleted, every program started. So the rules turn into three things. What is not on
// by itself is switched on: a file to watch for reading, a system call to write down. The key of a rule
// becomes a tag on the events that fit it, so that a search for key=identity has something to look for
// (AdditionalFields.Tags). And a rule that says never becomes one that drops, but only as far as it can be
// said exactly: leaving out more than auditd did would be a gap nobody asked for.
//
// Everything a rule says that has no counterpart is printed next to it. A switch from one to the other
// is a decision about what may be missing, and that cannot be made from a list that looks complete.
package main

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// auditRule is one line, and what became of it.
type auditRule struct {
	where, text string
	never       bool
	front       bool // -A: it goes in front of those already there
	calls       []string
	args        []string // the conditions on arguments: they are about the calls, which may stand behind them
	paths, dirs []string
	perm, exe   string
	keys        []string
	refused     bool   // only calls the kernel refused
	succeeded   bool   // only calls that worked
	errname     string // only calls that ended with this error, another one than a refusal
	openFor     string // from a comparison of the flags of open: "w" or "c"
	arch        string // b64 or b32, "" for a rule that does not say
	compat      bool   // only 32-bit calls
	login       bool   // it says itself that a login id has to be there
	when        map[string]string
	unless      map[string]string
	setid       bool     // -C uid!=euid
	badPath     bool     // it is about a path that cannot be said here
	every       bool     // every call, or it cannot be told which
	all32       bool     // every 32-bit call, and nothing else
	denied      []string // the calls whose refusals it is about

	events  []string
	reads   []string // for watch.read
	writes  []string // for watch.write
	named   []string // for syscalls
	left    []string // conditions that have no counterpart
	less    []string // what the rule asks for and does not get
	stays   []string // what a rule that says never does not take away, and why
	setting string   // not about events: what to say instead
	strange string   // not understood: why
}

// auditFilter is one entry of the filter list the rules turn into.
type auditFilter struct {
	action, tag  string
	events       []string
	column       string // the one with a list of values
	values       []string
	when, unless map[string]string
	ops          []string // for the refused ones: which calls
}

func (f *auditFilter) id() string {
	return fmt.Sprintf("%s|%s|%v|%s|%v|%v|%v", f.action, f.tag, f.events, f.column, f.when, f.unless, f.ops)
}

// readAuditRules reads files, directories of *.rules in the order of their names, as augenrules does,
// and "-" for what auditctl -l prints.
func readAuditRules(paths []string, stdin io.Reader) ([]*auditRule, error) {
	var out []*auditRule
	read := func(name string, r io.Reader) error {
		sc := bufio.NewScanner(r)
		sc.Buffer(nil, 1<<20)
		for n := 1; sc.Scan(); n++ {
			line := strings.TrimSpace(sc.Text())
			if line == "" || line[0] == '#' || line == "No rules" {
				continue
			}
			out = append(out, parseAuditRule(fmt.Sprintf("%s:%d", name, n), line))
		}
		return sc.Err()
	}
	for _, p := range paths {
		if p == "-" {
			if err := read("-", stdin); err != nil {
				return nil, err
			}
			continue
		}
		files := []string{p}
		if st, err := os.Stat(p); err != nil {
			return nil, err
		} else if st.IsDir() {
			files, _ = filepath.Glob(filepath.Join(p, "*.rules"))
			if len(files) == 0 {
				return nil, fmt.Errorf("%s: no *.rules in it", p)
			}
		}
		for _, name := range files {
			f, err := os.Open(name) // #nosec G304 -- the files are named on the command line
			if err != nil {
				return nil, err
			}
			err = read(filepath.Base(name), f)
			f.Close()
			if err != nil {
				return nil, fmt.Errorf("%s: %v", name, err)
			}
		}
	}
	return out, nil
}

const auditdSetting = "a setting of auditd itself: nothing to do here"

// parseAuditRule takes a line apart (auditctl(8), audit.rules(7)) and finds the events for it.
func parseAuditRule(where, line string) *auditRule {
	r := &auditRule{where: where, text: line, when: map[string]string{}, unless: map[string]string{}}
	tok := auditWords(line)
	next := func(i *int) string {
		if *i++; *i < len(tok) {
			return tok[*i]
		}
		return ""
	}
	list, watched, all := "", false, false
	for i := 0; i < len(tok); i++ {
		switch t := tok[i]; t {
		case "-a", "-A":
			r.front = t == "-A"
			for _, w := range strings.Split(next(&i), ",") {
				switch w {
				case "never":
					r.never = true
				case "always", "possible":
				case "entry", "exit":
					list = "exit"
				default:
					list = w
				}
			}
		case "-w":
			p := next(&i)
			watched, list = true, "exit"
			r.addPath(p, strings.HasSuffix(p, "/"), true)
		case "-p":
			r.perm = next(&i)
		case "-k":
			r.addKey(next(&i))
		case "-S":
			for _, c := range strings.Split(next(&i), ",") {
				if n, err := strconv.Atoi(c); err == nil {
					c = sysName(uint32(n), r.compat)
				}
				if c == "all" {
					all = true
				} else if c != "" {
					r.calls = append(r.calls, c)
				}
			}
		case "-F":
			r.field(next(&i))
		case "-C":
			switch c := next(&i); c {
			case "uid!=euid", "euid!=uid":
				r.setid = true
			default:
				r.left = append(r.left, "-C "+c)
			}
		case "-W", "-d":
			r.strange = "it takes a rule out again, and that is not followed here. auditctl -l has the rules as they are in the end"
			return r
		case "-D", "-b", "-f", "-r", "-i", "-c", "-e", "-s", "-t", "-q", "-R", "-m", "-v", "-h", "-l":
			r.setting = auditdSetting
			if t == "-e" && next(&i) == "2" {
				r.setting = "locks the rules until the next start: here the unit's file protections and SensorHeartbeat (Config, FilteredByRule) do that work"
			}
			return r
		default:
			if strings.HasPrefix(t, "--") {
				r.setting = auditdSetting
				if t == "--loginuid-immutable" {
					r.setting = "a setting of the kernel that stays as it is: keep it. A login id that a process gave itself is a LoginUidSet here"
				}
				return r
			}
			r.strange = fmt.Sprintf("%q is no part of a rule (a path with a space in it, as auditctl -l prints it?)", t)
			return r
		}
	}
	for _, a := range r.args {
		r.argument(a)
	}
	switch list {
	case "exit":
	case "io_uring":
		if r.never {
			r.setting = "is about what auditd records of io_uring: here such events carry ViaIoUring, and a rule on that leaves them out"
			return r
		}
		// Of these operations the sensor reports those that do what a system call on files does.
		files := r.calls[:0:0]
		for _, c := range r.calls {
			if uringFiles[c] {
				files = append(files, c)
			}
		}
		if len(files) == 0 {
			r.less, r.every = append(r.less, "operations through io_uring that are not about the names of files: IoUringCreated is the ring being made, not what goes through it"), true
			return r
		}
		r.calls, r.when["AdditionalFields.ViaIoUring"] = files, "true"
		r.less = append(r.less, "files opened, made, removed, renamed, linked and cut through io_uring, from Linux 6.0 on; no other operation of a ring")
	case "task":
		if r.setting = "switches auditing off for the processes it is about: this sensor does not go by that"; !r.never {
			r.setting = "is what the kernel does without a rule"
		}
		return r
	case "exclude", "user":
		r.setting = "is about the record types of auditd: one event here is one line, and there are no such records to leave out"
		return r
	case "filesystem":
		if r.setting = "leaves the paths on a file system out of the records of auditd: one event here is one line"; !r.never {
			r.setting, r.strange = "", "a rule about a file system can only say never"
		}
		return r
	default:
		r.strange = "there is no list in it (-a always,exit)"
		return r
	}
	if r.badPath { // without the path it would be about every file
		r.every = true
		return r
	}
	if r.compat && all && len(r.paths)+len(r.dirs) == 0 && r.perm == "" {
		if r.every = true; r.never {
			r.left = append(r.left, "every 32-bit call")
			return r
		}
		r.all32, r.when["AdditionalFields.Compat32"] = true, "true"
		r.less = append(r.less, "only the calls that have events, which carry Compat32 then; not every 32-bit call")
		return r
	}
	switch {
	case watched || r.perm != "" || (len(r.calls) == 0 && len(r.paths)+len(r.dirs) > 0):
		r.byPerm()
	case all || len(r.calls) == 0:
		r.every = true
		r.less = append(r.less, "every system call of a process: this sensor reports what calls do, and by name only those that \"syscalls\" lists")
	default:
		r.byCalls()
	}
	if r.never {
		r.narrow()
	}
	return r
}

// uringFiles: the operations of io_uring that are reported (the programs ye_ur_* in yelloweye.bpf.c), under the
// names auditctl knows them by.
var uringFiles = map[string]bool{"openat": true, "openat2": true, "unlinkat": true, "renameat": true, "renameat2": true, "mkdirat": true,
	"symlinkat": true, "linkat": true, "ftruncate": true}

// auditWords cuts a line into words. A space with a backslash in front belongs to the word, as in the files
// that auditctl reads.
func auditWords(line string) []string {
	const space = "\x00"
	tok := strings.Fields(strings.NewReplacer(`\\`, `\`, `\ `, space).Replace(line))
	for i, t := range tok {
		tok[i] = strings.Trim(strings.ReplaceAll(t, space, " "), `"'`)
	}
	return tok
}

// addPath takes the path of a rule. auditd follows links when the rule is loaded, so the events may name
// the file by either.
// A watch (-w) of a directory is about all that is below it.
func (r *auditRule) addPath(p string, dir, watch bool) {
	if p = cleanPath(p); p[0] != '/' || !literal(p) {
		r.less = append(r.less, fmt.Sprintf("the path %q (it has to begin with /, and a star or a question mark cannot be said)", p))
		r.badPath = true
		return
	}
	list := []string{p}
	if real, err := filepath.EvalSymlinks(p); err == nil && real != p {
		list = append(list, real)
	}
	st, err := os.Stat(p)
	switch {
	case dir || (err == nil && st.IsDir()):
		r.dirs = append(r.dirs, list...)
	case err == nil || !watch:
		r.paths = append(r.paths, list...)
	default: // not on this host: it could be either
		r.paths, r.dirs = append(r.paths, list...), append(r.dirs, list...)
	}
}

func (r *auditRule) addKey(k string) {
	if k != "" && !slices.Contains(r.keys, k) {
		r.keys = append(r.keys, k)
	}
}

// literal reports whether a value stands for itself: in a pattern of this sensor a star does not.
func literal(s string) bool { return s != "" && !strings.ContainsAny(s, "*?<>") }

// field takes one -F.
func (r *auditRule) field(s string) {
	i := strings.IndexAny(s, "=!<>&")
	if i <= 0 {
		r.left = append(r.left, "-F "+s)
		return
	}
	name, op := s[:i], s[i:]
	val := strings.TrimLeft(op, "=!<>&")
	op = op[:len(op)-len(val)]
	not := func() { r.left = append(r.left, "-F "+s) }
	if val == "" {
		not()
		return
	}
	unset := val == "unset" || val == "-1" || val == "4294967295"
	switch name {
	case "arch":
		if op != "=" && op != "!=" {
			not()
			return
		}
		r.compat = (val == "b32" || val == "i386" || val == "i686" || val == "arm") == (op == "=")
		if r.arch = "b64"; r.compat {
			r.arch = "b32"
		}
	case "key":
		r.addKey(val)
	case "perm":
		r.perm = val
	case "path":
		r.addPath(val, false, false)
	case "dir":
		r.addPath(val, true, false)
	case "exe":
		if op != "=" || r.exe != "" || !literal(val) {
			not()
			return
		}
		r.exe = cleanPath(val)
	case "fstype":
		if op != "=" || !literal(val) {
			not()
			return
		}
		r.when["AdditionalFields.FileSystemType"] = val
	case "success":
		yes := val == "1" || val == "yes" || val == "true"
		r.succeeded, r.refused = yes, !yes
		if !yes {
			r.less = append(r.less, "of the calls that failed, those the kernel refused (EACCES, EPERM); not other errors")
		}
	case "exit":
		n, err := strconv.ParseInt(val, 0, 64)
		if e := slices.Index(errnoNames, strings.TrimPrefix(val, "-")); err != nil && e > 0 && val[0] == '-' {
			n, err = -int64(e), nil
		}
		switch {
		case err != nil:
			not()
		case op == "=" && (n == -1 || n == -13):
			r.refused = true
			r.when["AdditionalFields.Error"] = errnoText(-n)
		case op == "=" && n < 0:
			r.errname = errnoText(-n)
		case n == 0 && (op == "=" || op == ">="), n == -1 && op == ">", n == 0 && op == ">":
			r.succeeded = true
		case op == "<" && n == 0, op == "<=" && n == -1, op == "!=" && n == 0:
			r.refused = true
			r.less = append(r.less, "of the calls that failed, those the kernel refused (EACCES, EPERM); not other errors")
		default:
			not()
		}
	case "auid", "loginuid":
		switch {
		case unset && op == "!=":
			r.login = true
			if r.when["LoginUid"] == "" {
				r.when["LoginUid"] = "*"
			}
		case unset && op == "=":
			r.unless["LoginUid"] = "*"
		default:
			r.number("LoginUid", op, val, s)
		}
	case "uid", "euid", "gid", "egid", "suid", "sgid", "fsuid", "fsgid":
		r.number("id:"+name, op, val, s)
	case "sessionid":
		r.number("LoginSessionId", op, val, s)
	case "pid":
		r.number("InitiatingProcessId", op, val, s)
	case "ppid":
		r.number("InitiatingProcessParentId", op, val, s)
	case "a0", "a1", "a2", "a3":
		r.args = append(r.args, s)
	default:
		not()
	}
}

// number is a condition on a column with a number, or on an account by its name.
func (r *auditRule) number(column, op, val, whole string) {
	if _, err := strconv.ParseUint(val, 10, 32); err != nil {
		found := ""
		if strings.HasSuffix(column, "uid") || column == "LoginUid" {
			if u, err := user.Lookup(val); err == nil {
				found = u.Uid
			}
		} else if g, err := user.LookupGroup(val); err == nil {
			found = g.Gid
		}
		if found == "" {
			r.left = append(r.left, "-F "+whole+" (no such account here)")
			return
		}
		val = found
	}
	was := r.when[column]
	switch {
	case op == "!=" && r.unless[column] == "":
		r.unless[column] = val
	case op == "=" && (was == "" || was == "*"):
		r.when[column] = val
	case (op == ">=" || op == ">" || op == "<=" || op == "<") && (was == "" || was == "*"):
		r.when[column] = op + val
	default:
		r.left = append(r.left, "-F "+whole)
	}
}

// argument is a condition on what was passed to the call. Few of them can be said here; the most common
// ones are about the flags of open, and those lead to other events.
func (r *auditRule) argument(whole string) {
	name, op := whole[:2], whole[2:]
	val := strings.TrimLeft(op, "=!<>&")
	op = op[:len(op)-len(val)]
	n, err := strconv.ParseUint(val, 0, 64)
	is := func(calls ...string) bool {
		for _, c := range r.calls {
			if !slices.Contains(calls, c) {
				return false
			}
		}
		return len(r.calls) > 0
	}
	switch {
	case err != nil:
	case (name == "a1" && is("open")) || (name == "a2" && is("openat", "open_by_handle_at")):
		switch {
		case r.never: // which files were created or changed is not decided by the flags alone
		case (op == "&" || op == "&=") && n&^0x40 == 0:
			r.openFor = "c"
			return
		case op == "&" || op == "&=":
			r.openFor = "w"
			return
		}
	case name == "a0" && op == "=" && n == 0 && is("clock_settime", "clock_settime64"):
		return // the only clock that can be set
	case name == "a0" && op == "&" && is("clone"):
		r.calls = []string{"clone:namespaces"}
		return
	case name == "a0" && is("ptrace"):
		if op == "=" && (n == 16 || n == 0x4206 || n == 0) {
			r.when["AdditionalFields.Request"] = ptraceRequests[n]
			return
		}
		if !r.never { // the attaching, which comes before it: see callGaps
			return
		}
	case name == "a1" && op == "=" && is("kill", "tkill", "pidfd_send_signal"), name == "a2" && op == "=" && is("tgkill"):
		r.when["AdditionalFields.Signal"] = strconv.FormatUint(n, 10)
		return
	case op == "=":
		for _, c := range r.calls {
			if len(sysEvents(c)) > 0 {
				r.left = append(r.left, "-F "+whole)
				return
			}
		}
		r.when["AdditionalFields.Arg"+name[1:]] = "0x" + strconv.FormatUint(n, 16)
		return
	}
	r.left = append(r.left, "-F "+whole)
}

func (r *auditRule) add(events ...string) {
	for _, e := range events {
		if e != "" && !slices.Contains(r.events, e) {
			r.events = append(r.events, e)
		}
	}
}

// byPerm finds the events for a rule about files: read, write, execute, attributes.
func (r *auditRule) byPerm() {
	perm := r.perm
	if perm == "" {
		perm = "rwxa"
	}
	if !r.refused {
		if len(r.paths)+len(r.dirs) > 0 && strings.ContainsAny(perm, "rw") && slices.ContainsFunc(append(r.paths, r.dirs...), func(p string) bool { return strings.HasPrefix(p, "/dev") }) {
			r.add("RawDeviceOpened")
			r.less = append(r.less, "of the devices only disks, memory (/dev/mem) and input devices")
		}
		for _, c := range perm {
			switch c {
			case 'r':
				if len(r.paths)+len(r.dirs) == 0 {
					r.add("FileRead")
					break
				} else if r.never {
					r.add("SensitiveFileRead", "FileRead")
					break
				}
				r.add("SensitiveFileRead")
				r.reads = append(r.reads, r.paths...)
				for _, d := range r.dirs {
					if d == "/" {
						r.less = append(r.less, "reading below / (switch FileRead on for that)")
						continue
					}
					r.reads = append(r.reads, d+"/*")
				}
				if len(r.dirs) > 0 {
					r.less = append(r.less, "reading in directories further down (FileRead has every file, and is a lot)")
				}
			case 'w':
				r.add("FileCreated", "FileModified", "FileDeleted", "FileRenamed", "DirectoryCreated", "DirectoryDeleted")
				// The switches of the kernel are reported by name.
				if control := func(p string) bool { return strings.HasPrefix(p+"/", "/proc/") || strings.HasPrefix(p+"/", "/sys/") }; !r.never {
					for _, p := range r.paths {
						if control(p) {
							r.writes = append(r.writes, p)
						}
					}
					if slices.ContainsFunc(r.dirs, control) {
						r.less = append(r.less, "writing to files in it that \"watch.write\" does not name")
					}
				}
			case 'x':
				r.add("ProcessCreated")
			case 'a':
				r.add("FileModeChanged", "FileOwnerChanged", "FileAttributesChanged", "FileCapabilitiesChanged")
			}
		}
	}
	if !r.succeeded {
		r.add("FileAccessDenied")
	}
	if r.errname != "" {
		r.events = nil
		r.less = append(r.less, "calls that failed with "+r.errname)
	}
}

// byCalls finds the events for a rule about system calls.
func (r *auditRule) byCalls() {
	for _, c := range r.calls {
		var ev []string
		if gap := callGaps(c); gap != "" && !r.refused && r.errname == "" && !(c == "ptrace" && r.when["AdditionalFields.Request"] != "") {
			r.less = append(r.less, gap)
		}
		refusal := refusedEvent(c)
		switch c {
		case "clone:namespaces":
			ev = []string{"NamespaceChanged"}
			refusal = ""
		case "fork", "vfork", "clone", "clone3":
			r.less = append(r.less, c+" of a process that starts no program: ProcessCreated is the program started")
			ev = []string{"ProcessCreated"}
		case "exit", "exit_group":
			ev = []string{"ProcessExited"}
		case "close":
			r.less = append(r.less, "close: files are reported when they are opened")
			continue
		case "connect":
			ev = sysEvents(c)
		case "openat2", "creat":
			ev = []string{"FileCreated", "FileModified", "RawDeviceOpened"}
			if c == "openat2" && r.openFor == "" {
				ev = append(ev, "FileRead")
			}
		case "open", "openat", "open_by_handle_at":
			switch r.openFor {
			case "c":
				ev = []string{"FileCreated"}
			case "w":
				ev = []string{"FileCreated", "FileModified", "RawDeviceOpened"}
			default:
				ev = []string{"FileCreated", "FileModified", "FileRead", "RawDeviceOpened"}
				if len(r.paths)+len(r.dirs) > 0 {
					r.perm = "r"
					had := r.events
					r.byPerm()
					r.events, ev = had, []string{"FileCreated", "FileModified", "SensitiveFileRead", "RawDeviceOpened"}
				}
			}
			if c == "open_by_handle_at" {
				ev = append(ev, "FileOpenedByHandle")
			}
		default:
			ev = sysEvents(c)
		}
		if len(ev) == 0 {
			if len(sysNative().nr[c])+len(sysCompat().nr[c]) == 0 {
				if other := newSysTable(sysAmd64 + " " + sysArm64 + " " + sys386 + " " + sysArm); len(other.nr[c]) == 0 {
					r.less = append(r.less, c+": no such call is known here")
				} // a call of another architecture: nothing can make it here
				continue
			}
			r.named = append(r.named, c)
			if r.add("SystemCall"); r.errname != "" { // every result is in it
				r.when["AdditionalFields.Error"] = r.errname
			}
			continue
		}
		if r.errname != "" {
			r.less = append(r.less, c+" that failed with "+r.errname)
			continue
		}
		if !r.refused {
			r.add(ev...)
		}
		if !r.succeeded {
			if refusal == "" && r.refused {
				r.less = append(r.less, c+": a refusal has no event")
			}
			if r.add(refusal); refusal != "" && !strings.Contains(c, ":") {
				r.denied = append(r.denied, c)
			}
		}
	}
}

// callGaps is what an event type leaves out of the calls it stands for.
func callGaps(call string) string {
	switch sysClass[call] {
	case YE_SC_OPEN, YE_SC_OPENAT, YE_SC_OPENAT2, YE_SC_CREAT, YE_SC_OPENHANDLE:
		return "files in /proc and /sys that the watch lists do not name, and devices other than disks, memory and input"
	case YE_SC_IOCTL:
		return "requests of ioctl other than the flags of a file (chattr) and typing into a terminal"
	case YE_SC_CONNECT:
		return "connections to unix sockets that watch.sockets does not list"
	case YE_SC_ACCEPT, YE_SC_LISTEN, YE_SC_BIND, YE_SC_SOCKETCALL:
		return "sockets other than TCP and UDP"
	case YE_SC_PTRACE:
		return "the requests of a debugger after it has attached (PEEK, POKE, GETREGS and the like)"
	case YE_SC_SETID, YE_SC_SETFSID:
		return "calls that leave the ids as they are, and the same change back and forth"
	case YE_SC_BPF:
		return "commands of bpf other than loading a program"
	}
	switch call {
	case "socket":
		return "sockets other than raw and packet ones"
	case "adjtimex", "clock_adjtime", "clock_adjtime64":
		return "adjustments that do not set the clock, which a time service makes all the time"
	case "mount":
		return "mounts that only change how others are passed on (--make-private and the like)"
	case "kill", "tkill", "tgkill", "pidfd_send_signal", "rt_sigqueueinfo", "rt_tgsigqueueinfo":
		return "signals of a process to itself, and signal 0, which only asks"
	case "sendto", "sendmsg", "sendmmsg":
		return "what is sent on a connection, and more datagrams to the same peer"
	case "exit":
		return "the end of a thread"
	}
	return ""
}

// narrow leaves of a rule that says never what can be dropped without dropping more than auditd did.
func (r *auditRule) narrow() {
	r.less = nil // what this sensor does not report needs no rule to leave it out
	// Which calls lead to an event type? It can only go when the rule names all of them.
	table := sysNative()
	if r.compat {
		table = sysCompat()
	}
	others := func(event string) (list []string) {
		for c := range table.nr {
			if slices.Contains(sysEvents(c), event) && !slices.Contains(r.calls, c) {
				list = append(list, c)
			}
		}
		sort.Strings(list)
		return
	}
	var events []string
	for _, e := range r.events {
		why := ""
		switch {
		case e == "FileAccessDenied" || e == "OperationDenied":
			why = "what was refused"
		case e == "RawDeviceOpened" && len(r.calls) == 0 && r.perm != "" && !(strings.Contains(r.perm, "r") && strings.Contains(r.perm, "w")):
			why = e + " (it is about reading and writing)"
		case e == "ProcessCreated" && r.arch != "":
			why = e + " (it does not say whether a 32-bit program made the call)"
		case e == "ProcessExited":
			why = e + " (a process can end without a call)"
		case len(r.calls) > 0 && e != "SystemCall":
			if o := others(e); len(o) > 3 {
				why = fmt.Sprintf("%s (%s and %d other calls lead to it too)", e, strings.Join(o[:2], ", "), len(o)-2)
			} else if len(o) > 0 {
				why = fmt.Sprintf("%s (%s leads to it too)", e, strings.Join(o, ", "))
			}
		}
		if why == "" {
			events = append(events, e)
		} else {
			r.stays = append(r.stays, why)
		}
	}
	r.events = events
	switch {
	case r.compat:
		r.when["AdditionalFields.Compat32"] = "true"
	case r.arch != "" || len(r.calls) > 0:
		r.unless["AdditionalFields.Compat32"] = "true"
	}
}

// inOrder takes away from the rules that say never what one before them asks for: in auditd the first
// that fits counts.
func inOrder(rules []*auditRule) {
	var list []*auditRule
	for _, r := range rules {
		if r.front {
			list = slices.Insert(list, 0, r)
		} else {
			list = append(list, r)
		}
	}
	var before []*auditRule
	for _, r := range list {
		if r.setting != "" || r.strange != "" {
			continue
		}
		if !r.never {
			before = append(before, r)
			continue
		}
		r.events = slices.DeleteFunc(r.events, func(e string) bool {
			for _, b := range before {
				if !b.every && !slices.Contains(b.events, e) {
					continue
				}
				// Two rules about different files do not meet, except where one event is about two files.
				if e != "FileRenamed" && !b.every && r.apart(b) {
					if e == "FileCreated" {
						r.unless["AdditionalFields.HardLinkOf"] = "*"
					}
					continue
				}
				r.stays = append(r.stays, e+" (a rule before it asks for that, "+b.where+", and in auditd the first one counts)")
				return true
			}
			return false
		})
	}
}

// apart reports whether two rules are about files, and about different ones.
func (r *auditRule) apart(b *auditRule) bool {
	in := func(p, dir string) bool { return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/") }
	for _, p := range append(slices.Clone(r.paths), r.dirs...) {
		for _, q := range append(slices.Clone(b.paths), b.dirs...) {
			if in(p, q) || in(q, p) {
				return false
			}
		}
	}
	return len(r.paths)+len(r.dirs) > 0 && len(b.paths)+len(b.dirs) > 0
}

// tag is a key as it can stand among the tags, which commas separate.
func tag(key string) string {
	t := strings.Map(func(c rune) rune {
		if plainName(string(c)) {
			return c
		}
		return '_'
	}, key)
	return t[:min(len(t), maxName)]
}

// filters are the entries a rule turns into: none for one without a key.
func (r *auditRule) filters() []*auditFilter {
	if r.setting != "" || r.strange != "" || (len(r.events) == 0 && !r.all32) || (r.never && len(r.left) > 0) || (!r.never && len(r.keys) == 0) {
		return nil
	}
	base := auditFilter{action: "tag"}
	if r.never {
		base = auditFilter{action: "drop"}
	}
	var values []string
	values = append(values, r.paths...)
	for _, d := range r.dirs {
		values = append(values, strings.TrimSuffix(d, "/")+"/*")
		if !slices.Contains(values, d) && d != "/" {
			values = append(values, d)
		}
	}
	var out []*auditFilter
	add := func(events []string, column string, starts bool, ops []string) {
		if len(events) == 0 && (!r.all32 || len(out) > 0) {
			return
		}
		f := base
		f.ops = ops
		f.events, f.when, f.unless = events, map[string]string{}, map[string]string{}
		if len(values) > 0 {
			f.column, f.values = column, values
		}
		for _, x := range []struct{ from, to map[string]string }{{r.when, f.when}, {r.unless, f.unless}} {
			for k, v := range x.from {
				x.to[idColumn(k, starts)] = v
			}
		}
		if r.setid {
			if k := idColumn("id:euid", starts); f.when[k] == "" {
				f.when[k] = "*"
			}
		}
		if r.exe != "" {
			if starts && f.column == "" {
				f.when["FolderPath"] = r.exe
			} else {
				f.when["InitiatingProcessFolderPath"] = r.exe
			}
		}
		out = append(out, &f)
	}
	if r.all32 {
		add(nil, "", false, nil)
	}
	var starts, others, moves, refused, named []string
	for _, e := range r.events {
		switch e {
		case "FileAccessDenied", "OperationDenied":
			if refused = append(refused, e); e == "FileAccessDenied" && (slices.Contains(r.events, "FileRenamed") || slices.Contains(r.denied, "rename")) {
				moves = append(moves, e)
			}
		case "ProcessCreated":
			starts = append(starts, e)
		case "FileRenamed":
			moves = append(moves, e)
			others = append(others, e)
		case "SystemCall":
			named = append(named, e)
		default:
			others = append(others, e)
		}
	}
	sort.Strings(others)
	ops := slices.Clone(r.denied)
	sort.Strings(ops)
	ops = slices.Compact(ops)
	if len(ops) == 0 && strings.Trim(r.perm, "x") == "" && r.perm != "" {
		ops = []string{"execve", "execveat"}
	}
	if len(ops) == 0 { // by the path alone
		others, refused = append(others, refused...), nil
	}
	add(others, "FolderPath", false, nil)
	add(starts, "FolderPath", true, nil)
	if len(values) > 0 {
		add(moves, "PreviousFolderPath", false, nil) // what a file was called before, and what somebody wanted to rename
		add(starts, "ExecPath", true, nil)           // a script is started under its own name and runs in its interpreter
	}
	add(refused, "FolderPath", false, ops)
	if len(named) > 0 { // every call that is written down has this type: which one it is, is said by its name
		values = slices.Clone(r.named)
		slices.Sort(values)
		values = slices.Compact(values)
		add(named, "AdditionalFields.SystemCall", false, nil)
	}
	if r.never {
		return out
	}
	var all []*auditFilter
	for _, f := range out {
		for _, k := range r.keys {
			g := *f
			g.tag = tag(k)
			all = append(all, &g)
		}
	}
	return all
}

// idColumn is where an id of the acting process stands: a started program has columns of its own.
func idColumn(k string, starts bool) string {
	name, ok := strings.CutPrefix(k, "id:")
	if !ok {
		return k
	}
	if name == "uid" && starts {
		return "AccountUid"
	}
	full := map[string]string{"uid": "Uid", "euid": "EffectiveUid", "gid": "Gid", "egid": "EffectiveGid", "suid": "SavedUid", "sgid": "SavedGid", "fsuid": "FilesystemUid", "fsgid": "FilesystemGid"}[name]
	if starts {
		return "AdditionalFields." + full
	}
	return "AdditionalFields.Actor" + full
}

// check moves conditions that would never match to what is left out: the ids other than the real one are
// in an event only where they differ from it.
func (r *auditRule) check() {
	// For the kernel a login id that is not there is the largest number there is, so auid>=1000 is about
	// every service too, unless the rule says auid!=unset as well.
	if v := r.when["LoginUid"]; !r.login && strings.HasPrefix(v, ">") {
		if below := "<" + strings.TrimPrefix(v, ">="); r.unless["LoginUid"] == "" {
			if v[1] != '=' {
				below = "<=" + v[1:]
			}
			delete(r.when, "LoginUid")
			r.unless["LoginUid"] = below
		} else if !r.never {
			r.less = append(r.less, "the tag on what processes without a login do")
		}
	}
	for _, n := range []string{"euid", "egid", "suid", "sgid", "fsuid", "fsgid"} {
		k := "id:" + n
		if v := r.when[k]; v != "" && !(n == "euid" && r.setid) {
			delete(r.when, k)
			r.left = append(r.left, "-F "+n+"="+v)
		}
		if v := r.unless[k]; v != "" {
			delete(r.unless, k)
			r.left = append(r.left, "-F "+n+"!="+v)
		}
	}
	slices.Sort(r.less)
	r.less = slices.Compact(r.less)
}

// state is how well a rule is covered, in a word.
func (r *auditRule) state() string {
	switch {
	case r.strange != "":
		return "not understood"
	case r.setting != "":
		return "nothing to do"
	case r.never && len(r.filters()) == 0:
		return "not carried over"
	case len(r.events) == 0 && !r.all32:
		return "not covered"
	case len(r.less) > 0, slices.ContainsFunc(r.stays, func(s string) bool { return s != "what was refused" }):
		return "partly"
	}
	return "covered"
}

// fromAudit writes the configuration to out, with what became of each rule in comments, and a summary to
// report.
func fromAudit(paths []string, stdin io.Reader, out, report io.Writer) error {
	rules, err := readAuditRules(paths, stdin)
	if err != nil {
		return err
	}
	if len(rules) == 0 {
		return fmt.Errorf("no rules in %s", strings.Join(paths, ", "))
	}
	count := map[string]int{}
	var reads, writes, named []string
	var list []*auditFilter
	seen := map[string]*auditFilter{}
	fileRead, limited := false, ""
	for _, r := range rules {
		r.check()
	}
	inOrder(rules)
	for _, r := range rules {
		count[r.state()]++
		if !r.never {
			reads, writes, named = append(reads, r.reads...), append(writes, r.writes...), append(named, r.named...)
		}
		if slices.Contains(r.events, "FileRead") && !r.never {
			if l := r.when["LoginUid"]; !fileRead {
				fileRead, limited = true, l
			} else if l != limited {
				limited = ""
			}
		}
		for _, f := range r.filters() {
			if g := seen[f.id()]; g != nil && (g.column != "" || len(f.values) == 0) {
				for _, v := range f.values {
					if !slices.Contains(g.values, v) {
						g.values = append(g.values, v)
					}
				}
				continue
			}
			f.values = slices.Clone(f.values)
			seen[f.id()] = f
			list = append(list, f)
		}
	}
	order := []string{"covered", "partly", "not covered", "not understood", "not carried over", "nothing to do"}
	sum := make([]string, 0, len(order))
	for _, k := range order {
		if count[k] > 0 {
			sum = append(sum, fmt.Sprintf("%d %s", count[k], k))
		}
	}
	summary := fmt.Sprintf("%d rules of auditd: %s", len(rules), strings.Join(sum, ", "))

	var b bytes.Buffer
	p := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	p("// Settings of the Yelloweye sensor, made from the rules of auditd by yelloweyed --from-audit.\n")
	p("// %s.\n//\n", summary)
	p("// Look through the list below, then: yelloweyed --config THIS_FILE --check-config, and put it at\n")
	p("// /etc/yelloweye/yelloweyed.json. The rules of auditd are not touched by any of this.\n")
	for _, k := range order {
		if count[k] == 0 {
			continue
		}
		p("//\n// ---- %s: %d\n", k, count[k])
		for _, r := range rules {
			if r.state() != k {
				continue
			}
			p("// %s  %s\n", r.where, strings.Trim(quoted(r.text), `"`))
			if r.setting != "" || r.strange != "" {
				p("//     %s\n", strings.Trim(quoted(r.setting+r.strange), `"`))
				continue
			}
			if len(r.events) > 0 {
				p("//     %s\n", strings.Join(r.events, ", "))
			}
			if len(r.less) > 0 {
				p("//     missing: %s\n", strings.Join(r.less, "; "))
			}
			if len(r.left) > 0 {
				what := "the tag goes to more events than the rule was about"
				if r.never {
					what = "without it the rule would leave out more than auditd did"
				}
				p("//     no counterpart: %s (%s)\n", strings.Join(r.left, ", "), what)
			}
			if len(r.stays) > 0 {
				p("//     still reported: %s\n", strings.Join(r.stays, "; "))
			}
			for _, k := range r.keys {
				if t := tag(k); t != k && !r.never {
					p("//     the tag for the key %s is %s\n", quoted(k), t)
				}
			}
		}
	}
	p("{\n  \"profile\": \"verbose\",\n")
	if fileRead {
		p("\n  // Every file every process opens for reading, because rules ask for it. It is most of the volume.\n  \"events\": { \"FileRead\": true },\n")
	}
	slices.Sort(named)
	named = slices.DeleteFunc(slices.Compact(named), func(n string) bool { return slices.Contains(defaultSyscalls, n) })
	p("\n  \"syscalls\": %s,\n", quoteList(append([]string{"default"}, named...)))
	possible := func(list []string, base, dir uint32) []string {
		slices.Sort(list)
		return append([]string{"default"}, slices.DeleteFunc(slices.Compact(list), func(p string) bool {
			_, _, err := watchKey(p, base, dir)
			return err != nil
		})...)
	}
	p("  \"watch\": { \"read\": %s", quoteList(possible(reads, YE_W_READ_BASE, YE_W_READ_DIR)))
	if len(writes) > 0 {
		p(", \"write\": %s", quoteList(possible(writes, YE_W_WRITE_BASE, 0)))
	}
	p(" },\n")
	p("\n  \"filters\": [")
	n := 0
	entry := func(name string, f *auditFilter) {
		if n++; n > 1 {
			p(",")
		}
		p("\n    { \"name\": %s, \"action\": %s", quoted(name), quoted(f.action))
		if f.tag != "" {
			p(", \"tag\": %s", quoted(f.tag))
		}
		if len(f.events) > 0 {
			p(",\n      \"events\": %s", quoteList(f.events))
		}
		for _, x := range []struct {
			what string
			m    map[string]string
		}{{"when", f.when}, {"unless", f.unless}} {
			var parts []string
			for k, v := range x.m {
				parts = append(parts, quoted(k)+": "+quoted(v))
			}
			sort.Strings(parts)
			if x.what == "when" && len(f.ops) > 0 {
				parts = append(parts, `"AdditionalFields.Operation": `+quoteList(f.ops))
			}
			if x.what == "when" && f.column != "" {
				parts = append(parts, quoted(f.column)+": "+quoteList(f.values))
			}
			if len(parts) > 0 {
				p(",\n      %q: { %s }", x.what, strings.Join(parts, ", "))
			}
		}
		p(" }")
	}
	for _, f := range list {
		name := "audit rule that says never"
		if f.tag != "" {
			name = "audit key " + f.tag
		}
		entry(fmt.Sprintf("%s (%d)", name, n+1), f)
	}
	if fileRead && limited != "" {
		entry("files read by processes the audit rules leave out", &auditFilter{action: "drop", events: []string{"FileRead"}, unless: map[string]string{"LoginUid": limited}})
	}
	if n > 0 {
		p("\n  ")
	}
	p("]\n}\n")

	// What was written has to be read back without a complaint, or it is no help.
	var c fileConfig
	if err := parseConfig(b.Bytes(), &c); err != nil {
		return fmt.Errorf("the configuration made from the rules is not one (%v): please report this", err)
	}
	if _, err := c.build(); err != nil {
		return fmt.Errorf("the configuration made from the rules is not accepted (%v): please report this", err)
	}
	if _, err := out.Write(b.Bytes()); err != nil {
		return err
	}
	fmt.Fprintf(report, "yelloweyed: %s\n", summary)
	return nil
}

// quoted is a string as JSON has it.
func quoted(s string) string { return string(appendJSONString(nil, s, true)) }

func quoteList(v []string) string {
	q := make([]string, len(v))
	for i, s := range v {
		q[i] = quoted(s)
	}
	return "[" + strings.Join(q, ", ") + "]"
}
