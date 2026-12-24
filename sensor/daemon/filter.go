// filter.go: which events are written, decided by rules on their columns, and repeats counted
// instead of written.
//
// The order of an event's way out (emit in sensor.go): is its type switched on, does a rule drop
// it, is it a repeat. Only then does it get a number (ReportId), so nothing that was left out on
// purpose looks like a loss in the numbering. How many each rule dropped is in every heartbeat:
// a rule that swallows more than was meant shows there.
package main

import (
	"fmt"
	"hash/maphash"
	"net"
	"strconv"
	"strings"
	"time"
)

// columnNames are the columns an event can have, in the order of sentinel/table.json, without
// the two the agent fills in. build_test.go holds the two lists together.
var columnNames = []string{"TimeGenerated", "DeviceName", "DeviceId", "SensorBootId", "SensorVersion", "ActionType", "ReportId",
	"FileName", "FolderPath", "SHA256", "FileSize", "FileMode", "PreviousFileName", "PreviousFolderPath",
	"ProcessId", "ProcessCommandLine", "ProcessCreationTime", "ProcessUniqueId", "ProcessComm", "ExecPath", "ProcessCurrentDirectory", "ProcessTty",
	"IsMemfdExec", "IsLoaderExec", "AccountName", "AccountUid", "LoginUid", "LoginSessionId", "LogonType", "ContainerId", "UnitName",
	"InitiatingProcessFileName", "InitiatingProcessFolderPath", "InitiatingProcessSHA256", "InitiatingProcessId", "InitiatingProcessCommandLine",
	"InitiatingProcessCreationTime", "InitiatingProcessUniqueId", "InitiatingProcessAccountName", "InitiatingProcessParentId",
	"InitiatingProcessParentFileName", "RemoteIP", "RemotePort", "RemoteUrl", "LocalIP", "LocalPort", "Protocol", "AdditionalFields"}

var knownColumn = func() map[string]bool {
	m := make(map[string]bool, len(columnNames))
	for _, c := range columnNames {
		m[c] = true
	}
	return m
}()

// memberNames are the members AdditionalFields can have in an event that can be filtered, sorted.
// A rule about one that does not exist would never match, which looks like a rule that works.
// build_test.go compares the list with the source.
var memberNames = []string{
	"ArgCount", "ArgvBytes", "ArgvEmpty", "ArgvTruncated", "ArgvUnavailable", "Attempts", "ClaimedExe", "Clock", "Command", "Compat32", "CoreDumped",
	"Effective", "EffectiveUid", "Entries", "Errno", "Error", "ExitCode", "Failed", "FailureReason", "Family", "FamilyId", "FileOwnerUid",
	"FileSystemType", "Flags", "FromBoundPort", "GroupId", "GroupName", "HardLinkOf", "ImageUnavailable", "Inheritable", "KernelControl", "Lazy", "LinkCount",
	"MalformedName", "ModuleName", "MountApi", "MountFlags", "MountSource", "NameTruncated", "Namespaces", "New", "NewHostname", "NewOwnerGid",
	"NewOwnerName", "NewOwnerUid", "NewRoot", "NonUtf8", "ObjectMismatch", "Old", "Operation", "PamModules", "PathSource", "PathTruncated",
	"PathUnreadable", "PathUnresolved", "Permitted", "PreviousFileName", "PreviousProcessUniqueId", "ProgId", "ProgName", "ProgType", "ProgTypeId",
	"QueryType", "RemoteDeviceName", "Request", "ScriptPath", "Signal", "SocketProtocol", "Source", "SymlinkTarget", "SyscallFiltered",
	"TargetFileName", "TargetPid", "TargetPidArgument", "TargetProcessUniqueId", "TargetTid", "TargetUnresolved", "Terminal", "TracerFileName",
	"TracerPid", "Truncated", "Type", "Unnamed", "UserNamespace", "WatchedNameOnly",
}

var knownMember = func() map[string]bool {
	m := make(map[string]bool, len(memberNames))
	for _, n := range memberNames {
		m[n] = true
	}
	return m
}()

// ---- patterns ---------------------------------------------------------------------------

// pattern is one value to compare a column with. A star stands for any run of characters, a
// slash included, and a question mark for one character. Everything else is literal, and upper
// and lower case are different, as they are in file names. The common forms are kept apart
// because they are compared without looking for a match.
type pattern struct {
	form byte // '=' equal, '^' starts with, '$' ends with, '~' contains, '*' the general form, 'n' a network
	text string
	net  *net.IPNet
}

func newPattern(column, s string) (pattern, error) {
	if s == "" {
		return pattern{}, fmt.Errorf("an empty pattern")
	}
	if strings.HasSuffix(column, "IP") && strings.Contains(s, "/") {
		ip, n, err := net.ParseCIDR(s)
		if err != nil {
			return pattern{}, fmt.Errorf("%q is not a network (like 10.0.0.0/8)", s)
		}
		if !ip.Equal(n.IP) {
			return pattern{}, fmt.Errorf("%q names one address in a network: write %s for the network, or the address alone", s, n)
		}
		return pattern{form: 'n', net: n}, nil
	}
	inner := strings.Trim(s, "*")
	if strings.ContainsAny(inner, "*?") {
		return pattern{form: '*', text: s}, nil
	}
	front, back := strings.HasPrefix(s, "*"), strings.HasSuffix(s, "*")
	switch {
	case inner == "":
		return pattern{form: '~', text: ""}, nil // only stars: anything
	case front && back:
		return pattern{form: '~', text: inner}, nil
	case front:
		return pattern{form: '$', text: inner}, nil
	case back:
		return pattern{form: '^', text: inner}, nil
	}
	return pattern{form: '=', text: s}, nil
}

func (p *pattern) match(s string) bool {
	switch p.form {
	case '=':
		return s == p.text
	case '^':
		return strings.HasPrefix(s, p.text)
	case '$':
		return strings.HasSuffix(s, p.text)
	case '~':
		return strings.Contains(s, p.text)
	case 'n':
		ip := net.ParseIP(s)
		return ip != nil && p.net.Contains(ip)
	}
	return globMatch(p.text, s)
}

// globMatch compares s with a pattern of stars and question marks. It remembers only the last
// star, so the work is at most the product of the two lengths, whatever the pattern: a command
// line somebody chose cannot make a rule expensive the way a regular expression can be.
func globMatch(pat, s string) bool {
	p, i, star, back := 0, 0, -1, 0
	for i < len(s) {
		switch {
		case p < len(pat) && pat[p] == '*':
			star, back = p, i
			p++
		case p < len(pat) && (pat[p] == '?' || pat[p] == s[i]):
			p++
			i++
		case star >= 0:
			back++
			p, i = star+1, back
		default:
			return false
		}
	}
	for p < len(pat) && pat[p] == '*' {
		p++
	}
	return p == len(pat)
}

// ---- rules ------------------------------------------------------------------------------

// cond is one column and the patterns of which one has to match.
type cond struct {
	column string // a column, or "AdditionalFields.Name" for a member of that column
	pats   []pattern
}

func newCond(column string, values []string) (cond, error) {
	c := cond{column: column}
	base, member, dotted := strings.Cut(column, ".")
	if !knownColumn[base] || (dotted && (base != "AdditionalFields" || member == "")) {
		return c, fmt.Errorf("unknown column %q (they are in sentinel/table.json; a member of AdditionalFields is written AdditionalFields.Name)", column)
	}
	if base == "ReportId" {
		return c, fmt.Errorf("ReportId is given out after the filters and cannot be compared")
	}
	if dotted && !knownMember[member] {
		return c, fmt.Errorf("unknown member %q of AdditionalFields (upper and lower case count)", member)
	}
	if len(values) == 0 {
		return c, fmt.Errorf("%s has no patterns", column)
	}
	for _, v := range values {
		if strings.HasSuffix(column, "FileName") && strings.Contains(v, "/") {
			return c, fmt.Errorf("%s: %q has a slash, and a file name has none (the whole path is in FolderPath)", column, v)
		}
		p, err := newPattern(column, v)
		if err != nil {
			return c, fmt.Errorf("%s: %v", column, err)
		}
		c.pats = append(c.pats, p)
	}
	return c, nil
}

// match reports whether the column is in the event and one pattern fits. A column that is not
// there matches nothing, not even a star: that makes "*" the test for "is there".
func (c *cond) match(e *Event) bool {
	v, ok := columnText(e, c.column)
	if !ok {
		return false
	}
	for i := range c.pats {
		if c.pats[i].match(v) {
			return true
		}
	}
	return false
}

// columnText returns a column as text: a number in decimal, a boolean as true or false.
func columnText(e *Event, column string) (string, bool) {
	base, member, dotted := strings.Cut(column, ".")
	for i := range e.f {
		f := &e.f[i]
		if f.k != base {
			continue
		}
		if dotted {
			return jsonMember(f.s, member)
		}
		switch f.t {
		case fInt:
			return strconv.FormatInt(f.n, 10), true
		case fBool:
			return strconv.FormatBool(f.n != 0), true
		}
		return f.s, true
	}
	return "", false
}

// jsonMember finds a member of the JSON text this program writes into AdditionalFields. A quote
// inside a string is always written with a backslash there, so the name in quotes followed by a
// colon can only be a member's name.
func jsonMember(text, name string) (string, bool) {
	i := strings.Index(text, `"`+name+`":`)
	if i < 0 {
		return "", false
	}
	v := text[i+len(name)+3:]
	if v == "" {
		return "", false
	}
	if v[0] != '"' { // a number, true, or an object: up to the next comma or closing brace
		if j := strings.IndexAny(v, ",}"); j >= 0 {
			v = v[:j]
		}
		return v, true
	}
	for j := 1; j < len(v); j++ {
		if v[j] == '\\' {
			j++
			continue
		}
		if v[j] == '"' {
			s, err := strconv.Unquote(v[:j+1])
			if err != nil { // an escape Go does not have (\/): compare the text as it is written
				s = v[1:j]
			}
			return s, true
		}
	}
	return "", false
}

// rule is one entry of the filter list. The rules are tried in order and the first one that
// fits decides: "keep" writes the event, "drop" does not. Without a match the event is written.
type rule struct {
	name    string
	keep    bool
	actions map[string]bool // nil: every event type
	when    []cond          // all of them have to match
	unless  []cond          // none of them may match
	bypath  bool            // it drops by the name or the path of a file, and does not say that a user namespace is fine
	hits    int64
}

// nameColumns hold a name or a path as the process sees it.
var nameColumns = map[string]bool{"FileName": true, "FolderPath": true, "PreviousFileName": true, "PreviousFolderPath": true, "ExecPath": true,
	"ProcessCurrentDirectory": true, "InitiatingProcessFileName": true, "InitiatingProcessFolderPath": true, "InitiatingProcessParentFileName": true}

// match reports whether the rule is about the event. In a user namespace of its own, which any
// account may make, a process can mount what it likes where it likes: its own program at
// /usr/bin/apt, for one. So a rule that drops by such a name does not apply there, unless it has a
// condition on AdditionalFields.UserNamespace and so says that it was thought of.
func (r *rule) match(e *Event) bool {
	if r.bypath && e.ns {
		return false
	}
	for i := range r.when {
		if !r.when[i].match(e) {
			return false
		}
	}
	for i := range r.unless {
		if r.unless[i].match(e) {
			return false
		}
	}
	return true
}

// filters is the list, sorted by event type once so that an event only meets the rules that can
// concern it.
type filters struct {
	rules []*rule
	by    map[string][]*rule
}

func newFilters(rules []*rule) *filters {
	f := &filters{rules: rules, by: map[string][]*rule{}}
	for _, r := range rules {
		for _, c := range r.when {
			r.bypath = r.bypath || (!r.keep && nameColumns[c.column])
		}
		for _, c := range append(append([]cond{}, r.when...), r.unless...) {
			if c.column == "AdditionalFields.UserNamespace" {
				r.bypath = false
				break
			}
		}
	}
	for i := range actionTable {
		a := actionTable[i].written()
		if _, done := f.by[a]; done {
			continue
		}
		f.by[a] = nil
		for _, r := range rules {
			if r.actions == nil || r.actions[a] {
				f.by[a] = append(f.by[a], r)
			}
		}
	}
	return f
}

// drop decides about one event.
func (f *filters) drop(action string, e *Event) bool {
	if f == nil {
		return false
	}
	for _, r := range f.by[action] {
		if r.match(e) {
			r.hits++
			return !r.keep
		}
	}
	return false
}

// dropped is the number of events the rules left out.
func (f *filters) dropped() (n int64) {
	if f != nil {
		for _, r := range f.rules {
			if !r.keep {
				n += r.hits
			}
		}
	}
	return n
}

// json is the count of every rule that has dropped something, for the heartbeat.
func (f *filters) json() string {
	if f == nil {
		return ""
	}
	var a af
	for _, r := range f.rules {
		if !r.keep && r.hits > 0 {
			a.key(jsonName(r.name))
			a.b = strconv.AppendInt(a.b, r.hits, 10)
		}
	}
	return a.String()
}

// jsonName makes a rule's name fit to be a member name in JSON (af.key writes it as it is).
func jsonName(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == '"' || r == '\\' || r > 0x7e {
			return '_'
		}
		return r
	}, s)
}

// ---- repeats ----------------------------------------------------------------------------

// A repeat is an event that is equal to one written a moment ago in everything that says what
// happened, and differs only in when and in which process: the same resolver asking for the same
// name, the same health check started every five seconds. The first one is written at once. The
// ones that follow within the window are counted, and when the window ends one more event says
// how many there were (RepeatCount) and when the last one was (its TimeGenerated).

// Columns that differ between two repeats: times, ids, and the port the kernel picked.
var volatileColumn = map[string]bool{"TimeGenerated": true, "ReportId": true, "ProcessId": true, "ProcessCreationTime": true, "ProcessUniqueId": true,
	"InitiatingProcessId": true, "InitiatingProcessCreationTime": true, "InitiatingProcessUniqueId": true, "InitiatingProcessParentId": true,
	"LoginSessionId": true, "ProcessTty": true}

// The entries held at most, and the memory they may take: each keeps a copy of its event, and
// how long a command line is is up to whoever starts the program.
const (
	maxRepeats     = 16384
	maxRepeatBytes = 32 << 20
)

type repeatEntry struct {
	key    [2]uint64
	size   int
	action string
	ev     Event // a copy of the first one
	report int64 // its ReportId
	until  time.Time
	last   time.Time
	n      int64
}

type repeats struct {
	window map[string]time.Duration   // by ActionType
	seen   map[[2]uint64]*repeatEntry // by two hashes of what makes an event the same, with keys nobody outside knows
	queue  map[string][]*repeatEntry  // by ActionType, in the order the windows end
	bytes  int                        // held by the entries
	buf    []byte
	seed   [2]maphash.Seed
	total  int64
}

func newRepeats(w map[string]time.Duration) *repeats {
	for k, v := range w {
		if v <= 0 {
			delete(w, k)
		}
	}
	if len(w) == 0 {
		return nil
	}
	return &repeats{window: w, seen: map[[2]uint64]*repeatEntry{}, queue: map[string][]*repeatEntry{}, seed: [2]maphash.Seed{maphash.MakeSeed(), maphash.MakeSeed()}}
}

// check reports whether the event is a repeat, and counts it if so. If not, and its type has a
// window, the event is remembered; the caller stores its number with note once it has one.
func (r *repeats) check(action string, e *Event, t time.Time) (repeat bool, entry *repeatEntry) {
	if r == nil {
		return false, nil
	}
	w := r.window[action]
	if w == 0 {
		return false, nil
	}
	b := append(r.buf[:0], action...)
	size := 256
	for i := range e.f {
		f := &e.f[i]
		size += 64 + len(f.s)
		if volatileColumn[f.k] && !(f.k == "LoginSessionId" && action == "SensitiveFileRead") || // who read it: another session is another reader
			(f.k == "LocalPort" && action != "ListeningConnectionCreated") || (f.k == "AdditionalFields" && action == "ProcessCreated") {
			continue
		}
		b = append(b, 0)
		b = append(b, f.k...)
		b = append(b, 1)
		if f.t == fStr {
			b = append(b, f.s...)
		} else {
			b = strconv.AppendInt(b, f.n, 10)
		}
	}
	r.buf = b
	key := [2]uint64{maphash.Bytes(r.seed[0], b), maphash.Bytes(r.seed[1], b)}
	if x := r.seen[key]; x != nil && t.Before(x.until) {
		x.n++
		x.last = t
		r.total++
		return true, nil
	}
	if len(r.seen) >= maxRepeats || r.bytes+size > maxRepeatBytes {
		return false, nil // full: write rather than forget what is being counted
	}
	r.bytes += size
	x := &repeatEntry{key: key, size: size, action: action, until: t.Add(w), last: t}
	x.ev.f = append(x.ev.f, e.f...)
	x.ev.rid = e.rid
	r.seen[x.key] = x
	r.queue[action] = append(r.queue[action], x)
	return false, x
}

// expired calls out for every entry whose window has ended (all of them with all set) and that
// counted something, and forgets the entries.
func (r *repeats) expired(now time.Time, all bool, out func(x *repeatEntry)) {
	if r == nil {
		return
	}
	for action, q := range r.queue {
		i := 0
		for ; i < len(q) && (all || !now.Before(q[i].until)); i++ {
			if r.seen[q[i].key] == q[i] {
				delete(r.seen, q[i].key)
			}
			r.bytes -= q[i].size
			if q[i].n > 0 {
				out(q[i])
			}
			q[i] = nil
		}
		r.queue[action] = q[i:]
	}
}
