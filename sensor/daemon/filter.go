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
	"math"
	"net"
	"sort"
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
	"AccessTime", "AccessTimeSeconds", "Acl", "ActorCapabilities", "ActorEffectiveGid", "ActorEffectiveUid", "ActorFilesystemGid", "ActorFilesystemUid",
	"ActorGid", "ActorNameUnverified", "ActorSavedGid", "ActorSavedUid", "ActorUid", "AppendOnly", "Arg0", "Arg1", "Arg2", "Arg3", "Arg4", "Arg5", "ArgCount",
	"ArgvBytes", "ArgvEmpty", "ArgvTruncated", "ArgvUnavailable", "Attempts", "Attribute", "BpfCommand", "BpfCommandNumber", "Capabilities", "Capability",
	"CapabilityNumber", "ClaimedExe", "Clock", "Command", "Compat32", "CoreDumped", "DestinationPort", "Device", "Effective", "EffectiveGid", "EffectiveUid",
	"Entries", "Errno", "Error", "Exchanged", "ExitCode", "Failed", "FailureReason", "Family", "FamilyId", "FileDevice", "FileInode", "FileOwnerGid",
	"FileOwnerUid", "FileSystemType", "FileType", "FilesystemGid", "FilesystemUid", "Flags", "FromBoundPort", "Gid", "GroupId", "GroupName", "HardLinkOf",
	"ImageUnavailable", "Immutable", "Info", "Inheritable", "InodeFlags", "Interface", "KernelControl", "Lazy", "LinkCount", "MalformedName",
	"ModificationTime", "ModificationTimeSeconds", "ModuleName", "MountApi", "MountFlags", "MountSource", "NameTruncated", "NameUnreadable", "Namespaces", "New", "NewDomainName",
	"NewHostname", "NewOwnerGid", "NewOwnerName", "NewOwnerUid", "NewRoot", "NewSize", "NonUtf8", "ObjectMismatch", "ObjectName", "Old", "OldValue",
	"OpenFlags", "Operation", "OtherMountNamespace", "OtherNonUtf8", "OtherPathUnresolved", "PamModules", "PathSource", "PathTruncated", "PathUnreadable",
	"PathUnresolved", "PeerProfile", "Permissions", "Permissive", "Permitted", "PreviousFileName", "PreviousProcessUniqueId", "Profile", "ProfileNamespace",
	"ProgId", "ProgName", "ProgType", "ProgTypeId", "QueryType", "RemoteDeviceName", "Request", "RequestNumber", "RequestedAccess", "RequestedEffectiveGid",
	"RequestedEffectiveUid", "RequestedGid", "RequestedMode", "RequestedSavedGid", "RequestedSavedUid", "RequestedUid", "Result", "RuleKey", "RulePath",
	"SavedGid", "SavedUid", "ScriptPath", "ServiceName", "Setting", "Signal", "SignalName", "SocketProtocol", "SocketType", "Source", "SourceContext",
	"SourcePort", "StepMilliseconds", "SymlinkTarget", "SyscallFiltered", "SystemCall", "SystemCallNumber", "Table", "TargetClass", "TargetContext",
	"TargetFileName", "TargetFolderPath", "TargetPid", "TargetPidArgument", "TargetProcessUniqueId", "TargetProfile", "TargetScope", "TargetTid",
	"TargetUnresolved", "Terminal", "ThreadId", "TracerFileName", "TracerPid", "Truncated", "Type", "Unnamed", "UserNamespace", "Value", "ValueSize",
	"ValueTruncated", "ViaIoUring", "WatchedNameOnly",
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
// because they are compared without looking for a match. A column that holds a number can also be
// compared with >=, >, <= and <.
type pattern struct {
	form byte // '=' equal, '^' starts with, '$' ends with, '~' contains, '*' the general form, 'n' a network, '>' at least num, '<' at most num
	text string
	net  *net.IPNet
	num  int64
}

// numberColumns are the columns with a number in them, as far as more and less mean something there.
var numberColumns = map[string]bool{"FileSize": true, "ProcessId": true, "AccountUid": true, "LoginUid": true, "LoginSessionId": true, "InitiatingProcessId": true,
	"InitiatingProcessParentId": true, "RemotePort": true, "LocalPort": true}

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
	if (s[0] == '<' || s[0] == '>') && (numberColumns[column] || strings.HasPrefix(column, "AdditionalFields.")) {
		rest, same := strings.CutPrefix(s[1:], "=")
		n, err := strconv.ParseInt(strings.TrimSpace(rest), 10, 64)
		if err != nil || n == math.MaxInt64 || n == math.MinInt64 {
			return pattern{}, fmt.Errorf("%q is not a comparison with a number (like >=1000)", s)
		}
		if !same && s[0] == '>' {
			n++
		} else if !same {
			n--
		}
		return pattern{form: s[0], num: n}, nil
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
	case '<', '>':
		n, err := strconv.ParseInt(s, 10, 64)
		return err == nil && (n == p.num || (n > p.num) == (p.form == '>'))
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
	base   string // the column of the two, and
	member string // the member, "" for a column
	pats   []pattern
}

func newCond(column string, values []string) (cond, error) {
	base, member, dotted := strings.Cut(column, ".")
	c := cond{column: column, base: base, member: member}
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
	v, ok := columnOf(e, c.base, c.member)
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
	base, member, _ := strings.Cut(column, ".")
	return columnOf(e, base, member)
}

func columnOf(e *Event, base, member string) (string, bool) {
	for i := range e.f {
		f := &e.f[i]
		if f.k != base {
			continue
		}
		if member != "" {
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

// members calls f for every member of a JSON object this program has made: its name, and all of it.
func members(text string, f func(name, whole string)) {
	str := func(i int) int { // text[i] is a quote: the place behind the one that ends the string
		for i++; i < len(text) && text[i] != '"'; i++ {
			if text[i] == '\\' {
				i++
			}
		}
		return i + 1
	}
	for i := 1; i < len(text) && text[i] == '"'; {
		k := str(i)
		j, depth := k+1, 0
		for ; j < len(text); j++ {
			switch c := text[j]; {
			case c == '"':
				j = str(j) - 1
				continue
			case c == '{' || c == '[':
				depth++
				continue
			case c == '}' && depth == 0, c == ',' && depth == 0:
			case c == '}' || c == ']':
				depth--
				continue
			default:
				continue
			}
			break
		}
		if k > len(text) || j > len(text) {
			return
		}
		f(text[i+1:k-1], text[i:j])
		i = j + 1
	}
}

// without is the object with some of its members left out, "" when none is left.
func without(text string, less map[string]bool) string {
	b := make([]byte, 0, len(text))
	members(text, func(name, whole string) {
		if less[name] {
			return
		}
		if len(b) == 0 {
			b = append(b, '{')
		} else {
			b = append(b, ',')
		}
		b = append(b, whole...)
	})
	if len(b) == 0 {
		return ""
	}
	return string(append(b, '}'))
}

// rule is one entry of the filter list. The rules are tried in order and the first one that
// fits decides: "keep" writes the event, "drop" does not. Without a match the event is written.
// "tag" decides nothing: every rule of that kind that fits puts its label into AdditionalFields.Tags
// of an event that is written.
type rule struct {
	name    string
	keep    bool
	tag     string          // the label, "" for a rule that decides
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
// condition on AdditionalFields.UserNamespace and so says that it was thought of. The same goes for the
// other names that need not be what they look like (Event.ns).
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
	by    [][]*rule // the rules that drop or keep, by the number of the event type
	tags  [][]*rule // the ones that tag
}

func newFilters(rules []*rule) *filters {
	f := &filters{rules: rules, by: make([][]*rule, len(actionWritten)), tags: make([][]*rule, len(actionWritten))}
	for _, r := range rules {
		for _, c := range r.when {
			r.bypath = r.bypath || (!r.keep && r.tag == "" && nameColumns[c.column])
		}
		for _, c := range append(append([]cond{}, r.when...), r.unless...) {
			if c.column == "AdditionalFields.UserNamespace" {
				r.bypath = false
				break
			}
		}
	}
	for i := actFirst; i < len(actionWritten); i++ {
		for _, r := range rules {
			switch {
			case r.actions != nil && !r.actions[actionWritten[i]]:
			case r.tag != "":
				f.tags[i] = append(f.tags[i], r)
			default:
				f.by[i] = append(f.by[i], r)
			}
		}
	}
	return f
}

// tag puts the labels of the rules that mark events into one that will be written.
func (f *filters) tag(e *Event) {
	if f == nil || len(f.tags[e.act]) == 0 {
		return
	}
	names := ""
	for _, r := range f.tags[e.act] {
		if r.match(e) {
			r.hits++
			if names == "" {
				names = r.tag
			} else if !strings.Contains(","+names+",", ","+r.tag+",") {
				names += "," + r.tag
			}
		}
	}
	if names == "" {
		return
	}
	if g := e.find("AdditionalFields"); g != nil {
		g.s = addMember(g.s, "Tags", names)
	} else {
		e.S("AdditionalFields", addMember("", "Tags", names))
	}
}

// drop decides about one event.
func (f *filters) drop(e *Event) bool {
	if f == nil {
		return false
	}
	for _, r := range f.by[e.act] {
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
			if !r.keep && r.tag == "" {
				n += r.hits
			}
		}
	}
	return n
}

// json is the count of every rule that has dropped something, or with tags marked something, for the
// heartbeat.
func (f *filters) json(tags bool) string {
	if f == nil {
		return ""
	}
	var list []*rule
	for _, r := range f.rules {
		if !r.keep && (r.tag != "") == tags && r.hits > 0 {
			list = append(list, r)
		}
	}
	// A configuration made from the rules of auditd can have hundreds: the ones with the most hits, and a sum.
	var others int64
	if len(list) > maxRuleCounts {
		sort.SliceStable(list, func(i, j int) bool { return list[i].hits > list[j].hits })
		for _, r := range list[maxRuleCounts:] {
			others += r.hits
		}
		list = list[:maxRuleCounts]
	}
	var a af
	for _, r := range list {
		name := jsonName(r.name)
		if len(name) > 80 {
			name = name[:80]
		}
		a.I(name, r.hits)
	}
	if others > 0 {
		a.I("(all others)", others)
	}
	return a.String()
}

// maxRuleCounts is how many rules a heartbeat gives the hits of.
const maxRuleCounts = 64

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
	ev     Event // a copy of the first one
	report int64 // its ReportId
	until  int64 // since boot: a clock that is set must not keep a window open for hours
	last   time.Time
	n      int64
}

type repeats struct {
	window []time.Duration            // by the number of the event type
	seen   map[[2]uint64]*repeatEntry // by two hashes of what makes an event the same, with keys nobody outside knows
	queue  [][]*repeatEntry           // by event type, in the order the windows end
	bytes  int                        // held by the entries
	buf    []byte
	seed   [2]maphash.Seed
	total  int64
}

func newRepeats(w map[string]time.Duration) *repeats {
	r := &repeats{window: make([]time.Duration, len(actionWritten)), seen: map[[2]uint64]*repeatEntry{}, queue: make([][]*repeatEntry, len(actionWritten)),
		seed: [2]maphash.Seed{maphash.MakeSeed(), maphash.MakeSeed()}}
	some := false
	for k, v := range w {
		if i, ok := actionIndex[k]; ok && v > 0 {
			r.window[i], some = v, true
		}
	}
	if !some {
		return nil
	}
	return r
}

// check reports whether the event is a repeat, and counts it if so. If not, and its type has a
// window, the event is remembered; the caller stores its number once it has one. t is the time of the
// event, boot the same in nanoseconds since the start of the kernel.
func (r *repeats) check(e *Event, t time.Time, boot int64) (repeat bool, entry *repeatEntry) {
	if r == nil {
		return false, nil
	}
	w := r.window[e.act]
	if w == 0 {
		return false, nil
	}
	action := actionWritten[e.act]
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
	if action == "ProcessCreated" { // its other fields differ from one start to the next, but not in this
		eff, _ := columnOf(e, "AdditionalFields", "EffectiveUid")
		b = append(append(b, 0), eff...)
		if e.ns {
			b = append(b, 1)
		}
	}
	r.buf = b
	key := [2]uint64{maphash.Bytes(r.seed[0], b), maphash.Bytes(r.seed[1], b)}
	if x := r.seen[key]; x != nil && boot < x.until {
		x.n++
		x.last = t
		r.total++
		return true, nil
	}
	if len(r.seen) >= maxRepeats || r.bytes+size > maxRepeatBytes {
		return false, nil // full: write rather than forget what is being counted
	}
	r.bytes += size
	x := &repeatEntry{key: key, size: size, until: boot + int64(w), last: t}
	x.ev.f = append(x.ev.f, e.f...)
	x.ev.rid, x.ev.act = e.rid, e.act
	r.seen[x.key] = x
	r.queue[e.act] = append(r.queue[e.act], x)
	return false, x
}

// expired calls out for every entry whose window has ended (all of them with all set) and that
// counted something, and forgets the entries.
func (r *repeats) expired(boot int64, all bool, out func(x *repeatEntry)) {
	if r == nil {
		return
	}
	for act, q := range r.queue {
		i := 0
		for ; i < len(q) && (all || boot >= q[i].until); i++ {
			if r.seen[q[i].key] == q[i] {
				delete(r.seen, q[i].key)
			}
			r.bytes -= q[i].size
			if q[i].n > 0 {
				out(q[i])
			}
			q[i] = nil
		}
		r.queue[act] = q[i:]
	}
}
