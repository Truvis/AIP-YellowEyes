// config.go: the configuration file: what is logged, what is left out, and what it looks like.
//
// The file is JSON with comments (// and /* */) and commas behind the last element. It is read
// once, at start; "systemctl restart yelloweyed" applies a change, and --check-config says before
// that whether it will work. Everything in it has a default, and without a file the sensor runs
// with the defaults.
//
// It is read strictly. A name that is not known, a name given twice, a pattern that cannot match:
// each stops the start with a message that names it (exit code 64, which the unit does not
// retry). A misspelt "drop" that is quietly ignored costs money; a misspelt watch list that is
// quietly ignored costs the event one needed.
//
// The file decides what is NOT seen, so whoever can write it can blind the sensor. It has to be a
// regular file that belongs to root or to the user running the sensor and that nobody else can
// write, and its SHA-256 is in every heartbeat (Config), so a change shows in the SIEM.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const maxConfig = 1 << 20

// fileConfig is the file as it is written. sensor/yelloweyed.json is a commented example with
// every entry.
type fileConfig struct {
	Profile  string          `json:"profile"`
	Detail   string          `json:"detail"`
	Modules  []string        `json:"modules"`
	Events   map[string]bool `json:"events"`
	Syscalls []string        `json:"syscalls"`
	Filters  []struct {
		Name   string               `json:"name"`
		Action string               `json:"action"`
		Tag    string               `json:"tag"`
		Events oneOrMany            `json:"events"`
		When   map[string]oneOrMany `json:"when"`
		Unless map[string]oneOrMany `json:"unless"`
	} `json:"filters"`
	ProfileFilters *bool             `json:"profile_filters"`
	Repeats        map[string]string `json:"repeats"`
	Watch          struct {
		Read    []string `json:"read"`
		Write   []string `json:"write"`
		Sockets []string `json:"sockets"`
	} `json:"watch"`
	Output  map[string]*shapeConf `json:"output"`
	Options map[string]any        `json:"options"`
}

// oneOrMany is a list of texts, or a single one without the brackets. Numbers and true or false
// are taken as their text, because columns are compared as text.
type oneOrMany []string

func (o *oneOrMany) UnmarshalJSON(b []byte) error {
	var v any
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&v); err != nil {
		return err
	}
	list, ok := v.([]any)
	if !ok {
		list = []any{v}
	}
	for _, x := range list {
		switch t := x.(type) {
		case string:
			*o = append(*o, t)
		case json.Number:
			*o = append(*o, t.String())
		case bool:
			*o = append(*o, strconv.FormatBool(t))
		default:
			return fmt.Errorf("a pattern has to be text, a number, true or false")
		}
	}
	return nil
}

// settings is what the rest of the daemon works with.
type settings struct {
	source  string   // "builtin" or the SHA-256 of the file, shortened
	warn    []string // what is allowed and probably not meant
	modules string   // "" when the file does not say
	sw      *switches
	filt    *filters
	reps    map[string]time.Duration
	watch   *watchList
	calls   *syscallList
	raw     bool // events with all their details
	shapes  map[string]*shape
	options map[string]string // command-line options the file sets
}

// The outputs a shape can be given for. "all" is for every output without an entry of its own.
var outputNames = []string{"all", "files", "syslog", "stdout"}

// Options that make no sense in a file: they say what to do and not how, or they are for tests.
var notInFile = map[string]bool{"config": true, "check-config": true, "from-audit": true, "doctor": true, "no-live": true, "json": true, "version": true, "selftest-redact": true, "is-alive": true,
	"frames": true, "record": true, "kern": true, "kern-args": true, "modules": true, "help": true, "h": true}

// shipperRule leaves out what the shipper of this kit writes down for itself: how far it has got, in a file
// of its own directory, about once a second. With every profile, or the reports about sending events
// would be most of what is sent. The program is one that only root can put there, and the place has to be
// right as well.
func shipperRule() *rule {
	return &rule{name: "profile: the shipper's own records",
		actions: map[string]bool{"FileCreated": true, "FileModified": true, "FileDeleted": true, "FileRenamed": true, "FileModeChanged": true, "FileTimesChanged": true},
		when: []cond{mustCond("FolderPath", "/var/lib/yelloweye-ship/*"), mustCond("InitiatingProcessFolderPath", "/usr/local/libexec/yelloweye-ship/*"),
			mustCond("UnitName", "yelloweye-ship@*")}}
}

// profileRules are the filters that belong to a profile. They come after the rules of the file, so
// a "keep" there wins, and "profile_filters": false switches them off.
//
// FileModified is the reason they exist. What a detection wants of it is a change to
// configuration, programs, scripts, keys and web roots. The bulk of it is programs appending to
// their logs and caches.
func profileRules(profile string) []*rule {
	if profile == "verbose" {
		return []*rule{shipperRule()}
	}
	mk := func(name, event, column string, values ...string) *rule {
		return &rule{name: "profile: " + name, actions: map[string]bool{event: true}, when: []cond{mustCond(column, values...)}}
	}
	quiet := mk("FileModified in logs, caches, state and temporary directories", "FileModified", "FolderPath",
		"/var/log/*", "/var/cache/*", "/var/lib/*", "/var/spool/postfix/*", "/var/spool/exim*", "/var/spool/rsyslog/*", "/run/*", "/tmp/*", "/var/tmp/*", "/dev/*", "*/.cache/*", "*/.local/share/*", "*.log", "*.lock", "*.pid", "*.swp")
	// What lies in those places and still decides which programs run, or under whose name. A switch
	// of the kernel is always written, and so is a file with a second name: the name it was opened
	// under says nothing about what it is.
	quiet.unless = []cond{
		mustCond("AdditionalFields.KernelControl", "*"),
		mustCond("AdditionalFields.LinkCount", "*"),
		mustCond("FolderPath", "/var/log/yelloweye/*"),
		mustCond("FolderPath",
			"/etc/*", "/usr/*", "/boot/*", "/run/systemd/*.service", "/run/systemd/*.timer", "/run/systemd/*.socket", "/run/systemd/*.path", "/run/systemd/*.conf",
			"/run/udev/rules.d/*", "/run/modprobe.d/*", "/run/sysctl.d/*", "/run/tmpfiles.d/*", "/run/polkit-1/rules.d/*",
			"*/.local/share/systemd/*", "*/.local/share/applications/*", "*/.local/share/dbus-1/*", "*/autostart/*",
			"/var/lib/rancher/*/server/manifests/*", "/var/lib/dpkg/info/*", "/var/lib/cloud/scripts/*", "/var/lib/cloud/*/scripts/*",
			"*/.ssh/*", "*/authorized_keys", "*/.bashrc", "*/.bash_profile", "*/.bash_login", "*/.bash_logout", "*/.profile", "*/.zshrc", "*/.zshenv", "*/.zprofile", "*/.zlogin"),
	}
	// A log that was emptied, or cut to a length. Programs only append to theirs.
	cut := mk("FileModified of a log that was emptied", "FileModified", "FolderPath", "/var/log/*", "*.log")
	cut.keep, cut.when = true, append(cut.when, mustCond("AdditionalFields.Truncated", "true"))
	return []*rule{
		shipperRule(), cut, quiet,
		mk("scheduled jobs and service sessions", "LogonSuccess", "LogonType", "Batch", "Service"),
		mk("sshd's own chroot", "RootDirectoryChanged", "FolderPath", "/run/sshd", "/var/empty/sshd", "/usr/share/empty.sshd", "/var/lib/empty", "/run/sshd/*"),
	}
}

// mustCond is newCond for the rules of this file.
func mustCond(column string, values ...string) cond {
	c, err := newCond(column, values)
	if err != nil {
		panic(err) // a mistake in this file; the tests run it
	}
	return c
}

// The repeats that are counted by default: programs that ask for the same name or read the same
// file all day.
var defaultRepeats = map[string]string{"DnsQuery": "10m", "SensitiveFileRead": "10m"}

// loadSettings reads the file, or takes the defaults when path is empty.
func loadSettings(path string) (*settings, error) {
	var c fileConfig
	source := "builtin"
	if path != "" {
		b, err := readConfig(path)
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(b)
		source = hex.EncodeToString(sum[:])[:16]
		if err := parseConfig(b, &c); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
	}
	st, err := c.build()
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	st.source = source
	return st, nil
}

// readConfig opens the file and makes sure that nobody but root and this user could have written
// it. The checks are made on the open file, not on the name.
func readConfig(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%s is a symbolic link: give the file itself", path)
		}
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	dir, err := os.Stat(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	for _, x := range []struct {
		name string
		st   os.FileInfo
	}{{path, st}, {filepath.Dir(path), dir}} {
		sys, ok := x.st.Sys().(*syscall.Stat_t)
		if !ok {
			return nil, fmt.Errorf("%s: cannot tell who owns it", x.name)
		}
		if sys.Uid != 0 && sys.Uid != uint32(os.Geteuid()) {
			return nil, fmt.Errorf("%s belongs to uid %d; it must belong to root or to the user running the sensor", x.name, sys.Uid)
		}
		if x.st.Mode().Perm()&0o022 != 0 && x.st.Mode()&os.ModeSticky == 0 {
			return nil, fmt.Errorf("%s is writable by group or others (mode %04o): whoever can change it can blind the sensor", x.name, x.st.Mode().Perm())
		}
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxConfig+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxConfig {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxConfig)
	}
	return b, nil
}

// parseConfig decodes the text into c.
func parseConfig(b []byte, c *fileConfig) error {
	plain, err := stripComments(b)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(plain)) == 0 {
		return nil // an empty file is a file that changes nothing
	}
	if err := noDuplicates(plain); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(plain))
	d.DisallowUnknownFields()
	if err := d.Decode(c); err != nil {
		return explain(plain, d.InputOffset(), err)
	}
	if _, err := d.Token(); err != io.EOF {
		return fmt.Errorf("line %d: there is something behind the end", lineOf(plain, d.InputOffset()))
	}
	return nil
}

// explain adds the line to an error of the JSON decoder.
func explain(b []byte, off int64, err error) error {
	var se *json.SyntaxError
	var te *json.UnmarshalTypeError
	switch {
	case errors.As(err, &se):
		off = se.Offset
	case errors.As(err, &te):
		return fmt.Errorf("line %d: %s cannot be %s", lineOf(b, te.Offset), te.Field, te.Value)
	}
	return fmt.Errorf("line %d: %s", lineOf(b, off), strings.TrimPrefix(err.Error(), "json: "))
}

func lineOf(b []byte, off int64) int {
	if off > int64(len(b)) {
		off = int64(len(b))
	}
	return 1 + bytes.Count(b[:off], []byte{'\n'})
}

// stripComments replaces comments, and commas in front of a closing bracket, with spaces. Line
// breaks stay, so the line numbers in messages are those of the file.
func stripComments(in []byte) ([]byte, error) {
	b := append([]byte(nil), in...)
	comma := -1 // a comma after which nothing but space has come
	for i := 0; i < len(b); i++ {
		switch c := b[i]; {
		case c == '"':
			comma = -1
			for i++; i < len(b) && b[i] != '"'; i++ {
				if b[i] == '\\' {
					i++
				}
			}
		case c == '/' && i+1 < len(b) && b[i+1] == '/':
			for ; i < len(b) && b[i] != '\n'; i++ {
				b[i] = ' '
			}
		case c == '/' && i+1 < len(b) && b[i+1] == '*':
			end := bytes.Index(b[i+2:], []byte("*/"))
			if end < 0 {
				return nil, fmt.Errorf("line %d: a comment that does not end", lineOf(b, int64(i)))
			}
			for end += i + 4; i < end; i++ {
				if b[i] != '\n' {
					b[i] = ' '
				}
			}
			i--
		case c == ',':
			comma = i
		case (c == '}' || c == ']') && comma >= 0:
			b[comma] = ' '
			comma = -1
		case c != ' ' && c != '\t' && c != '\n' && c != '\r':
			comma = -1
		}
	}
	return b, nil
}

// noDuplicates refuses an object with the same name twice: the decoder would silently take the
// last one. Upper and lower case count as the same, because the decoder takes "Profile" for
// "profile" as well. And it refuses null, which the decoder would take for false or for nothing.
func noDuplicates(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	type level struct {
		object, name bool // name: a name comes next
		seen         map[string]bool
	}
	var st []level
	for {
		t, err := d.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return explain(b, d.InputOffset(), err)
		}
		if delim, ok := t.(json.Delim); ok {
			switch delim {
			case '{':
				st = append(st, level{object: true, name: true, seen: map[string]bool{}})
				continue
			case '[':
				st = append(st, level{})
				continue
			}
			st = st[:len(st)-1]
		} else if t == nil {
			return fmt.Errorf("line %d: null is not a value here: leave the entry out for the default", lineOf(b, d.InputOffset()))
		} else if n := len(st); n > 0 && st[n-1].object && st[n-1].name {
			k := t.(string)
			if low := strings.ToLower(k); st[n-1].seen[low] {
				return fmt.Errorf("line %d: %q is there twice", lineOf(b, d.InputOffset()), k)
			}
			st[n-1].seen[strings.ToLower(k)] = true
			st[n-1].name = false
			continue
		}
		if n := len(st); n > 0 && st[n-1].object {
			st[n-1].name = true // a value has ended
		}
	}
}

// build checks every entry and makes the settings.
func (c *fileConfig) build() (*settings, error) {
	st := &settings{shapes: map[string]*shape{}, options: map[string]string{}, reps: map[string]time.Duration{}}
	var err error
	if c.Profile == "" {
		c.Profile = defaultProfile
	}
	if st.sw, err = newSwitches(c.Profile, c.Events); err != nil {
		return nil, fmt.Errorf("events: %w", err)
	}
	switch c.Detail {
	case "":
		st.raw = c.Profile == "verbose"
	case "full":
		st.raw = true
	case "basic":
	default:
		return nil, fmt.Errorf("detail must be full or basic, not %q", c.Detail)
	}
	calls := c.Syscalls
	if calls == nil {
		calls = []string{"default"}
	}
	if st.calls, err = newSyscallList(calls); err != nil {
		return nil, err
	}
	st.warn = append(st.warn, st.calls.warn...)
	if c.Modules != nil {
		for _, m := range c.Modules {
			if err := checkModule(m); err != nil {
				return nil, fmt.Errorf("modules: %w", err)
			}
		}
		st.modules = normModules(strings.Join(c.Modules, ","))
	}
	var rules []*rule
	names := map[string]bool{}
	for i, f := range c.Filters {
		// The heartbeat counts by name: two rules with one name would share a number, or worse.
		if n := jsonName(f.Name); names[n] || strings.HasPrefix(n, "profile: ") {
			return nil, fmt.Errorf("filters: number %d: the name %q is taken", i+1, f.Name)
		} else {
			names[n] = true
		}
		r, err := newRule(f.Name, f.Action, f.Tag, f.Events, f.When, f.Unless)
		if err != nil {
			return nil, fmt.Errorf("filters: number %d (%s): %w", i+1, f.Name, err)
		}
		rules = append(rules, r)
	}
	if c.ProfileFilters == nil || *c.ProfileFilters {
		rules = append(rules, profileRules(c.Profile)...)
	}
	if len(rules) > 0 {
		st.filt = newFilters(rules)
	}
	reps := map[string]string{}
	if c.Profile != "verbose" {
		for k, v := range defaultRepeats {
			reps[k] = v
		}
	}
	for k, v := range c.Repeats {
		reps[k] = v
	}
	for k, v := range reps {
		if err := checkWritten(k); err != nil {
			return nil, fmt.Errorf("repeats: %w", err)
		}
		d, err := time.ParseDuration(v)
		if v == "0" || v == "off" {
			d, err = 0, nil
		}
		if err != nil || d < 0 || d > 24*time.Hour || (d > 0 && d < time.Second) {
			return nil, fmt.Errorf("repeats: %s: %q is not a time between 1s and 24h (or \"off\")", k, v)
		}
		st.reps[k] = d
	}
	lists := [3][]string{c.Watch.Read, c.Watch.Write, c.Watch.Sockets}
	for i := range lists {
		if lists[i] == nil {
			lists[i] = []string{"default"}
		}
	}
	if st.watch, err = newWatchList(lists[0], lists[1], lists[2]); err != nil {
		return nil, err
	}
	st.warn = append(st.warn, st.watch.warn...)
	outs := make([]string, 0, len(c.Output))
	for k := range c.Output {
		outs = append(outs, k)
	}
	sort.Strings(outs)
	for _, k := range outs {
		if !strings.Contains(","+strings.Join(outputNames, ",")+",", ","+k+",") {
			return nil, fmt.Errorf("output: unknown output %q (%s)", k, strings.Join(outputNames, ", "))
		}
		sh, err := c.Output[k].build()
		if err != nil {
			return nil, fmt.Errorf("output.%s: %w", k, err)
		}
		st.shapes[k] = sh
	}
	for k, v := range c.Options {
		if flag.Lookup(k) == nil || notInFile[k] {
			return nil, fmt.Errorf("options: %q is not an option that can be set here (yelloweyed --help lists the options; modules has an entry of its own)", k)
		}
		switch t := v.(type) {
		case string:
			st.options[k] = t
		case bool:
			st.options[k] = strconv.FormatBool(t)
		case float64:
			st.options[k] = strconv.FormatFloat(t, 'f', -1, 64)
		default:
			return nil, fmt.Errorf("options: %s has to be text, a number, true or false", k)
		}
	}
	return st, nil
}

func newRule(name, action, tag string, events []string, when, unless map[string]oneOrMany) (*rule, error) {
	r := &rule{name: name}
	if name == "" {
		return nil, fmt.Errorf("a filter needs a name: the heartbeat counts by it")
	}
	switch action {
	case "drop":
	case "keep":
		r.keep = true
	case "tag":
		if r.tag = tag; tag == "" {
			r.tag = name
		}
		if !plainName(r.tag) {
			return nil, fmt.Errorf("a tag has letters, digits, _ . @ and -, unlike %q (without \"tag\" it is the name of the rule)", r.tag)
		}
	default:
		return nil, fmt.Errorf("action has to be drop, keep or tag, not %q", action)
	}
	if tag != "" && action != "tag" {
		return nil, fmt.Errorf("a tag goes with the action tag, not with %s", action)
	}
	if len(events) > 0 {
		r.actions = map[string]bool{}
		for _, n := range events {
			if err := checkWritten(n); err != nil {
				return nil, err
			}
			r.actions[n] = true
		}
	}
	for _, x := range []struct {
		in  map[string]oneOrMany
		out *[]cond
	}{{when, &r.when}, {unless, &r.unless}} {
		cols := make([]string, 0, len(x.in))
		for k := range x.in {
			cols = append(cols, k)
		}
		sort.Strings(cols)
		for _, k := range cols {
			c, err := newCond(k, x.in[k])
			if err != nil {
				return nil, err
			}
			*x.out = append(*x.out, c)
		}
	}
	if r.actions == nil && len(r.when) == 0 {
		return nil, fmt.Errorf("it has neither events nor when: it would be about everything")
	}
	return r, nil
}

// checkWritten checks the name of an event type as it is written (without the .Udp names).
func checkWritten(n string) error {
	if neverFiltered(n) {
		return fmt.Errorf("%s cannot be left out: it is how the sensor reports on itself", n)
	}
	for i := range actionTable {
		if actionTable[i].name == n && actionTable[i].written() == n {
			return nil
		}
	}
	return fmt.Errorf("unknown event type %q", n)
}

func checkModule(m string) error {
	for _, k := range moduleOrder {
		if k == m {
			return nil
		}
	}
	return fmt.Errorf("unknown module %q (the modules are %s)", m, strings.Join(moduleOrder, ", "))
}

// shapeFor is the shape of an output: its own entry, or the one for all.
func (st *settings) shapeFor(output string) *shape {
	sh, ok := st.shapes[output]
	if !ok {
		sh = st.shapes["all"]
	}
	if sh == nil {
		return nil
	}
	own := *sh // every output counts for itself
	return &own
}

// describe prints what the settings amount to, for --check-config.
func (st *settings) describe(w io.Writer, modules string) {
	want := moduleSet(modules)
	on := map[string][]string{}
	for i := range actionTable {
		a := &actionTable[i]
		if want[a.module] && st.sw.on[a.name] {
			on[a.module] = append(on[a.module], a.name)
		}
	}
	detail := "basic"
	if st.raw {
		detail = "full"
	}
	fmt.Fprintf(w, "settings %s, profile %s, detail %s\n", st.source, st.sw.profile, detail)
	for _, x := range st.warn {
		fmt.Fprintf(w, "  warning: %s\n", x)
	}
	for _, m := range moduleOrder {
		if want[m] {
			fmt.Fprintf(w, "  %-8s %s\n", m, strings.Join(on[m], ", "))
		} else {
			fmt.Fprintf(w, "  %-8s off\n", m)
		}
	}
	if off := st.sw.off(modules); off != "" {
		fmt.Fprintf(w, "  switched off: %s\n", strings.ReplaceAll(off, ",", ", "))
	}
	if st.filt != nil {
		for i, r := range st.filt.rules {
			verb := "drop"
			if r.keep {
				verb = "keep"
			} else if r.tag != "" {
				verb = "tag " + r.tag
			}
			fmt.Fprintf(w, "  filter %d: %s: %s\n", i+1, verb, r.name)
		}
	}
	names := make([]string, 0, len(st.reps))
	for k, d := range st.reps {
		if d > 0 {
			names = append(names, k+" "+d.String())
		}
	}
	sort.Strings(names)
	if len(names) > 0 {
		fmt.Fprintf(w, "  repeats counted: %s\n", strings.Join(names, ", "))
	}
	fmt.Fprintf(w, "  watched files: %d patterns for reading, %d for writing, %d for sockets, %d names in the kernel table\n",
		len(st.watch.read), len(st.watch.write), len(st.watch.sock), len(st.watch.keys))
	if want["kernel"] && st.sw.on["SystemCall"] && len(st.calls.names) > 0 {
		fmt.Fprintf(w, "  system calls written as they are: %s\n", strings.Join(st.calls.names, ", "))
	}
	opts := make([]string, 0, len(st.options))
	for k, v := range st.options {
		opts = append(opts, "--"+k+"="+v)
	}
	sort.Strings(opts)
	if len(opts) > 0 {
		fmt.Fprintf(w, "  options: %s\n", strings.Join(opts, " "))
	}
}
