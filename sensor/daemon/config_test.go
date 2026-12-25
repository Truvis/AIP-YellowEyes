package main

import (
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The options of main() exist only once main() runs, so the tests of the options entry declare
// two of them.
func init() {
	if flag.Lookup("rate") == nil {
		flag.Int("rate", 500, "")
		flag.String("frames", "", "")
	}
}

func build(t testing.TB, text string) (*settings, error) {
	t.Helper()
	var c fileConfig
	if err := parseConfig([]byte(text), &c); err != nil {
		return nil, err
	}
	return c.build()
}

func mustBuild(t testing.TB, text string) *settings {
	t.Helper()
	st, err := build(t, text)
	if err != nil {
		t.Fatalf("%s: %v", text, err)
	}
	return st
}

// configured is a test sensor with a configuration.
func configured(t testing.TB, text string) (*Sensor, *capture) {
	st := mustBuild(t, text)
	s, c := testSensor(t)
	s.sw, s.filt, s.reps, s.watch, s.raw = st.sw, st.filt, newRepeats(st.reps), st.watch, st.raw
	return s, c
}

func TestConfigSyntax(t *testing.T) {
	st := mustBuild(t, `// a comment
	{
		/* another
		   one */ "profile": "minimal", // to the end of the line
		"events": {"DnsQuery": true, "KexecLoaded": false,},
		"modules": ["file", "network",],
		"options": {"rate": 200},
		"filters": [{"name": "a // b /* c */ , ]", "action": "drop", "events": "FileCreated", "when": {"FolderPath": "/x\"/*,}"}},],
	}
	`)
	if !st.sw.on["DnsQuery"] || st.sw.on["KexecLoaded"] || st.sw.on["ProcessExited"] || st.modules != "process,file,network" || st.options["rate"] != "200" {
		t.Errorf("%+v", st)
	}
	if r := st.filt.rules[0]; r.name != "a // b /* c */ , ]" || r.when[0].pats[0].text != `/x"/*,}` {
		t.Errorf("a comment sign inside a text was taken for one: %+v", r)
	}
	if st := mustBuild(t, "  // nothing\n"); st.sw.profile != "verbose" || !st.raw || len(st.reps) != 0 {
		t.Error("an empty file is not the defaults")
	}
}

// Every mistake stops the start with a message that names it.
func TestSyslogTargets(t *testing.T) {
	for target, ok := range map[string]bool{
		"unixgram:/run/x": true, "unixgram:run/x": false, "udp:192.0.2.1:514": true, "tcp:[2001:db8::1]:6514": true, "tcp:log.example.com:601": true,
		"tcp:192.0.2.1": false, "tcp:192.0.2.1:": false, "udp:192.0.2.1:0": false, "udp:192.0.2.1:65536": false, "udp:192.0.2.1:syslog": false, "tls:192.0.2.1:514": false,
	} {
		if _, err := newSyslogSink(target, 1024, "h", 64); (err == nil) != ok {
			t.Errorf("%s: %v, want it taken: %v", target, err, ok)
		}
	}
}

func TestConfigMistakes(t *testing.T) {
	for _, c := range []struct{ text, want string }{
		{`{"profil": "x"}`, "line 1: unknown field \"profil\""},
		{"{\n\"profile\": \"balanced\",\n\"profile\": \"minimal\"}", "line 3: \"profile\" is there twice"},
		{`{"filters": [{"name": "a", "action": "drop", "events": "FileCreated", "when": {"FileName": "x", "FileName": "y"}}]}`, "is there twice"},
		{"{\n\n\"profile\": }", "line 3:"},
		{`{"profile": 5}`, "profile cannot be number"},
		{`{"profile": "huge"}`, "unknown profile"},
		{`{} {}`, "behind the end"},
		{`{ /* x`, "does not end"},
		{`{"events": {"FileCreate": true}}`, "unknown event type \"FileCreate\""},
		{`{"events": {"SensorHeartbeat": false}}`, "reports on itself"},
		{`{"modules": ["files"]}`, "unknown module"},
		{`{"filters": [{"action": "drop", "events": "FileCreated"}]}`, "needs a name"},
		{`{"filters": [{"name": "a", "action": "dorp", "events": "FileCreated"}]}`, "drop, keep or tag"},
		{`{"filters": [{"name": "a", "action": "drop"}]}`, "about everything"},
		{`{"filters": [{"name": "a", "action": "drop", "when": {"FileNam": "x"}}]}`, "unknown column \"FileNam\""},
		{`{"filters": [{"name": "a", "action": "drop", "when": {"FileName": []}}]}`, "no patterns"},
		{`{"filters": [{"name": "a", "action": "drop", "when": {"FileName": ""}}]}`, "empty pattern"},
		{`{"filters": [{"name": "a", "action": "drop", "when": {"FileName": {"a": 1}}}]}`, "text, a number"},
		{`{"filters": [{"name": "a", "action": "drop", "when": {"RemoteIP": "10.0.0/8"}}]}`, "not a network"},
		{`{"filters": [{"name": "a", "action": "drop", "events": "SensorDropped"}]}`, "reports on itself"},
		{`{"filters": [{"name": "a", "action": "drop", "events": "FileCreated", "when": {"ReportId": "1"}}]}`, "after the filters"},
		{`{"repeats": {"DnsQuery": "10"}}`, "not a time"},
		{`{"repeats": {"DnsQuery": "48h"}}`, "not a time"},
		{`{"repeats": {"Dns": "1m"}}`, "unknown event type"},
		{`{"watch": {"read": ["/srv/*/*"]}}`, "has to be written out"},
		{`{"watch": {"read": ["srv/x"]}}`, "begin with"},
		{`{"watch": {"write": ["/proc/sys/kernel/*"]}}`, "name of the file has to be written out"},
		{`{"output": {"file": {}}}`, "unknown output"},
		{`{"output": {"all": {"format": "cef"}}}`, "unknown format"},
		{`{"output": {"all": {"drop": ["ActionType"]}}}`, "has to stay"},
		{`{"output": {"all": {"drop": ["Foo"]}}}`, "unknown column"},
		{`{"output": {"all": {"rename": {"FileName": "FolderPath"}}}}`, "both be written as"},
		{`{"output": {"all": {"rename": {"FileName": "a b"}}}}`, "not a usable name"},
		{`{"output": {"all": {"add": {"FileName": "x"}}}}`, "already the name"},
		{`{"output": {"all": {"add": {"x": [1]}}}}`, "neither text"},
		{`{"output": {"all": {"format": "ecs", "drop": ["FileName"]}}}`, "names"},
		{`{"output": {"all": {"format": "ecs", "add": {"host.env": "x"}}}}`, "cannot begin with"},
		{`{"output": {"all": {"events": ["Nothing"]}}}`, "unknown event type"},
		{`{"options": {"ratte": 5}}`, "not an option"},
		{`{"options": {"frames": "x"}}`, "not an option"},
		{`{"output": {"all": {"drop": ["ReportId"]}}}`, "has to stay"},
		{`{"output": {"all": {"drop": ["SensorBootId"]}}}`, "has to stay"},
		{`{"output": {"all": {"format": "ecs", "add": {"a": 1, "a-b": 2, "a.b.c": 3}}}}`, "a is a value and cannot hold a.b.c"},
		{`{"output": {"all": {"format": "ecs", "add": {"a..b": 1}}}}`, "an empty part"},
		{`{"output": {"all": null}}`, "null is not a value"},
		{`{"profile_filters": null}`, "null is not a value"},
		{`{"events": {"DnsQuery": null}}`, "null is not a value"},
		{`{"profile": "minimal", "Profile": "verbose"}`, "is there twice"},
		{`{"filters": [{"name": "a", "action": "drop", "events": "FileCreated"}, {"name": "a", "action": "keep", "events": "FileDeleted"}]}`, "is taken"},
		{`{"filters": [{"name": "profile: x", "action": "drop", "events": "FileCreated"}]}`, "is taken"},
		{`{"filters": [{"name": "a", "action": "drop", "when": {"AdditionalFields.Linkcount": "1"}}]}`, "unknown member \"Linkcount\""},
		{`{"filters": [{"name": "a", "action": "drop", "when": {"FileName": "/usr/bin/x"}}]}`, "a file name has none"},
		{`{"filters": [{"name": "a", "action": "drop", "when": {"RemoteIP": "10.0.0.5/8"}}]}`, "write 10.0.0.0/8 for the network"},
		{`{"watch": {"read": ["/srv/keys/"]}}`, "is a directory: write /srv/keys/* for"},
	} {
		if _, err := build(t, c.text); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s\n   gives %v, want %q", c.text, err, c.want)
		}
	}
}

// Who could have written the file decides whether it is read.
func TestConfigFileIsTrusted(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	p := filepath.Join(dir, "c.json")
	write := func(mode os.FileMode) {
		os.Remove(p)
		if err := os.WriteFile(p, []byte(`{"profile": "verbose"}`), 0o600); err != nil {
			t.Fatal(err)
		}
		os.Chmod(p, mode)
	}
	write(0o640)
	st, err := loadSettings(p)
	if err != nil || st.sw.profile != "verbose" || len(st.source) != 16 {
		t.Fatalf("a proper file: %v %+v", err, st)
	}
	for _, m := range []os.FileMode{0o660, 0o646} {
		write(m)
		if _, err := loadSettings(p); err == nil || !strings.Contains(err.Error(), "blind the sensor") {
			t.Errorf("mode %o: %v", m, err)
		}
	}
	write(0o600)
	link := filepath.Join(dir, "l.json")
	os.Symlink(p, link)
	if _, err := loadSettings(link); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Errorf("a link: %v", err)
	}
	os.Chmod(dir, 0o777)
	if _, err := loadSettings(p); err == nil || !strings.Contains(err.Error(), "blind the sensor") {
		t.Errorf("a directory others can write: %v", err)
	}
	os.Chmod(dir, 0o755)
	if os.Geteuid() == 0 { // only root can give a file away
		for _, x := range []string{p, dir} {
			os.Chown(x, 65534, 65534)
			if _, err := loadSettings(p); err == nil || !strings.Contains(err.Error(), "belongs to uid 65534") {
				t.Errorf("%s of another account: %v", x, err)
			}
			os.Chown(x, 0, 0)
		}
	}
	if _, err := loadSettings(dir); err == nil {
		t.Error("a directory was read as a file")
	}
	if _, err := loadSettings(filepath.Join(dir, "none")); !os.IsNotExist(err) {
		t.Errorf("a file that is not there: %v", err)
	}
}

// The column list of this program is the one of the Sentinel table.
func TestColumnsAreTheTable(t *testing.T) {
	b, err := os.ReadFile("../../sentinel/table.json")
	if err != nil {
		t.Skip("not in the kit: ", err)
	}
	var tab struct {
		Properties struct {
			Schema struct {
				Columns []struct{ Name string } `json:"columns"`
			} `json:"schema"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(b, &tab); err != nil {
		t.Fatal(err)
	}
	var want []string
	for _, c := range tab.Properties.Schema.Columns {
		if c.Name != "Computer" && c.Name != "FilePath" {
			want = append(want, c.Name)
		}
	}
	if !reflect.DeepEqual(want, columnNames) {
		t.Errorf("sentinel/table.json has\n%v\nand filter.go\n%v", want, columnNames)
	}
}

func TestGlob(t *testing.T) {
	for _, c := range []struct {
		p, s string
		want bool
	}{
		{"/etc/passwd", "/etc/passwd", true}, {"/etc/passwd", "/etc/passwd-", false}, {"/etc/*", "/etc/a/b", true}, {"/etc/*", "/etcx", false},
		{"*.log", "/a/b.log", true}, {"*.log", "/a/b.logs", false}, {"*ssh*", "/x/.ssh/id", true}, {"*", "", true}, {"**", "x", true}, {"?", "", false}, {"?", "x", true},
		{"/home/*/.ssh/id_*", "/home/a/.ssh/id_rsa", true}, {"/home/*/.ssh/id_*", "/home/.ssh/id_rsa", false}, {"a*b*c", "aXbXbc", true}, {"a*b*c", "aXbXb", false},
		{"/etc/Passwd", "/etc/passwd", false}, {"a?c*", "abcd", true}, {"*a", "aaa", true}, {"*ab", "aab", true},
	} {
		p, err := newPattern("FolderPath", c.p)
		if err != nil {
			t.Fatal(err)
		}
		if p.match(c.s) != c.want {
			t.Errorf("%q against %q: %v (form %c)", c.p, c.s, !c.want, p.form)
		}
	}
	n, err := newPattern("RemoteIP", "10.0.0.0/8")
	if err != nil || !n.match("10.1.2.3") || n.match("11.1.2.3") || n.match("x") {
		t.Errorf("a network: %v", err)
	}
	// A pattern made to be slow: linear in the text for one star, never more than the product.
	start := time.Now()
	if globMatch("*"+strings.Repeat("a*", 30)+"b", strings.Repeat("a", 4000)) || time.Since(start) > time.Second {
		t.Errorf("took %v", time.Since(start))
	}
}

// The quick forms and the general form agree with a regular expression.
func FuzzGlob(f *testing.F) {
	f.Add("/etc/*", "/etc/x")
	f.Add("a?b*c", "axbyyc")
	f.Add("*x*", "axb")
	f.Fuzz(func(t *testing.T, pat, s string) {
		if len(pat) > 40 || len(s) > 200 || pat == "" {
			return
		}
		var re strings.Builder
		re.WriteString(`(?s)^`)
		for i := 0; i < len(pat); i++ {
			switch {
			case pat[i] == '*':
				re.WriteString(".*")
			case pat[i] == '?':
				re.WriteString(".")
			case pat[i] >= 0x80:
				return
			default:
				re.WriteString(regexp.QuoteMeta(pat[i : i+1]))
			}
		}
		for i := 0; i < len(s); i++ {
			if s[i] >= 0x80 {
				return
			}
		}
		p, err := newPattern("FolderPath", pat)
		if err != nil {
			t.Fatal(err)
		}
		if want := regexp.MustCompile(re.String() + "$").MatchString(s); p.match(s) != want || globMatch(pat, s) != want {
			t.Fatalf("%q against %q: %v and %v, the expression says %v", pat, s, p.match(s), globMatch(pat, s), want)
		}
	})
}

func createRec(pid uint32, p string) []byte {
	return newRec(YE_K_FILE_CREATE, 0, 9, pid, 9, 0).ino(YE_F_PATH_INO, 5, 0, 1, 0xef53, 0o100644).path(YE_F_PATH, p, 0).bytes()
}

// Rules in their order: the first that fits decides, and what is dropped leaves no gap in the
// numbers and is counted under the name of the rule.
func TestFilters(t *testing.T) {
	s, c := configured(t, `{"filters": [
		{"name": "keys stay", "action": "keep", "events": "FileCreated", "when": {"FileName": "authorized_keys"}},
		{"name": "build trees", "action": "drop", "events": ["FileCreated", "FileDeleted"], "when": {"FolderPath": ["/build/*", "/ci/*"]}, "unless": {"FolderPath": "*.sh"}},
		{"name": "health check", "action": "drop", "when": {"RemotePort": 8080, "RemoteIP": "10.0.0.0/8"}},
		{"name": "syscall names", "action": "drop", "events": "FileDeleted", "when": {"AdditionalFields.PathSource": "syscall_arg", "InitiatingProcessId": "77"}}
	]}`)
	feed(t, s, createRec(10, "/build/a.o"), createRec(10, "/build/x.sh"), createRec(10, "/build/.ssh/authorized_keys"), createRec(10, "/srv/a.o"),
		newRec(YE_K_TCP_CONNECT, 0, 9, 10, 9, 0).sock(2, 1, 8080, []byte{10, 0, 0, 1}, []byte{10, 2, 3, 4}).bytes(),
		newRec(YE_K_TCP_CONNECT, 0, 9, 10, 9, 0).sock(2, 1, 8080, []byte{10, 0, 0, 1}, []byte{192, 0, 2, 4}).bytes(),
		newRec(YE_K_FILE_DELETE, 0, 9, 77, 9, 0).str(YE_F_UPATH, "/x").bytes(),
		newRec(YE_K_FILE_DELETE, 0, 9, 78, 9, 0).str(YE_F_UPATH, "/x").bytes())
	var got []string
	for i, e := range c.events(t) {
		if e["ReportId"] != float64(i+1) {
			t.Errorf("event %d has number %v", i, e["ReportId"])
		}
		x, _ := e["FolderPath"].(string)
		if x == "" {
			x = e["RemoteIP"].(string)
		}
		got = append(got, x)
	}
	if strings.Join(got, " ") != "/build/x.sh /build/.ssh/authorized_keys /srv/a.o 192.0.2.4 /x" {
		t.Errorf("written: %v", got)
	}
	if s.filt.dropped() != 3 || s.filt.json(false) != `{"build trees":1,"health check":1,"syscall names":1}` {
		t.Errorf("counted: %d %s", s.filt.dropped(), s.filt.json(false))
	}
	// The sensor's own reports pass every filter, and the switches.
	s.dropped("ring_full", 5, "", time.Now())
	if ev := c.events(t); ev[len(ev)-1]["ActionType"] != "SensorDropped" {
		t.Error("SensorDropped did not get through")
	}
}

// What a profile leaves out of FileModified, and that a rule of the file comes before it.
func TestProfileFilters(t *testing.T) {
	w := func(p string) []byte {
		return newRec(YE_K_FILE_WRITE, 0, 9, 10, 9, 0).ino(YE_F_PATH_INO, 5, 0, 1, 0xef53, 0o100644).path(YE_F_PATH, p, 0).bytes()
	}
	recs := [][]byte{w("/var/log/syslog"), w("/etc/crontab"), w("/var/spool/cron/crontabs/root"), w("/var/lib/dpkg/status"), w("/var/www/html/index.php"), w("/usr/bin/ls"), w("/root/.bashrc"), w("/srv/app/x.log")}
	for _, c := range []struct {
		conf string
		want int
	}{{`{"profile": "balanced"}`, 5}, {`{"profile": "balanced", "profile_filters": false}`, 8}, {`{}`, 8}, {`{"profile": "minimal"}`, 0},
		{`{"profile": "balanced", "filters": [{"name": "k", "action": "keep", "events": "FileModified", "when": {"FolderPath": "/var/lib/dpkg/*"}}]}`, 6}} {
		s, cp := configured(t, c.conf)
		feed(t, s, recs...)
		if n := len(cp.events(t)); n != c.want {
			t.Errorf("%s: %d events, want %d", c.conf, n, c.want)
		}
	}
	// What starts programs is written although it lies where the noise is, and so is a file with
	// a second name: opened as /tmp/x, it can be /etc/passwd.
	s, cp := configured(t, `{"profile": "balanced"}`)
	kept := []string{"/run/systemd/system/x.service", "/run/systemd/system/ssh.service.d/x.conf", "/run/udev/rules.d/9.rules", "/home/a/.local/share/systemd/user/x.service",
		"/var/lib/rancher/k3s/server/manifests/x.yaml", "/var/lib/dpkg/info/bash.postinst", "/var/lib/cloud/scripts/per-boot/x", "/var/lib/postgresql/.ssh/authorized_keys", "/var/lib/x/.bashrc", "/etc/init.d/x.lock"}
	for _, p := range kept {
		feed(t, s, w(p))
	}
	feed(t, s, newRec(YE_K_FILE_WRITE, 0, 9, 10, 9, 0).ino(YE_F_PATH_INO, 5, 0, 2, 0xef53, 0o100644).path(YE_F_PATH, "/tmp/x", 0).bytes(),
		w("/run/systemd/journal/x"), w("/home/a/.local/share/x"), w("/var/lib/dpkg/status-new"))
	ev := cp.events(t)
	if len(ev) != len(kept)+1 || ev[len(ev)-1]["_af"].(map[string]any)["LinkCount"] != 2.0 {
		t.Errorf("%d events, want %d: %v", len(ev), len(kept)+1, ev)
	}
}

// A process in a user namespace of its own chooses the paths it is seen with. Rules that drop by
// a path do not apply to it, unless they say that they mean it as well.
func TestPathsOfANamespace(t *testing.T) {
	const rule = `{"filters": [{"name": "a", "action": "drop", "events": "FileCreated", "when": {"InitiatingProcessFolderPath": "/usr/bin/apt"%s}}]}`
	for _, c := range []struct {
		more  string
		flags uint32
		want  int
	}{{"", 0, 0}, {"", YE_FL_USERNS, 1}, {`, "AdditionalFields.UserNamespace": "*"`, YE_FL_USERNS, 0}} {
		s, cp := configured(t, strings.Replace(rule, "%s", c.more, 1))
		feed(t, s, execRec(10, 1, 9, 9, 1000, "/usr/bin/apt", "apt"))
		cp.lines = nil
		feed(t, s, newRec(YE_K_FILE_CREATE, c.flags, 9, 10, 9, 1000).ino(YE_F_PATH_INO, 5, 0, 1, 0xef53, 0o100644).path(YE_F_PATH, "/srv/x", 0).bytes())
		ev := cp.events(t)
		if len(ev) != c.want {
			t.Fatalf("flags %x, rule %q: %d events, want %d", c.flags, c.more, len(ev), c.want)
		}
		if c.want == 1 && ev[0]["_af"].(map[string]any)["UserNamespace"] != true {
			t.Errorf("not marked: %v", ev[0])
		}
	}
}

// The first one is written, the rest are counted, and the count is written when the window ends.
func TestRepeats(t *testing.T) {
	s, c := configured(t, `{"repeats": {"DnsQuery": "10m", "ListeningConnectionCreated": "1m"}}`)
	q := func(ts uint64, pid uint32, name string) []byte {
		return newRec(YE_K_DNS, 0, ts, pid, 9, 0).sock(2, uint16(1000+pid), 53, nil, []byte{127, 0, 0, 53}).field(YE_F_DNS, dnsMsg(1, name)).bytes()
	}
	const sec = 1e9
	feed(t, s, q(1*sec, 10, "a"), q(2*sec, 11, "a"), q(3*sec, 12, "b"), q(400*sec, 13, "a"),
		newRec(YE_K_TCP_LISTEN, 0, 5, 10, 9, 0).sock(2, 80, 0, nil, nil).bytes(), newRec(YE_K_TCP_LISTEN, 0, 5, 10, 9, 0).sock(2, 81, 0, nil, nil).bytes())
	if n := len(c.lines); n != 4 { // a, b, and two different ports
		t.Fatalf("%d events, want 4: %v", n, c.events(t))
	}
	s.writeRepeats(s.clock.wall(500*sec), false) // the window of a is still open, that of the ports was not: nothing to say about them
	if len(c.lines) != 4 {
		t.Fatal("a count was written before its window ended")
	}
	s.writeRepeats(s.clock.wall(700*sec), false)
	ev := c.events(t)
	if len(ev) != 5 {
		t.Fatalf("%d events after the window, want 5", len(ev))
	}
	last, a := ev[4], ev[4]["_af"].(map[string]any)
	if last["RemoteUrl"] != "a" || a["RepeatCount"] != 2.0 || a["RepeatOfReportId"] != 1.0 || a["QueryType"] != "A" || last["TimeGenerated"] != isoTime(s.clock.wall(400*sec)) ||
		a["RepeatFirstSeen"] != ev[0]["TimeGenerated"] || last["ReportId"] != 5.0 {
		t.Errorf("the count: %v", last)
	}
	// The next one after the window is a first one again.
	feed(t, s, q(701*sec, 14, "a"))
	if n := len(c.lines); n != 6 {
		t.Errorf("%d events, want 6", n)
	}
	if len(s.reps.seen) != 1 {
		t.Errorf("%d entries are kept, want 1", len(s.reps.seen))
	}
	// Also when the end of the window was not looked at yet: only every second does that.
	feed(t, s, q(1302*sec, 15, "a"))
	if n := len(c.lines); n != 7 {
		t.Errorf("%d events, want 7", n)
	}
	s.writeRepeats(s.clock.wall(1303*sec), false) // the older entry goes, the newer one stays
	if len(s.reps.seen) != 1 {
		t.Errorf("%d entries are kept, want 1", len(s.reps.seen))
	}
	// The table is bounded by what it takes, not only by the number of entries: events with very
	// long columns are not remembered beyond that, and all of them are written.
	n := len(c.lines)
	for i := 0; i < 300; i++ {
		e := s.begin("DnsQuery", time.Unix(5, 0))
		e.S("RemoteUrl", strconv.Itoa(i)+strings.Repeat("x", 200000))
		s.emit(e, time.Unix(1790000000, 0))
	}
	if len(c.lines) != n+300 || s.reps.bytes > maxRepeatBytes || len(s.reps.seen) < 100 {
		t.Errorf("%d events written, %d bytes held in %d entries", len(c.lines)-n, s.reps.bytes, len(s.reps.seen))
	}
	s.writeRepeats(time.Unix(1790009999, 0), true)
	if s.reps.bytes != 0 || len(s.reps.seen) != 0 {
		t.Errorf("%d bytes in %d entries are left after the end", s.reps.bytes, len(s.reps.seen))
	}
	// Nor by number: what does not fit any more is written every time, and what is in it goes on being counted.
	n = len(c.lines)
	for i := 0; i < maxRepeats+10; i++ {
		e := s.begin("DnsQuery", time.Unix(5, 0))
		e.S("RemoteUrl", strconv.Itoa(min(i, maxRepeats))) // the last ten are all the same
		s.emit(e, time.Unix(1790000000, 0))
	}
	if len(c.lines) != n+maxRepeats+10 || len(s.reps.seen) != maxRepeats {
		t.Errorf("%d events written and %d entries, want %d and %d", len(c.lines)-n, len(s.reps.seen), maxRepeats+10, maxRepeats)
	}
	e := s.begin("DnsQuery", time.Unix(5, 0))
	e.S("RemoteUrl", "7")
	if s.emit(e, time.Unix(1790000000, 0)); len(c.lines) != n+maxRepeats+10 {
		t.Error("a repeat of what is in the full table was written")
	}
}

// Who read a secret is part of what was read: the same program in another session is another reader.
// A second read in the same session is a repeat.
func TestRepeatsBySession(t *testing.T) {
	s, c := configured(t, `{"repeats": {"SensitiveFileRead": "1h", "ConnectionSuccess": "1h"}}`)
	for _, action := range []string{"SensitiveFileRead", "ConnectionSuccess"} {
		for _, ses := range []int64{4, 4, 5} {
			e := s.begin(action, time.Unix(5, 0))
			e.S("RemoteUrl", "same")
			e.I("LoginSessionId", ses)
			s.emit(e, time.Unix(1790000000, 0))
		}
	}
	got := map[any]int{}
	for _, e := range c.events(t) {
		got[e["ActionType"]]++
	}
	if got["SensitiveFileRead"] != 2 || got["ConnectionSuccess"] != 1 {
		t.Errorf("%v, want 2 reads and 1 connection", got)
	}
}

func shapeOf(t testing.TB, text string) *shape {
	return mustBuild(t, `{"output": {"all": `+text+`}}`).shapeFor("files")
}

// An event in every shape is one valid JSON object with the names that were asked for.
func TestShapes(t *testing.T) {
	s, _ := testSensor(t)
	var ev *Event
	s.sinks = []Sink{sinkFunc(func(e *Event) { ev = &Event{f: append([]field(nil), e.f...), rid: e.rid} })}
	feed(t, s, execRec(100, 1, 50, 60, 1000, "/usr/bin/curl", "curl", "ü;x", "http://x/"))
	if _, there := ev.Get("AdditionalFields"); !there {
		ev.S("AdditionalFields", `{"Note":"ü;x","N":1}`)
	}
	get := func(sh *shape, ascii bool) map[string]any {
		b := renderAs(nil, ev, ascii, sh)
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("%v\n%s", err, b)
		}
		for i := range b {
			if ascii && (b[i] >= 0x80 || b[i] == ';') {
				t.Fatalf("not plain ASCII: %s", b)
			}
		}
		return m
	}
	m := get(shapeOf(t, `{"drop": ["SensorVersion"], "rename": {"DeviceName": "host"}, "add": {"env": "prod", "n": 5, "b": true}, "additional_fields": "object"}`), true)
	if m["host"] != "testhost" || m["DeviceName"] != nil || m["SensorVersion"] != nil || m["env"] != "prod" || m["n"] != 5.0 || m["b"] != true {
		t.Errorf("%v", m)
	}
	if o, _ := m["AdditionalFields"].(map[string]any); o["Note"] != "ü;x" || o["N"] != 1.0 {
		t.Errorf("AdditionalFields is no object: %v", m["AdditionalFields"])
	}
	if _, ok := get(nil, true)["AdditionalFields"].(string); !ok {
		t.Error("AdditionalFields is no text in the plain form")
	}
	if m := get(shapeOf(t, `{"columns": ["FileName", "ProcessCommandLine"]}`), false); len(m) != 7 || m["ProcessCommandLine"] != "curl ü;x http://x/" {
		t.Errorf("%v", m)
	}
	m = get(shapeOf(t, `{"format": "ecs", "add": {"labels.env": "prod"}}`), true)
	at := func(p string) any {
		var v any = m
		for _, k := range strings.Split(p, ".") {
			o, _ := v.(map[string]any)
			v = o[k]
		}
		return v
	}
	for k, v := range map[string]any{"event.action": "ProcessCreated", "process.pid": 100.0, "process.name": "curl", "process.executable": "/usr/bin/curl", "process.parent.pid": 1.0,
		"host.name": "testhost", "user.name": "alice", "user.id": "1000", "labels.env": "prod", "yelloweye.ActionType": "ProcessCreated", "process.command_line": "curl ü;x http://x/"} {
		if at(k) != v {
			t.Errorf("ecs: %s is %v, want %v", k, at(k), v)
		}
	}
	if sh := shapeOf(t, `{"events": ["DnsQuery"]}`); sh.wants("ProcessCreated") || !sh.wants("DnsQuery") || !sh.wants("SensorHeartbeat") {
		t.Error("events of an output")
	}
	if mustBuild(t, `{}`).shapeFor("files") != nil {
		t.Error("no shape is not the plain form")
	}
	// What an output is not to get is counted, for each output by itself.
	st := mustBuild(t, `{"output": {"all": {"events": ["DnsQuery"]}}}`)
	a, b := st.shapeFor("files"), st.shapeFor("syslog")
	if a.wants("ProcessCreated") || a.wants("FileCreated") || b.wants("FileCreated") || !a.wants("DnsQuery") || a.held != 2 || b.held != 1 {
		t.Errorf("withheld: files %d, syslog %d; want 2 and 1", a.held, b.held)
	}
	// Columns ECS has no field for are kept, under the name of this kit.
	if at("yelloweye.InitiatingProcessAccountName") == nil && at("process.parent.user.name") == nil && s.cache.pid(1) != nil {
		t.Errorf("the account of the parent is lost: %v", m)
	}
	if m = get(shapeOf(t, `{"format": "ecs", "add": {"a.b": 1, "a-b": 2, "a.c.d": 3, "a.c-x": 4, "a.c.e": 5}}`), true); at("a.b") != 1.0 || at("a-b") != 2.0 || at("a.c.d") != 3.0 || at("a.c-x") != 4.0 || at("a.c.e") != 5.0 {
		t.Errorf("added objects: %v", m)
	}
}

type sinkFunc func(*Event)

func (f sinkFunc) Write(e *Event, _ time.Time) error { f(e); return nil }
func (sinkFunc) Flush() error                        { return nil }
func (sinkFunc) Close() error                        { return nil }
func (sinkFunc) Lost() int64                         { return 0 }
func (sinkFunc) Name() string                        { return "func" }
func (sinkFunc) LastErr() error                      { return nil }

// Every kind of event in the ECS form: one JSON object in which no name comes twice.
func TestECSHasNoDuplicateNames(t *testing.T) {
	sh := shapeOf(t, `{"format": "ecs", "add": {"labels.a": 1, "labels.b": 2, "tags_x": "y"}}`)
	s, _ := testSensor(t)
	n := 0
	s.sinks = []Sink{sinkFunc(func(e *Event) {
		n++
		b := renderAs(nil, e, false, sh)
		if err := noDuplicates(b); err != nil {
			t.Errorf("%v\n%s", err, b)
		}
	})}
	s.logon, s.users.ids = newLogons(true), map[string]uint32{}
	feed(t, s, execRec(100, 1, 50, 60, 1000, "/usr/bin/curl", "curl"), execRec(101, 100, 51, 61, 1000, "/usr/bin/id", "id"), createRec(101, "/a"),
		newRec(YE_K_TCP_CONNECT, 0, 9, 101, 51, 0).sock(2, 1, 8080, []byte{10, 0, 0, 1}, []byte{10, 2, 3, 4}).bytes(),
		newRec(YE_K_TCP_ACCEPT, 0, 9, 101, 51, 0).sock(2, 1, 8080, []byte{10, 0, 0, 1}, []byte{10, 2, 3, 4}).bytes(),
		newRec(YE_K_TCP_LISTEN, 0, 9, 101, 51, 0).sock(2, 1, 0, []byte{10, 0, 0, 1}, nil).bytes(),
		newRec(YE_K_DNS, 0, 9, 101, 51, 0).sock(2, 0, 53, nil, []byte{127, 0, 0, 53}).field(YE_F_DNS, dnsMsg(1, "x")).bytes(),
		opRec(YE_SC_CHROOT, 1).path(YE_F_PATH, "/host", 0).bytes(), newRec(YE_K_EXIT, 0, 99, 101, 51, 0).u32(YE_F_EXIT, 256).bytes())
	s.onAudit(auditFrame(audUserStart, ssn+`op=PAM:session_open acct="alice" exe="/usr/sbin/sshd" addr=1.2.3.4 res=success'`))
	s.heartbeat("interval", time.Now())
	if n != 11 {
		t.Errorf("%d events, want 11", n)
	}
}

// What is switched off is switched off in the kernel: the masks ye-kern gets.
func TestKernMasks(t *testing.T) {
	sw, _ := newSwitches("verbose", nil)
	if k, skip := sw.kernMasks(); skip != 0 || k&(1<<YE_K_SYSOP) == 0 || k&(1<<YE_K_UDP) == 0 {
		t.Errorf("verbose: %x %x", k, skip)
	}
	sw, _ = newSwitches("verbose", map[string]bool{"FileSystemMounted": false, "ConnectionSuccess.Udp": false, "ProcessExited": false})
	k, skip := sw.kernMasks()
	if skip != 1<<(YE_SC_MOUNT-YE_SC_OP_FIRST)|1<<(YE_SC_MOVE_MOUNT-YE_SC_OP_FIRST) || k&(1<<YE_K_UDP) != 0 || k&(1<<YE_K_TCP_CONNECT) == 0 || k&(1<<YE_K_EXIT) == 0 {
		t.Errorf("%x %x", k, skip)
	}
	s, c := testSensor(t)
	s.sw = sw
	feed(t, s, newRec(YE_K_UDP, 0, 9, 10, 9, 0).sock(2, 0, 443, nil, []byte{1, 1, 1, 1}).bytes(), newRec(YE_K_EXIT, 0, 9, 10, 9, 0).u32(YE_F_EXIT, 0).bytes(),
		newRec(YE_K_TCP_CONNECT, 0, 9, 10, 9, 0).sock(2, 1, 443, nil, []byte{1, 1, 1, 1}).bytes())
	if ev := c.events(t); len(ev) != 1 || ev[0]["Protocol"] != "Tcp" {
		t.Errorf("%v", ev)
	}
}

func TestWatchKeys(t *testing.T) {
	w, err := newWatchList([]string{"/etc/shadow", "*/.ssh/id_*", "!*.pub", "/a/averyveryveryverylongdirectoryname/*"}, []string{"*/release_agent", "/x/shadow"}, []string{"*/docker.sock", "/x/shadow"})
	if err != nil {
		t.Fatal(err)
	}
	for bits, want := range map[uint32]string{15: "--watch 2:.ssh --watch 2:averyveryveryverylongdirectoryn --watch 8:docker.sock --watch 4:release_agent --watch 13:shadow",
		YE_W_SOCKET: "--watch 8:docker.sock --watch 8:shadow", 0: ""} {
		if got := strings.Join(w.args(bits), " "); got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	}
	d, err := newWatchList([]string{"default"}, []string{"default"}, []string{"default"})
	if err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]bool{"/etc/shadow": true, "/var/lib/docker/overlay2/x/merged/etc/shadow": true, "/home/a/.ssh/id_rsa": true, "/home/a/.ssh/id_rsa.pub": false,
		"/home/a/.ssh/known_hosts": false, "/run/secrets/kubernetes.io/serviceaccount/..2026_01/token": true, "/root/.aws/credentials": true, "/home/a/.config/google-chrome/Default/Login Data": true} {
		if d.reads(p) != want {
			t.Errorf("reads(%s) is %v", p, !want)
		}
	}
	for p, want := range map[string]bool{"/proc/sys/kernel/core_pattern": true, "/proc/123/mem": true, "/sys/fs/cgroup/rdma/release_agent": true, "/proc/sys/kernel/pid_max": false} {
		if d.writes(p) != want {
			t.Errorf("writes(%s) is %v", p, !want)
		}
	}
	for p, want := range map[string]bool{"/run/docker.sock": true, "/run/user/1000/podman/podman.sock": true, "/run/foo/unix.socket": false, "/var/lib/incus/unix.socket": true} {
		if d.connects(p) != want {
			t.Errorf("connects(%s) is %v", p, !want)
		}
	}
}

// A host without a name and without a machine id: the event has its columns, and the number is
// in ReportId and in nothing else.
func TestHostWithoutIdentity(t *testing.T) {
	s, c := testSensor(t)
	s.host.Name, s.host.DeviceID = "", ""
	feed(t, s, createRec(10, "/a"), createRec(10, "/b"))
	ev := c.events(t)
	if ev[1]["ReportId"] != 2.0 || ev[1]["ActionType"] != "FileCreated" || ev[1]["FolderPath"] != "/b" {
		t.Errorf("%v", ev[1])
	}
	sl := &syslogSink{network: "udp", max: 480, host: "h", pid: 1}
	var e *Event
	s.sinks = []Sink{sinkFunc(func(x *Event) { e = x })}
	feed(t, s, createRec(10, "/"+strings.Repeat("d/", 100)+"x"))
	if b := sl.fit(nil, e); !json.Valid(b) || !strings.Contains(string(b), `"ReportId":3`) {
		t.Errorf("%s", b)
	}
	if h := loadHost(time.Now()); h.Name == "" || h.DeviceID == "" {
		t.Errorf("%+v", h)
	}
}

func FuzzConfig(f *testing.F) {
	f.Add(`{"profile": "minimal", "filters": [{"name": "a", "action": "drop", "events": "FileCreated", "when": {"FileName": "x"}}],} // c`)
	f.Add(`{"output": {"all": {"rename": {"FileName": "x"}}}, "watch": {"read": ["/a/b"]}} /* */`)
	f.Fuzz(func(t *testing.T, text string) {
		var c fileConfig
		if parseConfig([]byte(text), &c) == nil {
			c.build()
		}
	})
}

// The two files of the kit: the one install.sh installs changes nothing, and the example works.
func TestConfigFilesOfTheKit(t *testing.T) {
	read := func(p string) *settings {
		b, err := os.ReadFile("../" + p)
		if err != nil {
			t.Fatal(err)
		}
		st, err := build(t, string(b))
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		return st
	}
	flag.CommandLine.VisitAll(func(*flag.Flag) {})
	for _, o := range []string{"keep-hours", "burst", "max-mb"} {
		if flag.Lookup(o) == nil {
			flag.Int(o, 0, "")
		}
	}
	got, want := read("yelloweyed.json"), mustBuild(t, "{}")
	if got.sw.profile != want.sw.profile || !reflect.DeepEqual(got.sw.on, want.sw.on) || !reflect.DeepEqual(got.reps, want.reps) || got.modules != "" ||
		!reflect.DeepEqual(got.watch.args(15), want.watch.args(15)) || got.raw != want.raw || !reflect.DeepEqual(got.calls.args(), want.calls.args()) || len(got.filt.rules) != len(want.filt.rules) || len(got.shapes)+len(got.options) != 0 {
		t.Errorf("the installed file is not the defaults:\n%+v\n%+v", got, want)
	}
	ex := read("yelloweyed-example.json")
	if len(ex.filt.rules) != 8+len(profileRules("balanced")) || ex.options["keep-hours"] != "48" || ex.shapeFor("syslog") == nil || ex.sw.on["ProcessExited"] {
		t.Errorf("%+v", ex)
	}
}

// setOptions registers the options that README.md's configurations use, as main does.
func setOptions() {
	for _, o := range []string{"syslog", "syslog-format"} {
		if flag.Lookup(o) == nil {
			flag.String(o, "", "")
		}
	}
	for _, o := range []string{"verify-entry", "hash", "strict"} {
		if flag.Lookup(o) == nil {
			flag.Bool(o, false, "")
		}
	}
	for _, o := range []string{"keep-hours", "burst", "max-mb"} {
		if flag.Lookup(o) == nil {
			flag.Int(o, 0, "")
		}
	}
}

// The configurations in README.md are right, and it lists every event type.
func TestReadmeMatches(t *testing.T) {
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Skip("the daemon's source without the kit around it")
	}
	text := string(b)
	setOptions()
	n := 0
	for _, m := range regexp.MustCompile("(?s)```jsonc\n(.*?)```").FindAllStringSubmatch(text, -1) {
		c := m[1]
		if !strings.HasPrefix(c, "{") {
			c = "{" + c + "}" // one entry of the file
		}
		if _, err := build(t, c); err != nil {
			t.Errorf("%v in\n%s", err, m[1])
		}
		n++
	}
	if n < 4 {
		t.Errorf("%d configurations found in README.md, want at least 4", n)
	}
	for i := range actionTable {
		a := &actionTable[i]
		if !strings.Contains(text, "`"+a.written()+"`") {
			t.Errorf("README.md does not mention %s", a.written())
		}
	}
	for _, m := range memberNames {
		if !strings.Contains(text, "`"+m+"`") {
			t.Errorf("README.md does not mention AdditionalFields.%s", m)
		}
	}
}

// The recipes of README.md leave out what their text says, and nothing next to it.
func TestRecipes(t *testing.T) {
	b, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Skip("the daemon's source without the kit around it")
	}
	setOptions()
	recipe := func(title string) string {
		_, after, ok := strings.Cut(string(b), "\n**"+title)
		_, after, ok2 := strings.Cut(after, "```jsonc\n")
		block, _, _ := strings.Cut(after, "```")
		if !ok || !ok2 {
			t.Fatalf("README.md has no recipe %q", title)
		}
		return block
	}
	tcp := func(pid uint32, addr ...byte) []byte {
		return newRec(YE_K_TCP_CONNECT, 0, 90, pid, 9, 0).sock(2, 1, 443, []byte{10, 0, 0, 1}, addr).bytes()
	}
	for _, c := range []struct {
		title string
		in    [][]byte
		want  string // action and name of what is written
	}{
		{"A busy web server or proxy.", [][]byte{execRec(10, 1, 9, 9, 0, "/usr/sbin/nginx", "nginx"), tcp(10, 10, 1, 1, 1), tcp(10, 203, 0, 113, 7),
			execRec(11, 10, 9, 9, 0, "/usr/bin/bash", "bash"), tcp(11, 10, 1, 1, 1)},
			"ProcessCreated nginx, ConnectionSuccess 203.0.113.7, ProcessCreated bash, ConnectionSuccess 10.1.1.1"},
		{"A build machine.", [][]byte{execRec(10, 1, 9, 9, 0, "/usr/bin/x86_64-linux-gnu-gcc-13", "gcc"), execRec(11, 1, 9, 9, 0, "/usr/libexec/gcc/x86_64-linux-gnu/13/cc1", "cc1"),
			execRec(12, 1, 9, 9, 0, "/usr/bin/curl", "curl"), createRec(12, "/var/lib/jenkins/workspace/a/b.o"), createRec(12, "/var/lib/jenkins/workspace/a/b.sh"),
			createRec(12, "/home/runner/_work/x/.ssh/authorized_keys"), createRec(12, "/etc/cron.d/b.o")},
			"ProcessCreated curl, FileCreated b.sh, FileCreated authorized_keys, FileCreated b.o"},
		{"A container host.", [][]byte{execRec(10, 1, 9, 9, 0, "/usr/bin/dockerd", "dockerd"), createRec(10, "/var/lib/docker/overlay2/x/lower"), createRec(10, "/etc/passwd2"),
			execRec(11, 1, 9, 9, 0, "/usr/bin/bash", "bash"), createRec(11, "/var/lib/docker/overlay2/x/diff/root/.profile"),
			execRec(12, 1, 9, 9, 0, "/usr/bin/runc", "runc"), execRec(13, 12, 9, 9, 0, "/bin/sh", "sh", "-c", "wget -q http://localhost/healthz"), execRec(14, 12, 9, 9, 0, "/bin/sh", "sh", "-c", "id")},
			"ProcessCreated dockerd, FileCreated passwd2, ProcessCreated bash, FileCreated .profile, ProcessCreated runc, ProcessCreated sh"},
		{"As little as possible:", [][]byte{execRec(10, 1, 9, 9, 0, "/usr/bin/id", "id")}, "ProcessCreated id"},
	} {
		s, got := configured(t, recipe(c.title))
		feed(t, s, c.in...)
		var is []string
		for _, e := range got.events(t) {
			n, _ := e["FileName"].(string)
			if n == "" {
				n, _ = e["RemoteIP"].(string)
			}
			is = append(is, e["ActionType"].(string)+" "+n)
		}
		if strings.Join(is, ", ") != c.want {
			t.Errorf("%s\n got %s\nwant %s", c.title, strings.Join(is, ", "), c.want)
		}
	}
	if st := mustBuild(t, recipe("A domain controller,")); !st.watch.reads("/root/.vault-token") || !st.watch.reads("/etc/shadow") {
		t.Error("the watch list of the recipe for a domain controller")
	}
}

// memberNames is what the source writes: a name that is missing there could not be used in a filter.
func TestMemberNames(t *testing.T) {
	re := regexp.MustCompile(`\b(?:a|af)\.(?:[SITH]|Raw)\("([A-Za-z0-9]+)"`)
	put, quoted := regexp.MustCompile(`\ba\.put\(([^\n]*(?:\n\t\t[^\n]*)?)\)`), regexp.MustCompile(`"([^"]*)"`)
	found := map[string]bool{}
	// Those whose names are put together.
	for i, n := range idNames {
		found[n], found["Actor"+n] = i > 0, true
	}
	for _, k := range []string{"Uid", "Gid"} {
		found["Requested"+k], found["RequestedEffective"+k], found["RequestedSaved"+k] = true, true, true
	}
	for _, n := range []string{"Arg0", "Arg1", "Arg2", "Arg3", "Arg4", "Arg5", "AccessTime", "AccessTimeSeconds", "ModificationTime", "ModificationTimeSeconds"} {
		found[n] = true
	}
	for _, f := range []string{"sensor.go", "ops.go", "logon.go", "files.go", "policy.go"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			found[m[1]] = true
		}
		for _, m := range put.FindAllStringSubmatch(string(b), -1) {
			for i, q := range quoted.FindAllStringSubmatch(m[1], -1) {
				if i%2 == 1 {
					found[q[1]] = true
				}
			}
		}
	}
	delete(found, "Arg")                                                                                           // the names made from it are listed above
	delete(found, "Uid")                                                                                           // of the process that starts it is the column AccountUid
	for _, n := range []string{"About", "Count", "Reason", "RepeatCount", "RepeatFirstSeen", "RepeatOfReportId"} { // written behind the filters
		delete(found, n)
	}
	for n := range found {
		if !knownMember[n] {
			t.Errorf("%s is written and not in memberNames", n)
		}
	}
	for _, n := range memberNames {
		if !found[n] {
			t.Errorf("%s is in memberNames and written nowhere", n)
		}
	}
}

// --check-config finds in the options what would stop a start.
func TestCheckNumbers(t *testing.T) {
	if err := checkNumbers("process, network", 8, 0, 200, 0, 0, 25, 0, 0, 0, 0, time.Minute); err != nil {
		t.Error(err)
	}
	for _, c := range []struct {
		m                                string
		ring, wake, rate, burst, seen, r int
	}{{"proces", 8, 0, 0, 0, 0, 0}, {"", 3, 0, 0, 0, 0, 0}, {"", 2048, 0, 0, 0, 0, 0}, {"", 8, -1, 0, 0, 0, 0}, {"", 8, 0, 1 << 30, 0, 0, 0}, {"", 8, 0, 0, 0, 86401, 0}, {"", 8, 0, 0, 0, 0, 91}} {
		if checkNumbers(c.m, c.ring, c.wake, c.rate, c.burst, c.seen, c.r, 0, 0, 0, 0, time.Minute) == nil {
			t.Errorf("%+v was accepted", c)
		}
	}
}
