// diag_test.go: the sensor's own log and diagnostics. That logging can never hold up or stop
// the sensor, that a degraded start is reported everywhere it should be, and that nothing from
// an event ever reaches the log.

package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// gate is a writer a test can block, break and read.
type gate struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	block  chan struct{} // while open and not nil, Write waits
	broken atomic.Bool   // Write fails as a closed pipe would
	writes atomic.Int64
}

// Write counts the call and then waits, fails or stores, as the test has set the gate.
func (g *gate) Write(p []byte) (int, error) {
	if g.block != nil {
		<-g.block
	}
	g.writes.Add(1)
	if g.broken.Load() {
		return 0, errors.New("write: broken pipe")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.buf.Write(p)
}

// String returns what was written so far.
func (g *gate) String() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.buf.String()
}

// waitFor waits up to three seconds for the log to contain a text and returns the log. The
// writer runs in a goroutine of its own, so a test cannot look at once.
func (g *gate) waitFor(t *testing.T, want string) string {
	t.Helper()
	for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if s := g.String(); strings.Contains(s, want) {
			return s
		}
	}
	t.Fatalf("the log never contained %q; it has:\n%s", want, g.String())
	return ""
}

// captureLog replaces the sensor's log for one test.
func captureLog(t *testing.T, level int32) *gate {
	t.Helper()
	g := &gate{}
	old := lg
	lg = newLogger(g, false)
	lg.level.Store(level)
	t.Cleanup(func() {
		lg.close(time.Second)
		lg = old
	})
	return g
}

// Rule 1: logging never holds up the caller, whatever stderr does.
func TestLoggerNeverBlocks(t *testing.T) {
	g := &gate{block: make(chan struct{})}
	l := newLogger(g, false)
	l.level.Store(lvDebug)
	start := time.Now()
	for i := 0; i < 20000; i++ {
		l.Debugf("line %d", i)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("20000 log calls took %v with a stderr nobody reads: the logger waited", d)
	}
	if l.dropped.Load() == 0 {
		t.Fatal("no line was counted as dropped")
	}
	// The limit on lines per second ended that loop long before the queue was full. A slow
	// trickle gets past the limit and fills the queue all the same, over minutes instead of
	// milliseconds: here the limit is reset before every line, which is what time does to it.
	trickled := make(chan struct{})
	go func() {
		for i := 0; i < 4*logQueue; i++ {
			l.inSec.Store(0)
			l.Infof("trickle %d", i)
		}
		close(trickled)
	}()
	select {
	case <-trickled:
	case <-time.After(3 * time.Second):
		t.Fatalf("after %d lines to a stderr nobody reads, the next log call never returned", logQueue)
	}
	start = time.Now()
	l.close(100 * time.Millisecond)
	if d := time.Since(start); d > time.Second {
		t.Fatalf("close took %v with a stuck stderr", d)
	}
	close(g.block) // stderr moves again: the count of what was lost is the first thing said
	l2 := newLogger(g, false)
	l2.dropped.Store(7)
	l2.Infof("after")
	l2.close(time.Second)
	if s := g.String(); !strings.Contains(s, "7 log line(s) were dropped") || !strings.Contains(s, "yelloweyed: after\n") {
		t.Fatalf("dropped lines were not reported:\n%s", s)
	}
}

// Rule 2: a stderr that fails does not end or disturb the sensor, and the log comes back.
func TestLoggerSurvivesBrokenStderr(t *testing.T) {
	g := &gate{}
	l := newLogger(g, false)
	g.broken.Store(true)
	for i := 0; i < 100; i++ {
		l.Warnf("into the void %d", i)
	}
	for end := time.Now().Add(2 * time.Second); g.writes.Load() < 100 && time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
	}
	if !l.broken.Load() {
		t.Fatal("a failing stderr was not noticed")
	}
	g.broken.Store(false)
	l.Warnf("back")
	l.close(time.Second)
	if s := g.String(); !strings.Contains(s, "yelloweyed: back\n") || strings.Contains(s, "void") {
		t.Fatalf("after stderr came back the log has:\n%s", s)
	}
}

// TestLoggerLevelsAndFormat: only lines at or below the level are written; a line break inside
// a message becomes a space; every line of the daemon begins with its name; under the journal
// each line carries the priority prefix of its level. Level names are parsed strictly.
func TestLoggerLevelsAndFormat(t *testing.T) {
	g := &gate{}
	l := newLogger(g, false)
	l.Debugf("hidden")
	l.Infof("shown %d", 1)
	l.level.Store(lvDebug)
	l.Debugf("now\nshown\rtoo")
	l.level.Store(lvError)
	l.Warnf("hidden again")
	l.Errorf("bad")
	l.close(time.Second)
	want := "yelloweyed: shown 1\nyelloweyed: debug: now shown too\nyelloweyed: bad\n"
	if g.String() != want {
		t.Fatalf("got:\n%q\nwant:\n%q", g.String(), want)
	}
	// Under systemd every line carries the journal's priority prefix.
	g2 := &gate{}
	j := newLogger(g2, true)
	j.level.Store(lvDebug)
	j.Errorf("e")
	j.Warnf("w")
	j.Infof("i")
	j.Debugf("d")
	j.line(lvWarn, "ye-kern: x")
	j.close(time.Second)
	if g2.String() != "<3>yelloweyed: e\n<4>yelloweyed: w\n<6>yelloweyed: i\n<7>yelloweyed: debug: d\n<4>ye-kern: x\n" {
		t.Fatalf("journal format: %q", g2.String())
	}
	if _, err := parseLevel("verbose"); err == nil {
		t.Error("an unknown level name was accepted")
	}
	if v, err := parseLevel("debug"); err != nil || v != lvDebug {
		t.Error("debug was not understood")
	}
}

// More lines in one second than anyone reads are dropped and counted, at any level.
func TestLoggerRateCap(t *testing.T) {
	g := &gate{}
	l := newLogger(g, false)
	for time.Now().Nanosecond() > 300_000_000 { // start early in a second so the burst stays inside it
		time.Sleep(10 * time.Millisecond)
	}
	for i := 0; i < logPerSecond+500; i++ {
		l.Infof("x")
		if i%100 == 99 {
			time.Sleep(time.Millisecond) // let the writer keep the queue empty: this test is about the cap
		}
	}
	l.close(time.Second)
	if n := strings.Count(g.String(), "yelloweyed: x\n"); n > logPerSecond || n < logPerSecond/2 {
		t.Fatalf("%d lines written in one second, cap %d", n, logPerSecond)
	}
}

// TestModuleLists: module lists are normalized (known names only, the canonical order, process
// always there), and the missing modules are the ones asked for and not active.
func TestModuleLists(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"process,file,network,kernel", "process,file,network,kernel"}, {"kernel,file", "process,file,kernel"}, {"", "process"},
		{" network , bogus", "process,network"},
	} {
		if got := normModules(c.in); got != c.want {
			t.Errorf("normModules(%q) = %q, want %q", c.in, got, c.want)
		}
	}
	for _, c := range []struct{ asked, active, want string }{
		{"process,file,network,kernel", "process,file,network,kernel", ""}, {"process,file,network,kernel", "process,network", "file,kernel"},
		{"process,network", "process", "network"}, {"file", "process,file", ""},
	} {
		if got := missingModules(c.asked, c.active); got != c.want {
			t.Errorf("missingModules(%q, %q) = %q, want %q", c.asked, c.active, got, c.want)
		}
	}
}

// The event types a host cannot send follow from the modules asked for and the programs that
// did not load, and from nothing else.
func TestActionsMissing(t *testing.T) {
	gone := func(names ...string) func(string) bool {
		return func(p string) bool {
			for _, n := range names {
				if n == p {
					return true
				}
			}
			return false
		}
	}
	const all = "process,file,network,kernel,logon"
	// The expected lists are written out for the event types of kit v9 and counted for the rest:
	// a program that is missing takes every event type with it that names it in the table.
	of := func(asked string, progs ...string) string {
		var out []string
		for i := range actionTable {
			a := &actionTable[i]
			if a.prog != "" && moduleSet(asked)[a.module] && gone(progs...)(a.prog) {
				out = append(out, a.name)
			}
		}
		return strings.Join(out, ",")
	}
	for _, c := range []struct {
		name, asked string
		gone        []string
		must        string // some of the event types that have to be in the answer
	}{
		{"nothing missing", all, nil, ""},
		{"the syscall program: files, accepted connections and the kernel module's syscalls", all, []string{"ye_sys_exit"},
			"FileCreated,FileDeleted,FileRenamed,FileModeChanged,InboundConnectionAccepted,MemfdCreated,ProcessTraced,CredentialsChanged,BpfProgramLoaded,FileModified,NamespaceChanged"},
		{"the socket program: accepted connections still arrive", all, []string{"ye_tcp_state"}, "ConnectionSuccess,ConnectionFailed,ListeningConnectionCreated"},
		{"the module-load program", all, []string{"ye_kmod"}, "KernelModuleLoaded"},
		{"the UDP programs", all, []string{"ye_udp4"}, "ConnectionSuccess.Udp,DnsQuery"},
		{"audit messages: a logon is still seen by its session number", all, []string{"audit"}, "LogonFailed,UserAccountCreated"},
		{"a module not asked for is not missing", "process,network", []string{"ye_sys_exit"}, "ListeningConnectionCreated.Udp,InboundConnectionAccepted"},
		{"the process module alone needs none of them", "process", []string{"ye_sys_exit", "ye_tcp_state", "ye_kmod"}, ""},
		{"entry verification is not an event type", all, []string{"ye_sys_enter"}, ""},
	} {
		got := actionsMissing(c.asked, nil, 0, gone(c.gone...))
		if want := of(c.asked, c.gone...); got != want {
			t.Errorf("%s: got %q, want %q", c.name, got, want)
		}
		for _, m := range strings.Split(c.must, ",") {
			if m != "" && !strings.Contains(","+got+",", ","+m+",") {
				t.Errorf("%s: %s is not in %q", c.name, m, got)
			}
		}
		if c.must == "" && got != "" {
			t.Errorf("%s: got %q, want nothing", c.name, got)
		}
	}
	if got := actionsMissing(all, nil, 0, gone("ye_tcp_state")); got != "ConnectionSuccess,ConnectionFailed,ListeningConnectionCreated" {
		t.Errorf("the socket program: %q", got)
	}
	// What is switched off is not missing.
	sw, _ := newSwitches("balanced", map[string]bool{"KernelModuleLoaded": false})
	if got := actionsMissing(all, sw, 0, gone("ye_kmod")); got != "" {
		t.Errorf("an event type that is switched off is reported as missing: %q", got)
	}
	// The fallback without BPF makes process records alone: everything with a record kind is missing.
	proc := actionsMissing(all, nil, 1<<YE_K_EXEC|1<<YE_K_EXIT|1<<YE_K_FORK|1<<YE_K_SNAP|1<<YE_K_CRED, gone())
	if strings.Contains(proc, "ProcessCreated") || strings.Contains(proc, "CredentialsChanged") || !strings.HasPrefix(proc, "FileCreated,") || !strings.Contains(proc, "DnsQuery") {
		t.Errorf("the fallback: %q", proc)
	}
}

// Every event type the sensor can write is in the table, and the table names none that no
// record or message is written as: a new record kind without an entry would be an event type
// that can neither be switched nor be reported as missing.
func TestActionTable(t *testing.T) {
	inTable, byKind := map[string]bool{}, map[uint8]bool{}
	seen := map[string]bool{}
	for i := range actionTable {
		a := &actionTable[i]
		if seen[a.name] {
			t.Errorf("%s is there twice", a.name)
		}
		seen[a.name] = true
		inTable[a.written()] = true
		for _, k := range a.kinds {
			byKind[k] = true
			if k != YE_K_SYSOP && actionOf(k) != a.written() {
				t.Errorf("%s names record kind %d, which is written as %s", a.name, k, actionOf(k))
			}
		}
		if (len(a.classes) > 0) != (len(a.kinds) == 1 && a.kinds[0] == YE_K_SYSOP) {
			t.Errorf("%s: system call classes go with YE_K_SYSOP and with nothing else", a.name)
		}
		if a.module == "logon" != (len(a.kinds) == 0) {
			t.Errorf("%s: only the logon module has no record kinds", a.name)
		}
		if ecsTypes[a.written()].cat == "" {
			t.Errorf("%s has no categories in ecs.go", a.name)
		}
	}
	for kind, name := range kindName {
		if kind == YE_K_FORK || kind == YE_K_SNAP || kind == YE_K_NOTICE || kind == YE_K_AUDIT {
			continue
		}
		if !byKind[kind] {
			t.Errorf("record kind %d (%s) is in no event type", kind, name)
		}
	}
	// Every class of a rare system call leads to an event type.
	for c := uint32(YE_SC_OP_FIRST); c <= YE_SC_RAWSOCK; c++ {
		if opAction[c] == "" {
			t.Errorf("system call class %d has no event type", c)
		}
	}
	// A profile never has less than a smaller one, and verbose has everything.
	var last map[string]bool
	for _, p := range profileNames {
		sw, err := newSwitches(p, nil)
		if err != nil {
			t.Fatal(err)
		}
		for n := range last {
			if last[n] && !sw.on[n] {
				t.Errorf("%s is on in a smaller profile and off in %s", n, p)
			}
		}
		last = sw.on
	}
	for n, on := range last {
		if !on && n != "FileRead" { // every file every process opens: only when asked for by name
			t.Errorf("%s is off in the largest profile", n)
		}
	}
}

// A kernel that cannot load a module: the sensor says so in the log and in every heartbeat.
func TestDegradedIsReported(t *testing.T) {
	g := captureLog(t, lvInfo)
	s, c := testSensor(t)
	s.asked, s.modules = "process,file,network,kernel", "process,file,network,kernel"
	s.onHello([]byte(`{"kern":"0.4.0","abi":3,"active":"process,network","snapshot":"lite","missing":{"ye_sys_exit":"the kernel has no task storage for BPF"}}`))
	if s.modules != "process,network" || s.missing != "file,kernel" {
		t.Fatalf("modules %q, missing %q", s.modules, s.missing)
	}
	sysExit := actionsMissing(s.asked, nil, 0, func(p string) bool { return p == "ye_sys_exit" }) // the list itself: TestActionsMissing
	g.waitFor(t, "DEGRADED: programs not running: ye_sys_exit: the kernel has no task storage for BPF. Modules without any events: file,kernel. Event types that cannot arrive: "+sysExit+".")
	g.waitFor(t, "started: yelloweyed "+sensorVersion+", ye-kern 0.4.0, Linux , modules process,network, snapshot lite, output to ")
	s.heartbeat("interval", s.started.Add(time.Minute))
	hb := c.events(t)[0]["_af"].(map[string]any)
	if hb["Modules"] != "process,network" || hb["ModulesMissing"] != "file,kernel" || hb["ProgramsMissing"] != "ye_sys_exit" || hb["ActionsMissing"] != sysExit || hb["Snapshot"] != "lite" {
		t.Fatalf("heartbeat says Modules %v, ModulesMissing %v, ProgramsMissing %v, ActionsMissing %v, Snapshot %v", hb["Modules"], hb["ModulesMissing"], hb["ProgramsMissing"], hb["ActionsMissing"], hb["Snapshot"])
	}
	// Failed logons and account changes without ye_audit: they depend on the host's auditing.
	s3, c3 := testSensor(t)
	s3.asked, s3.modules = "process,logon", "process,logon"
	s3.onHello([]byte(`{"kern":"0.5.0","abi":3,"active":"process,logon","audit":"messages","missing":{"ye_audit":"no"}}`))
	s3.heartbeat("start", s3.started)
	if hb := c3.events(t)[0]["_af"].(map[string]any); hb["ActionsMissing"] != "" || !strings.HasPrefix(hb["ActionsNeedAuditing"].(string), "LogonFailed,") {
		t.Fatalf("without ye_audit: %v", hb)
	}
	// All as asked: the field is there and empty, so a query can rely on it.
	s2, c2 := testSensor(t)
	s2.asked, s2.modules = "process,file", "process,file"
	s2.onHello([]byte(`{"kern":"0.4.0","abi":3,"active":"process,file","missing":{}}`))
	s2.heartbeat("start", s2.started)
	if hb := c2.events(t)[0]["_af"].(map[string]any); hb["ModulesMissing"] != "" || hb["ProgramsMissing"] != "" || hb["ActionsMissing"] != "" || hb["ActionsNeedAuditing"] != nil || hb["Modules"] != "process,file" {
		t.Fatalf("healthy heartbeat: %v", hb)
	}
	// A hello that is not JSON, or absurdly long, changes nothing.
	s2.onHello([]byte(`{"active":"process"`))
	s2.onHello([]byte(`{"active":"process","pad":"` + strings.Repeat("x", 9000) + `"}`))
	if s2.modules != "process,file" {
		t.Fatalf("a bad hello changed the module list to %q", s2.modules)
	}
}

// ye-kern's reason for giving up reaches the last heartbeat, so a host where the sensor
// cannot start says why in the same place its events would have gone.
func TestLoaderFailureInHeartbeat(t *testing.T) {
	s, c := testSensor(t)
	s.onFatal([]byte(`{"code":11,"reason":"cannot run on this kernel: the kernel has no BTF","hint":"rebuild"}`))
	s.kernCode = 11
	s.heartbeat("kern_exit", s.started)
	hb := c.events(t)[0]["_af"].(map[string]any)
	if hb["KernExitCode"] != float64(11) || hb["KernError"] != "cannot run on this kernel: the kernel has no BTF" {
		t.Fatalf("kern_exit heartbeat: %v", hb)
	}
	// ye-kern died without a word: the exit code still explains itself.
	s2, c2 := testSensor(t)
	s2.kernCode = 10
	s2.heartbeat("kern_exit", s2.started)
	if hb := c2.events(t)[0]["_af"].(map[string]any); !strings.Contains(hb["KernError"].(string), "CAP_BPF") {
		t.Fatalf("exit code 10 without a message: %v", hb)
	}
	// An ordinary heartbeat carries neither field.
	s3, c3 := testSensor(t)
	s3.heartbeat("interval", s3.started)
	if hb := c3.events(t)[0]["_af"].(map[string]any); hb["KernExitCode"] != nil || hb["KernError"] != nil {
		t.Fatalf("an ordinary heartbeat mentions a loader failure: %v", hb)
	}
	s3.onFatal([]byte(`not json`))
	s3.onFatal([]byte(`{"code":1,"reason":"` + strings.Repeat("x", 5000) + `"}`))
	if s3.kernErr != nil {
		t.Fatal("a malformed or oversized FATAL frame was accepted")
	}
}

// ye-kern's stderr is read to the end whatever the log does, and sorted by who is speaking.
func TestRelayStderr(t *testing.T) {
	g := captureLog(t, lvDebug)
	in := "ye-kern: ye_sys_exit is not running\nlibbpf: prog 'x': something\n" + strings.Repeat("y", 6000) + "\nlast\n"
	done := make(chan struct{})
	go relayStderr(strings.NewReader(in), done)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("the relay did not finish")
	}
	out := g.waitFor(t, "last\n")
	if !strings.Contains(out, "ye-kern: ye_sys_exit is not running\n") || !strings.Contains(out, "libbpf: prog 'x': something\n") {
		t.Fatalf("lines lost:\n%.300s", out)
	}
	if strings.Contains(out, strings.Repeat("y", 5000)) || !strings.Contains(out, "yyy ...\n") {
		t.Error("an overlong line was not cut")
	}
	// At the default level libbpf's commentary is not shown, ye-kern's own lines are.
	g2 := captureLog(t, lvInfo)
	done2 := make(chan struct{})
	go relayStderr(strings.NewReader("libbpf: chatter\nye-kern: DEGRADED: x\n"), done2)
	<-done2
	out2 := g2.waitFor(t, "ye-kern: DEGRADED: x\n")
	if strings.Contains(out2, "chatter") {
		t.Error("libbpf output shown without --debug")
	}
	// A log that takes nothing must not stop the relay from reading: ye-kern would block.
	stuck := &gate{block: make(chan struct{})}
	old := lg
	lg = newLogger(stuck, false)
	defer func() { close(stuck.block); lg.close(time.Second); lg = old }()
	pr, pw := io.Pipe()
	done3 := make(chan struct{})
	go relayStderr(pr, done3)
	wrote := make(chan struct{})
	go func() {
		for i := 0; i < 5000; i++ {
			pw.Write([]byte("ye-kern: a line that the log cannot take\n"))
		}
		pw.Close()
		close(wrote)
	}()
	select {
	case <-wrote:
	case <-time.After(3 * time.Second):
		t.Fatal("the writer (ye-kern) was kept waiting by a stuck log")
	}
	<-done3
}

// Rule 3: the log and the state dump say what the sensor does, never what it saw.
func TestDiagnosticsCarryNoEventData(t *testing.T) {
	g := captureLog(t, lvDebug)
	s, _ := testSensor(t)
	dir := t.TempDir()
	fs, err := newFileSink(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	s.sinks = append(s.sinks, fs)
	const secret = "Sup3rSecretMarker"
	feed(t, s, execRec(100, 1, 5000, 9000, 1000, "/opt/private-tool-"+secret, "private-tool", "--token", secret, "/home/alice/"+secret+".txt"))
	s.onHello([]byte(`{"kern":"0.4.0","abi":3,"active":"process,file,network,kernel","missing":{}}`))
	s.heartbeat("interval", s.started.Add(time.Minute))
	s.dumpState(s.started.Add(2 * time.Minute))
	fs.Flush()
	fs.Close()
	out := g.waitFor(t, "state: loader")
	for _, leak := range []string{secret, "private-tool", "alice", "--token"} {
		if strings.Contains(out, leak) {
			t.Fatalf("the log contains %q from an event:\n%s", leak, out)
		}
	}
	for _, want := range []string{"state: version " + sensorVersion, "state: events written", "state: output files in " + dir, "debug: heartbeat (interval)", "debug: output: writing events to " + dir} {
		if !strings.Contains(out, want) {
			t.Errorf("the log lacks %q:\n%s", want, out)
		}
	}
	// The event itself did reach the file: the test is about the log, not about losing data.
	files, _ := filepath.Glob(filepath.Join(dir, "events-*.json"))
	var all []byte
	for _, f := range files {
		b, _ := os.ReadFile(f)
		all = append(all, b...)
	}
	if !strings.Contains(string(all), "private-tool") {
		t.Fatalf("the event is not in the %d file(s) written", len(files))
	}
}

// The loader has the module of every system call in a table of its own. Where the two do not agree,
// a type that --check-config lists is never seen when its module is loaded alone.
func TestLoaderKnowsTheModules(t *testing.T) {
	src, err := os.ReadFile("../kern/ye-kern.c")
	if err != nil {
		t.Skip("no loader source here")
	}
	rows := map[string]map[string]bool{}
	for _, m := range regexp.MustCompile(`\{ [^{},]+, (YE_SC_\w+), ([M_A-Z| ]+) \}`).FindAllStringSubmatch(string(src), -1) {
		if rows[m[1]] == nil {
			rows[m[1]] = map[string]bool{}
		}
		rows[m[1]][strings.ToLower(strings.TrimPrefix(m[2], "M_"))] = true
	}
	names := map[uint32]string{YE_SC_VMWRITE: "YE_SC_VMWRITE", YE_SC_DELMOD: "YE_SC_DELMOD", YE_SC_KEXEC: "YE_SC_KEXEC", YE_SC_MOUNT: "YE_SC_MOUNT", YE_SC_MOVE_MOUNT: "YE_SC_MOVE_MOUNT",
		YE_SC_UMOUNT: "YE_SC_UMOUNT", YE_SC_SETNS: "YE_SC_SETNS", YE_SC_UNSHARE: "YE_SC_UNSHARE", YE_SC_CHROOT: "YE_SC_CHROOT", YE_SC_PIVOT: "YE_SC_PIVOT", YE_SC_RAWSOCK: "YE_SC_RAWSOCK",
		YE_SC_URING: "YE_SC_URING", YE_SC_SETTIME: "YE_SC_SETTIME", YE_SC_SETHOSTNAME: "YE_SC_SETHOSTNAME",
		YE_SC_VMREAD: "YE_SC_VMREAD", YE_SC_KILL: "YE_SC_KILL", YE_SC_TGKILL: "YE_SC_TGKILL", YE_SC_TKILL: "YE_SC_TKILL", YE_SC_PIDFDKILL: "YE_SC_PIDFDKILL",
		YE_SC_ADJTIME: "YE_SC_ADJTIME", YE_SC_CLOCKADJ: "YE_SC_CLOCKADJ", YE_SC_SETDOMAIN: "YE_SC_SETDOMAIN",
		YE_SC_UNIXCONN: "", YE_SC_TIOCSTI: "", YE_SC_HANDLE: "", YE_SC_CLONENS: "", YE_SC_OTHER: ""} // no rows of their own: made inside the kernel programs
	for i := range actionTable {
		a := &actionTable[i]
		for _, c := range a.classes {
			n, listed := names[c]
			if !listed {
				t.Errorf("%s: class %d has no name in this test", a.name, c)
			} else if n == "" {
				continue
			} else if len(rows[n]) != 1 || !rows[n][a.module] {
				t.Errorf("%s is in module %s, and the loader has %s in %v", a.name, a.module, n, rows[n])
			}
		}
	}
}
