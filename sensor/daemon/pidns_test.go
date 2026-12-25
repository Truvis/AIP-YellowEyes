package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The process ids in events are the kernel's. These tests are about not looking them up
// where they mean something else: a container's /proc.

// TestPidNamespaceLink: the namespace link is read strictly. Only the inode number of the
// initial PID namespace means host, another number means own, and anything that is not a link
// of the expected form means unknown.
func TestPidNamespaceLink(t *testing.T) {
	dir := t.TempDir()
	n := 0
	for target, want := range map[string]string{
		"pid:[4026531836]": "host", // PROC_PID_INIT_INO
		"pid:[4026532267]": "own",
		"pid:[1]":          "own",
		"net:[4026531836]": "unknown",
		"pid:[x]":          "unknown",
		"pid:[4026531836":  "unknown",
		"pid:4026531836":   "unknown",
	} {
		n++
		link := filepath.Join(dir, "l"+string(rune('a'+n)))
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		if got := pidNamespace(link); got != want {
			t.Errorf("a link to %q: %s, want %s", target, got, want)
		}
	}
	if got := pidNamespace(filepath.Join(dir, "missing")); got != "unknown" {
		t.Errorf("no link at all: %s, want unknown", got)
	}
	file := filepath.Join(dir, "file")
	os.WriteFile(file, []byte("pid:[4026531836]"), 0o644)
	if got := pidNamespace(file); got != "unknown" {
		t.Errorf("a file, not a link: %s, want unknown", got)
	}
}

// TestSelfIn: a proc file system is recognized by its self link, which has to be a process id.
// Zero, text, a negative number and a number that is too large are refused, and so is a
// directory without the link.
func TestSelfIn(t *testing.T) {
	for target, want := range map[string]uint32{"4321": 4321, "0": 0, "abc": 0, "-5": 0, "99999999999": 0} {
		dir := t.TempDir()
		if err := os.Symlink(target, filepath.Join(dir, "self")); err != nil {
			t.Fatal(err)
		}
		got, err := selfIn(dir + "/")
		if (want == 0) != (err != nil) || got != want {
			t.Errorf("self -> %q: %d, %v; want %d", target, got, err, want)
		}
	}
	if _, err := selfIn(t.TempDir()); err == nil {
		t.Error("a directory without self passed for a proc filesystem")
	}
}

// fakeProc is a view with one process in it: pid 100, sshd.
func fakeProc(t *testing.T) procView {
	t.Helper()
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "100"), 0o755); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(root, "100", "comm"), []byte("sshd\n"), 0o644)
	// Named to mislead, and started 5 seconds after the kernel.
	os.WriteFile(filepath.Join(root, "100", "stat"), []byte("100 (ss) S 1 (d) S 1 100 100 0 -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 500 12345 1 184"), 0o644)
	os.WriteFile(filepath.Join(root, "100", "cmdline"), []byte("sshd\x00-D\x00"), 0o644)
	return procView{root: root}
}

// TestProcViewAndCache: without a view nothing is looked up and no process is declared gone.
// With one, a process is named from it, and a process that is not in it is swept. The middle
// part is the point of the file: a placeholder must never get the name of whatever process has
// that number in the daemon's own /proc.
func TestProcViewAndCache(t *testing.T) {
	on, off := fakeProc(t), procView{}
	if off.on() || off.gone(100) || off.gone(999) {
		t.Error("without a view a process was declared gone: nothing is certain there")
	}
	if _, ok := off.read(100, "/comm"); ok {
		t.Error("without a view something was read")
	}
	if !on.on() || on.gone(100) || !on.gone(999) {
		t.Errorf("with a view: gone(100) %v, gone(999) %v; want false, true", on.gone(100), on.gone(999))
	}
	if b, ok := on.read(100, "/comm"); !ok || string(b) != "sshd\n" {
		t.Errorf("read: %q, %v", b, ok)
	}

	// A process the sensor has no history for: named from the view, or not at all. Never from
	// the /proc of whatever namespace the daemon happens to be in.
	c := newCache(0)
	if p := c.unknown(uint32(os.Getpid()), 1, "root"); p.FileName != "" {
		t.Errorf("no view, and the placeholder got the name %q: that is this test's own name, read from /proc", p.FileName)
	}
	c.proc = on
	if p := c.unknown(100, 5_004_000_000, "root"); p.FileName != "ss) S 1 (d" || !p.odd {
		t.Errorf("with a view the placeholder is named %q, marked %v", p.FileName, p.odd)
	}
	if p := c.unknown(100, 7e9, "root"); p.FileName != "" {
		t.Errorf("the placeholder got the name of another process with its number: %q", p.FileName)
	}

	// The sweep for lost exits: without a view it must not drop the living.
	c = newCache(0)
	c.put(&Proc{Pid: uint32(os.Getpid()), Start: 5}) // not in the view, and in the /proc of this test
	c.put(&Proc{Pid: 100, Start: 6})
	now := uint64(100e9)
	if n := c.sweep(now); n != 0 || c.size() != 2 {
		t.Errorf("no view: the sweep dropped %d, %d left; want 0 and 2", n, c.size())
	}
	c.proc = on
	if n := c.sweep(now); n != 1 || c.size() != 2 {
		t.Errorf("with a view: the sweep found %d gone, %d left; want one, and both still there: its last events may be on their way", n, c.size())
	}
	if c.reap(now + graveNs + 1); c.size() != 1 || c.get(100, 6) == nil {
		t.Errorf("%d left; want the one that is not gone", c.size())
	}
}

// round starts a self-check round on s and returns the file name the daemon is waiting for.
func round(t *testing.T, s *Sensor) string {
	t.Helper()
	s.canary.enabled, s.canary.dir = true, t.TempDir()
	s.startCanary()
	if s.canary.name == "" {
		t.Fatalf("the self-check did not start: %s", s.canary.state(time.Now()))
	}
	return s.canary.name
}

// expire lets the round in flight time out now.
func expire(s *Sensor) { s.canary.at = time.Now().Add(-2 * canaryWait); s.checkCanary(time.Now()) }

// TestSelfCheckLearnsTheKernelsPid: the daemon learns its own process id, as the kernel numbers
// it, from the first event of its self-check. Each block is one situation, named in the
// comment at its start: a namespace of its own, a link that said host and an event that says
// otherwise, a --procfs that is or is not the host's, a link that could not be read. In every
// one only the daemon's own events pass the check, and lookups stop at the event that
// disproves what they rested on. The last two blocks: a round nobody answers still fails, and
// a number that was confirmed once is not given up for a stranger's.
func TestSelfCheckLearnsTheKernelsPid(t *testing.T) {
	captureLog(t, lvDebug)
	me := uint32(os.Getpid())

	// In a PID namespace of its own the daemon does not know its number: the first event that
	// carries the round's name tells it, and from then on only that process counts.
	s, _ := testSensor(t)
	s.pidNs = "own"
	name := round(t, s)
	if !s.isCanary(777, name, 1) || s.kpid != 777 || s.pidNs != "own" || s.cache.proc.on() {
		t.Fatalf("first event: kpid %d, namespace %s, lookups %v; want 777, own, off", s.kpid, s.pidNs, s.cache.proc.on())
	}
	if s.isCanary(778, name, 2) {
		t.Error("another process's file of the same name was taken for the daemon's own")
	}
	if !s.isCanary(777, name, 2) || s.canary.passed != 1 || s.canary.state(time.Now()) != "file:ok" {
		t.Errorf("the round did not pass: %s, passed %d", s.canary.state(time.Now()), s.canary.passed)
	}
	name = round(t, s)
	if s.isCanary(779, name, 1) || s.kpid != 777 {
		t.Error("a later round let another process stand in for the daemon")
	}

	// The link said host, the first event of the daemon's own says otherwise: believe the
	// kernel and stop the lookups at that event, not five seconds later when the round times
	// out, and do not call it a failed self-check.
	s, _ = testSensor(t)
	s.pidNs, s.kpid, s.kpidFrom, s.cache.proc = "host", me, "here", procView{root: "/proc"}
	name = round(t, s)
	if !s.isCanary(4242, name, 1) || s.pidNs != "own" || s.kpid != 4242 || s.cache.proc.on() {
		t.Fatalf("at the first event: namespace %s, kpid %d, lookups %v; want own, 4242, off", s.pidNs, s.kpid, s.cache.proc.on())
	}
	if !s.isCanary(4242, name, 2) || s.canary.passed != 1 || s.canary.failed != 0 {
		t.Errorf("the round: passed %d, failed %d; want 1 and 0", s.canary.passed, s.canary.failed)
	}

	// --procfs that is not the host's /proc: the same, and the lookups in it stop at once.
	s, _ = testSensor(t)
	s.pidNs, s.kpid, s.kpidFrom, s.cache.proc = "own", 55, "procfs", procView{root: "/hostproc"}
	name = round(t, s)
	if !s.isCanary(66, name, 1) || s.kpid != 66 || s.cache.proc.on() || s.pidNs != "own" {
		t.Errorf("a wrong --procfs, at the first event: kpid %d, lookups %v, namespace %s; want 66, off, own", s.kpid, s.cache.proc.on(), s.pidNs)
	}
	if !s.isCanary(66, name, 2) || s.canary.failed != 0 || s.canary.passed != 1 {
		t.Errorf("a wrong --procfs: passed %d, failed %d", s.canary.passed, s.canary.failed)
	}

	// --procfs wrong on a host (it shows some container's processes): the kernel numbers the
	// daemon as /proc does, so /proc it is.
	s, _ = testSensor(t)
	s.pidNs, s.kpid, s.kpidFrom, s.cache.proc = "host", 55, "procfs", procView{root: "/somewhere"}
	name = round(t, s)
	if !s.isCanary(me, name, 1) || s.cache.proc.root != "/proc" || s.pidNs != "host" {
		t.Errorf("a wrong --procfs on the host: lookups in %q, namespace %s; want /proc and host", s.cache.proc.root, s.pidNs)
	}

	// --procfs that is right: the round passes and the lookups stay.
	s, _ = testSensor(t)
	s.pidNs, s.kpid, s.kpidFrom, s.cache.proc = "own", 55, "procfs", procView{root: "/hostproc"}
	name = round(t, s)
	if !s.isCanary(55, name, 1) || !s.isCanary(55, name, 2) || s.kpidFrom != "event" || s.cache.proc.root != "/hostproc" {
		t.Errorf("a right --procfs: kpid rests on %q, lookups in %q", s.kpidFrom, s.cache.proc.root)
	}

	// The link could not be read, and the kernel numbers the daemon as /proc does: this is
	// the host's namespace, lookups go on.
	s, _ = testSensor(t)
	s.pidNs = "unknown"
	name = round(t, s)
	if !s.isCanary(me, name, 1) || s.pidNs != "host" || s.cache.proc.root != "/proc" {
		t.Errorf("unknown, then the daemon's own number: namespace %s, lookups in %q; want host and /proc", s.pidNs, s.cache.proc.root)
	}

	// A round nobody answers is a failed self-check, as before.
	s, c := testSensor(t)
	s.pidNs, s.kpid, s.kpidFrom, s.cache.proc = "host", me, "here", procView{root: "/proc"}
	round(t, s)
	expire(s)
	if s.canary.failed != 1 || s.canary.state(time.Now()) != "file:FAILED" || s.pidNs != "host" || !s.cache.proc.on() {
		t.Errorf("no events at all: failed %d, %s, namespace %s", s.canary.failed, s.canary.state(time.Now()), s.pidNs)
	}
	if evs := c.events(t); len(evs) != 1 || evs[0]["ActionType"] != "SensorDropped" {
		t.Errorf("a failed self-check must raise SensorDropped: %v", evs)
	}

	// Once the daemon's number is confirmed by a round, a later round that only a stranger
	// answers is a failure, not a reason to change one's mind.
	s, _ = testSensor(t)
	s.pidNs, s.kpid, s.kpidFrom, s.cache.proc = "host", me, "here", procView{root: "/proc"}
	name = round(t, s)
	s.isCanary(me, name, 1)
	s.isCanary(me, name, 2)
	name = round(t, s)
	s.isCanary(31337, name, 1)
	s.isCanary(31337, name, 2)
	expire(s)
	if s.canary.failed != 1 || s.kpid != me || s.pidNs != "host" || !s.cache.proc.on() {
		t.Errorf("a stranger answered a later round: failed %d, kpid %d, namespace %s", s.canary.failed, s.kpid, s.pidNs)
	}
}

// TestHeartbeatSaysWhereItRuns: the heartbeat carries the PID namespace and whether process
// ids are looked up, so that a reader of the events can tell a sensor in a container from one
// on the host.
func TestHeartbeatSaysWhereItRuns(t *testing.T) {
	captureLog(t, lvInfo)
	s, c := testSensor(t)
	s.pidNs = "own"
	s.heartbeat("start", s.started)
	hb := c.events(t)[0]["_af"].(map[string]any)
	if hb["PidNamespace"] != "own" || hb["ProcLookups"] != "off" {
		t.Errorf("own namespace: PidNamespace %v, ProcLookups %v", hb["PidNamespace"], hb["ProcLookups"])
	}
	if _, ok := hb["LogLinesDropped"].(float64); !ok {
		t.Errorf("the heartbeat does not say how many log lines were dropped: %v", hb["LogLinesDropped"])
	}
	s, c = testSensor(t)
	s.pidNs, s.cache.proc = "host", procView{root: "/proc"}
	s.heartbeat("start", s.started)
	if hb := c.events(t)[0]["_af"].(map[string]any); hb["PidNamespace"] != "host" || hb["ProcLookups"] != "on" {
		t.Errorf("host: PidNamespace %v, ProcLookups %v", hb["PidNamespace"], hb["ProcLookups"])
	}
}

// The doctor's live test must find its own events by the kernel's number for the doctor.
func TestDoctorLiveTestInAPidNamespace(t *testing.T) {
	a := liveActs{mark: "doctor-17", port: 40001, memfd: true}
	ev := func(action string, kv ...any) map[string]any {
		m := map[string]any{"ActionType": action}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	// The doctor is 17 here and 90210 for the kernel.
	evs := []map[string]any{
		ev("ProcessCreated", "ProcessCommandLine", "yelloweyed --version --kern doctor-17", "InitiatingProcessId", float64(90210)),
		ev("FileCreated", "FileName", "doctor-17.txt", "InitiatingProcessId", float64(90210)),
		ev("FileDeleted", "FileName", "doctor-17.txt", "InitiatingProcessId", float64(90210)),
		ev("ConnectionSuccess", "RemotePort", float64(40001), "InitiatingProcessId", float64(90210)),
		ev("MemfdCreated", "FileName", "memfd:doctor-17", "InitiatingProcessId", float64(90210)),
	}
	if kp := a.kernelPid(evs); kp != 90210 {
		t.Fatalf("the kernel's number for the doctor: %d, want 90210", kp)
	}
	if seen := a.seen(evs); !seen["process"] || !seen["file"] || !seen["network"] || !seen["kernel"] {
		t.Errorf("in a PID namespace the doctor did not recognise its own events: %v", seen)
	}
	// Somebody else's connection to the same port is not the doctor's.
	evs[3]["InitiatingProcessId"] = float64(555)
	if a.seen(evs)["network"] {
		t.Error("another process's connection to the same port passed for the doctor's")
	}
	// With no event that tells the kernel's number, the port alone has to do.
	if kp := a.kernelPid(evs[3:4]); kp != 0 {
		t.Errorf("a connection alone told a number: %d", kp)
	}
	if !a.seen(evs[3:4])["network"] {
		t.Error("with the process and file modules off, the connection was not recognised by its port")
	}
}

// TestDoctorPidNamespaceFindings: the doctor's finding for each state of the namespace link
// (own: a warning that names both ways out; host: ok; unreadable: info), for a --procfs that
// is or is not a proc file system, and for a live measurement that contradicts the link.
func TestDoctorPidNamespaceFindings(t *testing.T) {
	own := map[string]string{"/proc/self/ns/pid": "->pid:[4026532267]"}
	by, code := diagnose(t, fakeHost(t, own))
	if f := by["pid namespace"]; f.Status != "warn" || code != 3 || !strings.Contains(f.Fix, "--procfs") || !strings.Contains(f.Fix, "hostPID") {
		t.Errorf("own PID namespace: %+v, exit %d; want a warning that names both ways out", f, code)
	}
	by, code = diagnose(t, fakeHost(t, nil))
	if f := by["pid namespace"]; f.Status != "ok" || code != 0 {
		t.Errorf("the host's namespace: %+v, exit %d", f, code)
	}
	by, _ = diagnose(t, fakeHost(t, map[string]string{"/proc/self/ns/pid": "-"}))
	if f := by["pid namespace"]; f.Status != "info" {
		t.Errorf("no link to read: %+v, want info", f)
	}

	// --procfs: a proc filesystem or a failure that says so.
	o := fakeHost(t, own)
	o.procfs = t.TempDir()
	by, code = diagnose(t, o)
	if f := by["pid namespace"]; f.Status != "fail" || code != 1 || !strings.Contains(f.Detail, "not a mounted proc filesystem") {
		t.Errorf("--procfs on an empty directory: %+v, exit %d", f, code)
	}
	os.Symlink("90210", filepath.Join(o.procfs, "self"))
	o.pid = 17
	by, code = diagnose(t, o)
	if f := by["pid namespace"]; f.Status != "ok" || code != 0 || !strings.Contains(f.Detail, "90210") || !strings.Contains(f.Detail, "17") {
		t.Errorf("--procfs on a proc filesystem: %+v, exit %d", f, code)
	}

	// What the live test measures goes over what the link said.
	check := func(name string, d *doctor, kernel int, wantStatus, wantIn, wantExtra string) {
		t.Helper()
		d.checkPidNs()
		d.measuredPidNs(kernel)
		var got, extra finding
		for _, f := range d.f {
			switch f.Check {
			case "pid namespace":
				got = f
			case "pid namespace: measured":
				extra = f
			}
		}
		if got.Status != wantStatus || !strings.Contains(got.Detail, wantIn) || extra.Status != wantExtra {
			t.Errorf("%s: %q %q, measured %q; want %q containing %q, measured %q", name, got.Status, got.Detail, extra.Status, wantStatus, wantIn, wantExtra)
		}
	}
	link := func(target string) string {
		l := filepath.Join(t.TempDir(), "pid")
		os.Symlink(target, l)
		return l
	}
	host, cont := link("pid:[4026531836]"), link("pid:[4026532267]")
	check("host, and the kernel agrees", &doctor{o: doctorOpts{nsLink: host, pid: 17}}, 17, "ok", "the host's", "")
	check("host by the link, not by the kernel", &doctor{o: doctorOpts{nsLink: host, pid: 17}}, 90210, "ok", "the host's", "warn")
	check("own, and the numbers are added", &doctor{o: doctorOpts{nsLink: cont, pid: 17}}, 90210, "warn", "17 here and 90210 for the kernel", "")
	check("own by the link, host by the kernel", &doctor{o: doctorOpts{nsLink: cont, pid: 17}}, 17, "ok", "the kernel numbers this process as /proc does", "")
	check("no measurement", &doctor{o: doctorOpts{nsLink: cont, pid: 17}}, 0, "warn", "not the host's", "")
	check("--procfs agrees with the kernel", &doctor{o: doctorOpts{nsLink: cont, pid: 17, procfs: o.procfs}}, 90210, "ok", "90210", "")
	check("--procfs of another container", &doctor{o: doctorOpts{nsLink: cont, pid: 17, procfs: o.procfs}}, 4711, "ok", "90210", "fail")
}

// A kernel that cannot copy another process's argv leaves the command lines of programs that
// were already running to /proc: to the view, or to nobody.
func TestSnapshotCommandLineComesFromTheView(t *testing.T) {
	rec := newRec(YE_K_SNAP, YE_FL_NOARGV, 1e9, 100, 1e9, 0).path(YE_F_EXE_PATH, "/usr/sbin/sshd", 0).bytes()
	s, _ := testSensor(t)
	s.cache.proc = fakeProc(t)
	feed(t, s, rec)
	if p := s.cache.get(100, 1e9); p == nil || p.CmdLine != "sshd -D" {
		t.Errorf("with a view: %+v, want the command line sshd -D", p)
	}
	me := uint32(os.Getpid())
	s, _ = testSensor(t)
	feed(t, s, newRec(YE_K_SNAP, YE_FL_NOARGV, 1e9, me, 1e9, 0).path(YE_F_EXE_PATH, "/usr/sbin/sshd", 0).bytes())
	if p := s.cache.get(me, 1e9); p == nil || p.CmdLine != "" {
		t.Errorf("without a view the process got the command line %q: that is this test's own, read from /proc", p.CmdLine)
	}
}

type failingWriter struct{ fail bool }

// Write succeeds, or fails as a closed stderr would, as the test has set it.
func (w *failingWriter) Write(p []byte) (int, error) {
	if w.fail {
		return 0, os.ErrClosed
	}
	return len(p), nil
}

// A log that cannot be written must not go unnoticed by whoever reads only the events: the
// heartbeat counts the lines that did not get out and says whether the last one did.
func TestHeartbeatCountsLostLogLines(t *testing.T) {
	old := lg
	w := &failingWriter{fail: true}
	lg = newLogger(w, false)
	defer func() { lg.close(time.Second); lg = old }()
	for i := 0; i < 3; i++ {
		lg.Warnf("line %d", i)
	}
	deadline := time.Now().Add(2 * time.Second)
	for lg.lost.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	s, c := testSensor(t)
	s.heartbeat("interval", s.started.Add(time.Minute))
	hb := c.events(t)[0]["_af"].(map[string]any)
	if hb["LogLinesDropped"] != float64(3) || hb["LogBroken"] != float64(1) {
		t.Errorf("three lines into a dead stderr: LogLinesDropped %v, LogBroken %v; want 3 and 1", hb["LogLinesDropped"], hb["LogBroken"])
	}
	w.fail = false
	lg.Warnf("stderr is back")
	for lg.broken.Load() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	s, c = testSensor(t)
	s.heartbeat("interval", s.started.Add(time.Minute))
	if hb := c.events(t)[0]["_af"].(map[string]any); hb["LogLinesDropped"] != float64(3) || hb["LogBroken"] != float64(0) {
		t.Errorf("after stderr came back: LogLinesDropped %v, LogBroken %v; want 3 (a total) and 0", hb["LogLinesDropped"], hb["LogBroken"])
	}
	// A line dropped because the queue was full counts too.
	l := &logger{w: w, q: make(chan string), stop: make(chan struct{}), done: make(chan struct{})}
	l.level.Store(lvInfo)
	l.Warnf("nobody reads this queue")
	if l.lost.Load() != 1 || l.dropped.Load() != 1 {
		t.Errorf("a full queue: lost %d, dropped %d; want 1 and 1", l.lost.Load(), l.dropped.Load())
	}
}

// Two requests for the state inside the watcher's wait: the first is answered, the second is
// waiting. The first one's watcher must not take the second for an unanswered request of its
// own, report a silent loader and swallow the dump.
func TestStateDumpRequestsDoNotAnswerForEachOther(t *testing.T) {
	g := captureLog(t, lvInfo)
	s, _ := testSensor(t)
	s.requestDump(150 * time.Millisecond)
	if s.dumpReq.Swap(0) == 0 { // the event loop answers the first
		t.Fatal("the request was not there for the event loop to see")
	}
	time.Sleep(60 * time.Millisecond)
	s.requestDump(150 * time.Millisecond) // the second, inside the first one's wait
	time.Sleep(120 * time.Millisecond)    // the first watcher wakes up in here
	if s.dumpReq.Load() == 0 {
		t.Fatal("the first request's watcher took the second request away")
	}
	if strings.Contains(g.String(), "has not handled a statistics frame") {
		t.Fatalf("a loader that answered was reported silent: %s", g.String())
	}
	// Nobody answers the second: now the silence is real and its own watcher says so, once.
	g.waitFor(t, "state: the event loop has not handled a statistics frame for 150ms")
	if s.dumpReq.Load() != 0 {
		t.Error("the unanswered request is still waiting after its watcher spoke")
	}
}
