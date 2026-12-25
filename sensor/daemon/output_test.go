// output_test.go: the syslog output under failure (a receiver that stalls, restarts, refuses,
// or is not there) and the rotation and clean-up of the file output. The tests use real
// sockets and real files in temporary directories. The timers of the syslog writer are
// shortened, so that they take milliseconds.

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
)

// testEvent is a minimal event with a ReportId to recognize it by.
func testEvent(id int64) *Event {
	e := &Event{}
	e.S("ActionType", "X")
	e.I("ReportId", id)
	return e
}

// testSyslog is a syslog sink with test-sized timers, writing to a unix datagram socket.
func testSyslog(t *testing.T, path string, queue int) *syslogSink {
	t.Helper()
	s, err := newSyslogSink("unixgram:"+path, 8000, "host", queue)
	if err != nil {
		t.Fatal(err)
	}
	s.backoff, s.dialTO, s.writeTO, s.grace = 10*time.Millisecond, 200*time.Millisecond, 150*time.Millisecond, 200*time.Millisecond
	s.start()
	return s
}

// listenDgram is the receiver: a unix datagram socket at path, in place of whatever was there.
func listenDgram(t *testing.T, path string) *net.UnixConn {
	t.Helper()
	os.Remove(path)
	c, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// readIDs reads datagrams until none arrives for the given time and returns their ReportIds.
func readIDs(t *testing.T, c *net.UnixConn, quiet time.Duration) []int64 {
	t.Helper()
	var ids []int64
	buf := make([]byte, 65536)
	for {
		c.SetReadDeadline(time.Now().Add(quiet))
		n, err := c.Read(buf)
		if err != nil {
			return ids
		}
		i := bytes.IndexByte(buf[:n], '{')
		var m struct{ ReportId int64 }
		if i < 0 || json.Unmarshal(buf[i:n], &m) != nil {
			t.Fatalf("not a sensor message: %q", buf[:n])
		}
		ids = append(ids, m.ReportId)
	}
}

// A receiver that exists and never reads must not hold up the caller: the file output and
// the reading of kernel records sit behind the same loop.
func TestSyslogSinkNeverBlocksTheCaller(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	recv := listenDgram(t, path) // bound, never read: the sender's queue fills
	defer recv.Close()
	s := testSyslog(t, path, 32)
	const n = 5000
	done := make(chan time.Duration)
	go func() {
		start := time.Now()
		for i := int64(1); i <= n; i++ {
			s.Write(testEvent(i), time.Now())
		}
		done <- time.Since(start)
	}()
	select {
	case d := <-done:
		if d > time.Second {
			t.Errorf("%d writes took %v: the sink waited for the receiver", n, d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Write blocked on a receiver that does not read")
	}
	if s.Lost() == 0 || s.LastErr() == nil {
		t.Errorf("nothing counted as lost (lost=%d, err=%v)", s.Lost(), s.LastErr())
	}
	start := time.Now()
	s.Close()
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("Close took %v with a stuck receiver", d)
	}
	if got := s.sent.Load() + s.Lost(); got != n {
		t.Errorf("after Close: %d sent + %d lost = %d, want %d", s.sent.Load(), s.Lost(), got, n)
	}
}

// Everything queued reaches a healthy receiver before Close returns, in order, and nothing
// is counted as lost.
func TestSyslogSinkCloseDrains(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	recv := listenDgram(t, path)
	defer recv.Close()
	got := make(chan []int64)
	go func() { got <- readIDs(t, recv, 500*time.Millisecond) }()
	s := testSyslog(t, path, 4096)
	s.grace = 3 * time.Second
	const n = 2000
	for i := int64(1); i <= n; i++ {
		if err := s.Write(testEvent(i), time.Now()); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}
	s.Close()
	ids := <-got
	if len(ids) != n || s.Lost() != 0 || s.sent.Load() != n {
		t.Fatalf("received %d of %d, sent %d, lost %d", len(ids), n, s.sent.Load(), s.Lost())
	}
	if !sort.SliceIsSorted(ids, func(a, b int) bool { return ids[a] < ids[b] }) {
		t.Error("messages arrived out of order")
	}
}

// The receiver goes away and comes back (a restarted rsyslog): what was sent in between is
// counted, and delivery resumes without a restart of the sensor.
func TestSyslogSinkReconnects(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	recv := listenDgram(t, path)
	s := testSyslog(t, path, 256)
	defer s.Close()
	for i := int64(1); i <= 20; i++ {
		s.Write(testEvent(i), time.Now())
	}
	if ids := readIDs(t, recv, 300*time.Millisecond); len(ids) != 20 {
		t.Fatalf("before the outage: %d of 20 received", len(ids))
	}
	recv.Close()
	os.Remove(path)
	for i := int64(21); i <= 60; i++ {
		s.Write(testEvent(i), time.Now())
		time.Sleep(2 * time.Millisecond)
	}
	deadline := time.Now().Add(2 * time.Second)
	for s.sent.Load()+s.Lost() < 60 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	// Exactly the 40 sent into the outage, and none of the 20 that had arrived.
	if s.sent.Load() != 20 || s.Lost() != 40 {
		t.Fatalf("after the outage: %d sent and %d lost, want 20 and 40", s.sent.Load(), s.Lost())
	}
	recv = listenDgram(t, path)
	defer recv.Close()
	arrived := make(chan []int64)
	go func() { arrived <- readIDs(t, recv, 700*time.Millisecond) }()
	for i := int64(61); i <= 400; i++ { // keep sending: the sink retries with a growing pause
		s.Write(testEvent(i), time.Now())
		time.Sleep(5 * time.Millisecond)
	}
	ids := <-arrived
	if len(ids) == 0 || ids[len(ids)-1] != 400 {
		t.Fatalf("delivery did not come back: %d messages after the restart, last %v", len(ids), ids[max(0, len(ids)-1):])
	}
	for _, id := range ids {
		if id <= 60 {
			t.Fatalf("message %d from before or during the outage arrived after it", id)
		}
	}
	// A connection that broke is on record even where the loss it caused cannot be counted.
	if s.Reconnects() == 0 {
		t.Error("the receiver went away and no broken connection was counted")
	}
}

// UDP gives a sender no acknowledgement, with one exception the kernel provides: a datagram
// the destination host refused comes back as an error on the next send over that socket.
// The sink must count that datagram as lost instead of swallowing the error, and must never
// count a datagram that arrived.
func TestSyslogSinkUDPRefusal(t *testing.T) {
	recv, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Skipf("no loopback UDP here: %v", err)
	}
	addr := recv.LocalAddr().String()
	s, err := newSyslogSink("udp:"+addr, 8000, "host", 256)
	if err != nil {
		t.Fatal(err)
	}
	s.backoff, s.dialTO, s.writeTO, s.grace = 10*time.Millisecond, 200*time.Millisecond, 150*time.Millisecond, time.Second
	s.start()
	for i := int64(1); i <= 20; i++ {
		s.Write(testEvent(i), time.Now())
		time.Sleep(time.Millisecond)
	}
	buf := make([]byte, 65536)
	for got := 0; got < 20; got++ {
		recv.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := recv.Read(buf); err != nil {
			t.Fatalf("with a receiver: %d of 20 datagrams arrived: %v", got, err)
		}
	}
	if s.Lost() != 0 || s.Reconnects() != 0 || s.sent.Load() != 20 {
		t.Fatalf("with a receiver: sent %d, lost %d, reconnects %d; want 20, 0, 0", s.sent.Load(), s.Lost(), s.Reconnects())
	}
	recv.Close() // the port is closed now; the host answers each datagram with "port unreachable"

	// Does this host report that at all? (A firewall on loopback can swallow the answer.)
	probe, err := net.Dial("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	probe.Write([]byte("x"))
	time.Sleep(50 * time.Millisecond)
	_, perr := probe.Write([]byte("x"))
	probe.Close()
	if !errors.Is(perr, syscall.ECONNREFUSED) {
		s.Close()
		t.Skipf("this host does not report refused UDP datagrams on loopback (second send: %v)", perr)
	}

	const gone = 40
	for i := int64(21); i <= 20+gone; i++ {
		s.Write(testEvent(i), time.Now())
		time.Sleep(3 * time.Millisecond)
	}
	s.Close()
	sent, lost := s.sent.Load(), s.Lost()
	t.Logf("closed port: %d of %d datagrams counted as lost, %d broken connections", lost, gone, s.Reconnects())
	if sent+lost != 20+gone {
		t.Errorf("%d sent + %d lost = %d, want %d", sent, lost, sent+lost, 20+gone)
	}
	// Each refusal is learned at the next send, so the last one stays unknown, and two sends
	// in quick succession share one answer. Half is a floor that holds on a busy machine.
	if lost < gone/2 {
		t.Errorf("%d datagrams went to a closed port and %d were counted as lost: the kernel's refusals were swallowed", gone, lost)
	}
	if lost > gone {
		t.Errorf("%d counted as lost, but only %d were sent after the receiver closed", lost, gone)
	}
	if s.Reconnects() == 0 || s.LastErr() == nil {
		t.Errorf("refused datagrams left no trace: reconnects %d, last error %v", s.Reconnects(), s.LastErr())
	}
}

// No receiver when the sensor starts: creating the sink succeeds, the loss is counted, and
// messages flow once the receiver exists.
func TestSyslogSinkStartsWithoutTarget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	s := testSyslog(t, path, 64)
	defer s.Close()
	for i := int64(1); i <= 10; i++ {
		s.Write(testEvent(i), time.Now())
	}
	deadline := time.Now().Add(2 * time.Second)
	for s.Lost() < 10 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if s.Lost() != 10 {
		t.Fatalf("%d of 10 counted as lost with no receiver", s.Lost())
	}
	recv := listenDgram(t, path)
	defer recv.Close()
	arrived := make(chan []int64)
	go func() { arrived <- readIDs(t, recv, 700*time.Millisecond) }()
	for i := int64(11); i <= 300; i++ {
		s.Write(testEvent(i), time.Now())
		time.Sleep(5 * time.Millisecond)
	}
	if ids := <-arrived; len(ids) == 0 || ids[len(ids)-1] != 300 {
		t.Fatalf("no delivery after the receiver appeared: %d messages", len(ids))
	}
}

// TestSyslogSinkRejectsBadSettings: a queue outside 16 to 65536 messages and a target that is
// not unixgram:, udp: or tcp: are refused at start.
func TestSyslogSinkRejectsBadSettings(t *testing.T) {
	for _, c := range []struct {
		target string
		queue  int
	}{{"unixgram:/x", 8}, {"unixgram:/x", 1<<16 + 1}, {"pipe:/x", 64}, {"nocolon", 64}} {
		if _, err := newSyslogSink(c.target, 8000, "h", c.queue); err == nil {
			t.Errorf("target %q with a queue of %d was accepted", c.target, c.queue)
		}
	}
	if _, err := newSyslogSink("unixgram:/x", 8000, "h", 1<<16); err != nil {
		t.Errorf("the largest allowed queue was refused: %v", err)
	}
}

// readLines returns the ReportIds of an events file, in order. A line that is not JSON fails
// the test.
func readLines(t *testing.T, path string) []int64 {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var m struct{ ReportId int64 }
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			t.Fatalf("%s: %q: %v", path, line, err)
		}
		ids = append(ids, m.ReportId)
	}
	return ids
}

// One file per UTC hour, named after the hour of the event. An event stamped just before
// the hour that arrives just after it goes to the file that is being written: a reader may be done with the old one.
func TestFileSinkRotatesByHour(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	if err := prepareDir(dir, -1); err != nil {
		t.Fatal(err)
	}
	s, err := newFileSink(dir, 0)
	if err != nil {
		t.Fatal(err)
	}
	ten := time.Date(2026, 1, 1, 10, 59, 59, 0, time.UTC)
	local := time.FixedZone("far", 9*3600+30*60) // the name is the UTC hour whatever zone the time carries
	for i, when := range []time.Time{ten, ten.Add(time.Second), ten.Add(500 * time.Millisecond).In(local), ten.Add(2 * time.Hour)} {
		if err := s.Write(testEvent(int64(i+1)), when); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	for name, want := range map[string][]int64{"events-2026010110.json": {1}, "events-2026010111.json": {2, 3}, "events-2026010112.json": {4}} {
		got := readLines(t, filepath.Join(dir, name))
		if len(got) != len(want) || got[0] != want[0] || got[len(got)-1] != want[len(want)-1] {
			t.Errorf("%s holds events %v, want %v", name, got, want)
		}
	}
	if names, _ := os.ReadDir(dir); len(names) != 3 {
		t.Errorf("%d files written, want 3", len(names))
	}
}

// Cleanup removes the sensor's own files past --keep-hours and nothing else: not the file
// being written, not younger files, not other names, and not the target of a planted symlink.
func TestFileSinkCleanup(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "out")
	if err := prepareDir(dir, -1); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(root, "precious")
	os.WriteFile(outside, []byte("keep me"), 0o600)
	now := time.Date(2026, 1, 1, 10, 30, 0, 0, time.UTC)
	s, err := newFileSink(dir, 2*time.Hour) // cut: files of hour 07 and older go
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Write(testEvent(1), now); err != nil { // the file being written: events-2026010110.json
		t.Fatal(err)
	}
	keep := []string{"events-2026010108.json", "events-2026010109.json", "events-2026010111.json", "notes.txt",
		"events-20260101xx.json", "events-...........json", "events-2026010100.json.bak", "events-202601010.json", "Events-2026010100.json"}
	gone := []string{"events-2026010107.json", "events-2026010100.json", "events-2025123123.json"}
	for _, n := range append(append([]string{}, keep...), gone[:2]...) {
		os.WriteFile(filepath.Join(dir, n), []byte("x\n"), 0o640)
	}
	if err := os.Symlink(outside, filepath.Join(dir, gone[2])); err != nil { // an old name pointing out of the directory
		t.Fatal(err)
	}
	os.Mkdir(filepath.Join(dir, "events-2025010100.json"), 0o700) // a directory under an old name stays
	s.gc(now)
	for _, n := range append(keep, "events-2026010110.json", "events-2025010100.json") {
		if _, err := os.Lstat(filepath.Join(dir, n)); err != nil {
			t.Errorf("cleanup removed %s", n)
		}
	}
	for _, n := range gone {
		if _, err := os.Lstat(filepath.Join(dir, n)); err == nil {
			t.Errorf("cleanup left %s", n)
		}
	}
	if b, err := os.ReadFile(outside); err != nil || string(b) != "keep me" {
		t.Errorf("cleanup followed a symlink out of the directory: %v", err)
	}
	// Hours later with nothing written in between: the open file is older than the limit and stays.
	s.gc(now.Add(3 * time.Hour))
	if _, err := os.Lstat(filepath.Join(dir, "events-2026010110.json")); err != nil {
		t.Error("cleanup removed the file that is being written")
	}
	if _, err := os.Lstat(filepath.Join(dir, "events-2026010109.json")); err == nil {
		t.Error("cleanup left a file that is now past the limit")
	}
	s.Close()
}

// The header is what a receiver takes apart before it ever sees the JSON: the traditional one
// by default on every transport (with the host name on udp and tcp, without on a unix socket),
// RFC 5424 only when asked for and only on udp and tcp.
func TestSyslogHeaderFormats(t *testing.T) {
	at := time.Date(2026, 11, 3, 4, 5, 6, 0, time.Local)
	bsd := regexp.MustCompile(`^<134>Nov  3 04:05:06 my-host\.example yelloweye\[\d+\]: $`)
	local := regexp.MustCompile(`^<134>Nov  3 04:05:06 yelloweye\[\d+\]: $`)
	r5424 := regexp.MustCompile(`^<134>1 \d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.000Z my-host\.example yelloweye \d+ - - $`)
	for _, c := range []struct {
		target, format string
		want           *regexp.Regexp
	}{
		{"udp:127.0.0.1:9", "", bsd}, {"tcp:127.0.0.1:9", "", bsd}, {"udp:127.0.0.1:9", "bsd", bsd},
		{"udp:127.0.0.1:9", "rfc5424", r5424}, {"tcp:127.0.0.1:9", "rfc5424", r5424},
		{"unixgram:/x", "", local}, {"unixgram:/x", "bsd", local},
	} {
		s, err := newSyslogSink(c.target, 8000, "my-host.example", 64)
		if err != nil {
			t.Fatal(err)
		}
		if c.format != "" {
			if err := s.setFormat(c.format); err != nil {
				t.Fatalf("%s %s: %v", c.target, c.format, err)
			}
		}
		if h := string(s.header(at)); !c.want.MatchString(h) {
			t.Errorf("%s, format %q: header %q", c.target, c.format, h)
		}
	}
	u, _ := newSyslogSink("unixgram:/x", 8000, "h", 64)
	if err := u.setFormat("rfc5424"); err == nil || !strings.Contains(err.Error(), "unix socket") {
		t.Errorf("rfc5424 on a unix socket must be refused with the reason, got %v", err)
	}
	n, _ := newSyslogSink("udp:127.0.0.1:9", 8000, "h", 64)
	if err := n.setFormat("cef"); err == nil {
		t.Error("an unknown format must be refused")
	}
	// A host name with characters a receiver would not take for a host name: in the traditional
	// header they would make it the program name.
	w, _ := newSyslogSink("udp:127.0.0.1:9", 8000, "we[i]rd:host/name", 64)
	if h := string(w.header(at)); !strings.Contains(h, " we-i-rd-host-name yelloweye[") {
		t.Errorf("header %q: the host name was not made safe", h)
	}
	w.setFormat("rfc5424")
	if h := string(w.header(at)); !strings.Contains(h, " we[i]rd:host/name yelloweye ") {
		t.Errorf("header %q: RFC 5424 takes any printable host name", h)
	}
}
