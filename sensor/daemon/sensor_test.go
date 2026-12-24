// sensor_test.go: the daemon's unit tests for decoding, attribution, encoding and the outputs.
// No kernel is needed: records are built with the helpers in build_test.go, in the bytes the
// kernel programs would write, and what the sensor makes of them is read back from an output
// that keeps everything. A failure message says which promise was broken. For most of these
// tests the list in ../tools/mutation_check.py names a bug the test has to catch.

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

// TestParseRecordRejects: a record that is not well formed is refused whole and never half
// read. Each case damages a good record in one way: too short, another ABI version, a length
// that disagrees with the frame, a field that runs past the end, bytes behind the last field
// that are not zero. The end of the test is the other side: zero padding is accepted, and of
// two fields with the same id the first one counts.
func TestParseRecordRejects(t *testing.T) {
	good := execRec(100, 1, 5e9, 6e9, 1000, "/usr/bin/id", "id")
	var r Record
	if err := parseRecord(good, &r); err != nil {
		t.Fatalf("good record rejected: %v", err)
	}
	cases := map[string][]byte{
		"empty":           {},
		"short":           good[:20],
		"wrong abi":       append([]byte{good[0], good[1], 99}, good[3:]...),
		"length mismatch": good[:len(good)-1],
		"field overrun":   newRec(YE_K_EXIT, 0, 1, 2, 3, 0).field(YE_F_EXIT, []byte{1, 2, 3, 4}).bytes()[:hdrSize+6],
	}
	// a field whose stated length runs past the end, with the header length made consistent
	over := newRec(YE_K_EXIT, 0, 1, 2, 3, 0).bytes()
	over = append(over, 10, 0, 200, 0, 1, 2)
	over[0] = byte(len(over))
	cases["field longer than the record"] = over
	// well formed, but the length in the header is not the length of the frame
	longer := append(append([]byte(nil), good...), 0, 0, 0, 0)
	cases["frame longer than the header says"] = longer
	junk := newRec(YE_K_EXIT, 0, 1, 2, 3, 0).bytes()
	junk = append(junk, 7, 7)
	junk[0] = byte(len(junk))
	cases["non-zero tail"] = junk
	for name, b := range cases {
		if err := parseRecord(b, &r); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// zero padding (stack-built records) is fine, and the first occurrence of a field wins
	pad := newRec(YE_K_EXIT, 0, 1, 2, 3, 0).u32(YE_F_EXIT, 7<<8).u32(YE_F_EXIT, 9<<8).bytes()
	pad = append(pad, 0, 0, 0, 0, 0, 0)
	pad[0] = byte(len(pad))
	if err := parseRecord(pad, &r); err != nil {
		t.Fatalf("padded record rejected: %v", err)
	}
	if v, _ := r.u32(YE_F_EXIT); v != 7<<8 {
		t.Errorf("duplicate field: got %d, the first occurrence must win", v)
	}
}

// TestPathDecode: the kernel's leaf-first path encoding comes out as the path it stands for,
// with its two flags, for ordinary names, for the root, and for names with spaces, a newline
// and bytes that are not UTF-8. A segment length that points past the field is an error.
func TestPathDecode(t *testing.T) {
	var r Record
	check := func(p string, flags byte, wantFull, wantName string, trunc, pseudo bool) {
		t.Helper()
		if err := parseRecord(newRec(YE_K_FILE_CREATE, 0, 1, 2, 3, 0).path(YE_F_PATH, p, flags).bytes(), &r); err != nil {
			t.Fatal(err)
		}
		got, err := r.path(YE_F_PATH)
		if err != nil || got.Full != wantFull || got.Name != wantName || got.Trunc != trunc || got.Pseudo != pseudo {
			t.Errorf("path %q flags %d: got %+v err %v", p, flags, got, err)
		}
	}
	check("/etc/passwd", 0, "/etc/passwd", "passwd", false, false)
	check("/a/b/c/d", YE_PF_TRUNC, "/a/b/c/d", "d", true, false)
	check("/memfd:x", YE_PF_PSEUDO, "/memfd:x", "memfd:x", false, true)
	check("/", 0, "/", "", false, false)
	check("/sp ace/new\nline/\xff\xfe", 0, "/sp ace/new\nline/\xff\xfe", "\xff\xfe", false, false)
	// a segment length that points past the field
	if err := parseRecord(newRec(YE_K_FILE_CREATE, 0, 1, 2, 3, 0).field(YE_F_PATH, []byte{0, 9, 'a', 'b'}).bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if _, err := r.path(YE_F_PATH); err == nil {
		t.Error("malformed path accepted")
	}
}

// TestJoinArgv: the NUL-separated argument area becomes one line, and the sensor knows when
// that line cannot be split back into the same arguments (an empty argument, or white space
// inside one). Rows with exact set are exec records, where exactly one NUL ends the area; the
// others are snapshots, where padding NULs are cut off.
func TestJoinArgv(t *testing.T) {
	cases := []struct {
		in               []byte
		exact, truncated bool
		line             string
		ambiguous        bool
		nargs            int
	}{
		{argv("ls", "-la", "/tmp"), true, false, "ls -la /tmp", false, 3},
		{argv("sh", "-c", "echo hi"), true, false, "sh -c echo hi", true, 3},
		{argv("a", "", "b"), true, false, "a  b", true, 3},
		{argv("a", ""), true, false, "a ", true, 2},
		{argv(""), true, false, "", true, 1},
		{nil, true, false, "", false, 0},
		{[]byte("cut-in-the-middle"), true, true, "cut-in-the-middle", false, 1},
		{[]byte("sshd: alice@pts/0\x00\x00\x00\x00\x00"), false, false, "sshd: alice@pts/0", true, 1},
		{[]byte{0, 0, 0}, false, false, "", false, 0},
	}
	for _, c := range cases {
		line, amb, n := joinArgv(c.in, c.exact, c.truncated)
		if line != c.line || amb != c.ambiguous || n != c.nargs {
			t.Errorf("joinArgv(%q, exact=%v, trunc=%v) = %q, %v, %d; want %q, %v, %d", c.in, c.exact, c.truncated, line, amb, n, c.line, c.ambiguous, c.nargs)
		}
	}
}

// nasty: what a process can put into an argument or a file name and what has broken log
// pipelines before. Quotes, backslashes, control characters, a semicolon, text beyond ASCII,
// bytes that are not UTF-8, Unicode line separators, a right-to-left override, text that looks
// like JSON or like an escape, and one very long string.
var nasty = []string{"", "plain", "sp ace", "quo\"te", "back\\slash", "new\nline", "tab\there", "cr\rhere", "nul\x00byte", "bell\x07",
	"esc\x1b[31mred", "del\x7f", "semi;colon", "ünïcødé-文件", "emoji-\U0001F600", "bad\xff\xfe-utf8", "half\xe2\x80", "sep line ",
	"c1-\u0085-\u009f", "rtl-‮gnp.exe", "{\"json\":1}", "<x>&amp;", "\\x41 literal", strings.Repeat("A", 5000)}

// wantText is what a reader of the JSON must get back: the input, with every byte that is
// not valid UTF-8 shown as the text \xNN.
func wantText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && n == 1 {
			b.WriteString(`\x` + string(hexdig[s[i]>>4]) + string(hexdig[s[i]&15]))
		} else {
			b.WriteString(s[i : i+n])
		}
		i += n
	}
	return b.String()
}

// checkJSONString states what the encoder guarantees for one string, in both modes. The output
// is JSON. A JSON parser gets the original text back, with the bytes that are not UTF-8 made
// visible. There is no raw control byte and no raw line separator in it. And in ASCII mode
// there is nothing beyond printable ASCII and no semicolon.
func checkJSONString(t testing.TB, s string) {
	t.Helper()
	utf := appendJSONString(nil, s, false)
	asc := appendJSONString(nil, s, true)
	var a, b string
	if err := json.Unmarshal(utf, &a); err != nil {
		t.Fatalf("UTF-8 mode is not JSON for %q: %v: %s", s, err, utf)
	}
	if err := json.Unmarshal(asc, &b); err != nil {
		t.Fatalf("ASCII mode is not JSON for %q: %v: %s", s, err, asc)
	}
	if want := wantText(s); a != want || b != want {
		t.Fatalf("%q decodes to %q (UTF-8 mode) and %q (ASCII mode), want %q", s, a, b, want)
	}
	if !utf8.Valid(utf) {
		t.Fatalf("UTF-8 mode output is not valid UTF-8 for %q", s)
	}
	for _, c := range utf {
		if c < 0x20 || c == 0x7f {
			t.Fatalf("raw control byte %#x in output for %q", c, s)
		}
	}
	if bytes.Contains(utf, []byte(" ")) || bytes.Contains(utf, []byte(" ")) || bytes.Contains(utf, []byte("\u0085")) {
		t.Fatalf("raw line separator in output for %q", s)
	}
	for _, c := range asc {
		if c < 0x20 || c > 0x7e || c == ';' {
			t.Fatalf("byte %#x in ASCII-mode output for %q", c, s)
		}
	}
}

// TestJSONString puts every string of nasty through checkJSONString. FuzzJSONString does the
// same with generated input.
func TestJSONString(t *testing.T) {
	for _, s := range nasty {
		checkJSONString(t, s)
	}
}

// TestIPString: addresses are formatted from the 16 bytes the kernel side sends, by family. An
// IPv4-mapped IPv6 address is shown as the IPv4 address it stands for.
func TestIPString(t *testing.T) {
	v6 := func(s string) (b [16]byte) {
		ip := mustIP(t, s)
		copy(b[:], ip)
		return
	}
	var v4 [16]byte
	copy(v4[:], []byte{192, 0, 2, 7})
	cases := []struct {
		fam  uint16
		b    [16]byte
		want string
	}{
		{2, v4, "192.0.2.7"},
		{10, v6("2001:db8::1"), "2001:db8::1"},
		{10, v6("::1"), "::1"},
		{10, v6("::"), "::"},
		{10, v6("fe80::1ff:fe23:4567:890a"), "fe80::1ff:fe23:4567:890a"},
		{10, v6("::ffff:198.51.100.9"), "198.51.100.9"}, // IPv4-mapped: reported as the IPv4 address
		{10, v6("64:ff9b::c000:207"), "64:ff9b::c000:207"},
	}
	for _, c := range cases {
		if got := ipString(c.fam, c.b); got != c.want {
			t.Errorf("ipString(%d, %v) = %q, want %q", c.fam, c.b, got, c.want)
		}
	}
}

// TestUserPath: a path a process passed is made absolute the way the kernel would have
// resolved it, as far as text allows: against the directory it was relative to, and inside the
// root of a chrooted process, which ".." cannot leave. When the record has nothing to start
// from, the path is reported as unresolved.
func TestUserPath(t *testing.T) {
	var r Record
	mk := func(up, base, root string) {
		b := newRec(YE_K_FILE_DELETE, 0, 1, 2, 3, 0).str(YE_F_UPATH, up)
		if base != "" {
			b.path(YE_F_BASE, base, 0)
		}
		if root != "" {
			b.path(YE_F_ROOT, root, 0)
		}
		if err := parseRecord(b.bytes(), &r); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		up, base, root, want string
		ok                   bool
	}{
		{"/etc/passwd", "", "", "/etc/passwd", true},
		{"/etc/../etc//passwd", "", "", "/etc/passwd", true},
		{"notes.txt", "/home/alice", "", "/home/alice/notes.txt", true},
		{"../x", "/home/alice", "", "/home/x", true},
		{"/x", "", "/srv/jail", "/srv/jail/x", true},
		{"/../../x", "", "/srv/jail", "/srv/jail/x", true}, // ".." cannot climb out of a root
		{"rel", "", "", "rel", false},                      // nothing to make it absolute with
	}
	for _, c := range cases {
		mk(c.up, c.base, c.root)
		got, ok := userPath(&r, YE_F_UPATH, YE_F_BASE)
		if got != c.want || ok != c.ok {
			t.Errorf("userPath(%q, base %q, root %q) = %q, %v; want %q, %v", c.up, c.base, c.root, got, ok, c.want, c.ok)
		}
	}
}

// TestExecFileExitFlow is the main path in one test: an exec, a fork, the exec of the child,
// a file the child creates, its exit. Checked are: the fork writes no event; the child's
// events name its image and its parent; the secret in its command line is redacted in its own
// event and in every later event that quotes it; and ReportId counts 1, 2, 3, 4.
func TestExecFileExitFlow(t *testing.T) {
	s, c := testSensor(t)
	feed(t, s,
		execRec(100, 1, 5e9, 5e9, 1000, "/usr/bin/bash", "bash"),
		newRec(YE_K_FORK, 0, 6e9, 100, 5e9, 1000).proc(YE_F_CHILD, 200, 100, 6e9).bytes(),
		execRec(200, 100, 6e9, 7e9, 1000, "/usr/bin/curl", "curl", "-u", "alice:TelemetrySecret123", "https://example.invalid/"),
		newRec(YE_K_FILE_CREATE, 0, 8e9, 200, 6e9, 1000).ino(YE_F_PATH_INO, 9, 0, 1, 0xef53, 0o100640).u32(YE_F_FLAGS, 0x41).
			path(YE_F_PATH, "/tmp/out.bin", 0).bytes(),
		newRec(YE_K_EXIT, 0, 9e9, 200, 6e9, 1000).u32(YE_F_EXIT, 3<<8).bytes(),
	)
	ev := c.events(t)
	if len(ev) != 4 {
		t.Fatalf("want 4 events (two execs, a create, an exit; the fork is not an event), got %d", len(ev))
	}
	curl, create, exit := ev[1], ev[2], ev[3]
	if curl["FolderPath"] != "/usr/bin/curl" || curl["InitiatingProcessFileName"] != "bash" || curl["AccountName"] != "alice" {
		t.Errorf("exec event wrong: %v", curl)
	}
	if cl := curl["ProcessCommandLine"].(string); strings.Contains(cl, "TelemetrySecret") || !strings.Contains(cl, "[REDACTED]") {
		t.Errorf("secret not redacted: %q", cl)
	}
	if create["ActionType"] != "FileCreated" || create["FolderPath"] != "/tmp/out.bin" || create["FileMode"] != "0640" ||
		create["InitiatingProcessFileName"] != "curl" || create["InitiatingProcessParentFileName"] != "bash" {
		t.Errorf("create event wrong: %v", create)
	}
	if cl := create["InitiatingProcessCommandLine"].(string); strings.Contains(cl, "TelemetrySecret") {
		t.Errorf("secret in the initiating command line: %q", cl)
	}
	if exit["ActionType"] != "ProcessExited" || exit["_af"].(map[string]any)["ExitCode"] != float64(3) || exit["FileName"] != "curl" {
		t.Errorf("exit event wrong: %v", exit)
	}
	for i, e := range ev {
		if e["ReportId"] != float64(i+1) {
			t.Errorf("ReportId %v at position %d", e["ReportId"], i+1)
		}
	}
}

// TestKernelEventDetails: the events of the kernel module say only what is known. The target
// of a ptrace is the process the kernel named, and the number the caller passed is never
// presented as a process id of the host. A memfd or a BPF program whose descriptor held
// something else is marked and not named. Notices become SensorDropped events that name the
// process, and a notice code this version does not know is a decode error.
func TestKernelEventDetails(t *testing.T) {
	s, c := testSensor(t)
	feed(t, s,
		execRec(100, 1, 5e9, 5e9, 0, "/usr/bin/gdb", "gdb"),
		execRec(300, 1, 4e9, 4e9, 1000, "/usr/sbin/sshd", "sshd"),
		// attach: the kernel named the tracee (host pid 300); the caller had passed 7 in its namespace
		newRec(YE_K_PTRACE, 0, 6e9, 100, 5e9, 0).u32(YE_F_TARGET, 7).u32(YE_F_REQUEST, 16).proc(YE_F_PROC, 300, 300, 4e9).bytes(),
		// attach where the kernel object was not available
		newRec(YE_K_PTRACE, 0, 6e9, 100, 5e9, 0).u32(YE_F_TARGET, 7).u32(YE_F_REQUEST, 0x4206).bytes(),
		newRec(YE_K_MEMFD, YE_FL_OBJ_MISMATCH, 6e9, 100, 5e9, 0).u32(YE_F_FLAGS, 1).bytes(),
		newRec(YE_K_BPF_LOAD, YE_FL_OBJ_MISMATCH, 6e9, 100, 5e9, 0).bytes(),
		newRec(YE_K_NOTICE, 0, 6e9, 100, 5e9, 0).field(YE_F_NOTICE, []byte{YE_N_SKIPPED, 0, 0, 0, YE_SC_UNLINK, 0, 0, 0}).bytes(),
		newRec(YE_K_NOTICE, 0, 6e9, 100, 5e9, 0).field(YE_F_NOTICE, []byte{YE_N_RATE_LIMIT, 0, 0, 0, YE_K_FILE_CREATE, 0, 0, 0}).bytes(),
		newRec(YE_K_NOTICE, 0, 6e9, 100, 5e9, 0).field(YE_F_NOTICE, []byte{99, 0, 0, 0, 0, 0, 0, 0}).bytes(),
	)
	ev := c.events(t)[2:]
	if len(ev) != 6 {
		t.Fatalf("want 6 events after the two execs, got %d", len(ev))
	}
	a := func(i int) map[string]any { return ev[i]["_af"].(map[string]any) }
	if a(0)["TargetPid"] != float64(300) || a(0)["TargetFileName"] != "sshd" || a(0)["TracerPid"] != float64(100) || a(0)["Request"] != "PTRACE_ATTACH" {
		t.Errorf("ptrace with kernel-named target: %v", a(0))
	}
	if _, has := a(1)["TargetPid"]; has || a(1)["TargetUnresolved"] != true || a(1)["TargetPidArgument"] != float64(7) {
		t.Errorf("ptrace without a kernel-named target must not present the raw number as a host pid: %v", a(1))
	}
	if ev[2]["ActionType"] != "MemfdCreated" || a(2)["ObjectMismatch"] != true || ev[2]["FileName"] != nil {
		t.Errorf("memfd mismatch: %v", ev[2])
	}
	if ev[3]["ActionType"] != "BpfProgramLoaded" || a(3)["ObjectMismatch"] != true || a(3)["ProgName"] != nil {
		t.Errorf("bpf mismatch: %v", ev[3])
	}
	if ev[4]["ActionType"] != "SensorDropped" || a(4)["Reason"] != "syscall_skipped" || a(4)["About"] != "unlink" || ev[4]["InitiatingProcessFileName"] != "gdb" {
		t.Errorf("syscall_skipped notice: %v", ev[4])
	}
	if a(5)["Reason"] != "rate_limit_started" || a(5)["About"] != "FileCreated" || a(5)["Count"] != float64(0) {
		t.Errorf("rate limit notice: %v", ev[5])
	}
	if s.cnt.decodeErr != 1 {
		t.Errorf("unknown notice code: want 1 decode error, got %d", s.cnt.decodeErr)
	}
}

// TestLinkSymlinkTmpfile: the three ways to make a file appear without a plain create. An
// O_TMPFILE file is marked Unnamed, a hard link names the new path and what it is a link of,
// and a symlink keeps its target as text. All three are written as FileCreated, and the names
// of the three kinds in loss accounting stay different.
func TestLinkSymlinkTmpfile(t *testing.T) {
	s, c := testSensor(t)
	feed(t, s,
		execRec(100, 1, 5e9, 5e9, 1000, "/usr/bin/python3", "python3"),
		newRec(YE_K_FILE_CREATE, YE_FL_UNNAMED, 8e9, 100, 5e9, 1000).ino(YE_F_PATH_INO, 77, 0, 0, 0xef53, 0o100600).path(YE_F_PATH, "/tmp/#77", 0).bytes(),
		newRec(YE_K_FILE_LINK, YE_FL_FILTERED, 8e9, 100, 5e9, 1000).str(YE_F_UPATH, "/proc/self/fd/3").str(YE_F_UPATH2, "payload").path(YE_F_BASE2, "/dev/shm", 0).bytes(),
		newRec(YE_K_FILE_SYMLINK, 0, 8e9, 100, 5e9, 1000).str(YE_F_NAME, "../../etc/shadow").str(YE_F_UPATH, "/tmp/innocent.txt").bytes(),
	)
	ev := c.events(t)[1:]
	a := func(i int) map[string]any { return ev[i]["_af"].(map[string]any) }
	for i, e := range ev {
		if e["ActionType"] != "FileCreated" || e["InitiatingProcessFileName"] != "python3" {
			t.Fatalf("event %d: %v", i, e)
		}
	}
	if ev[0]["FolderPath"] != "/tmp/#77" || a(0)["Unnamed"] != true {
		t.Errorf("O_TMPFILE create: %v", ev[0])
	}
	if ev[1]["FolderPath"] != "/dev/shm/payload" || a(1)["HardLinkOf"] != "/proc/self/fd/3" || a(1)["PathSource"] != "syscall_arg" || a(1)["SyscallFiltered"] != true {
		t.Errorf("hard link: %v", ev[1])
	}
	if ev[2]["FolderPath"] != "/tmp/innocent.txt" || ev[2]["FileName"] != "innocent.txt" || a(2)["SymlinkTarget"] != "../../etc/shadow" {
		t.Errorf("symlink: %v", ev[2])
	}
	// loss accounting must keep the three kinds apart even though all are written as FileCreated
	if kindName[YE_K_FILE_LINK] == kindName[YE_K_FILE_CREATE] || kindName[YE_K_FILE_SYMLINK] == kindName[YE_K_FILE_LINK] {
		t.Error("two record kinds share one accounting name: ByKind would carry a duplicate key")
	}
}

// TestArgvEdgeCases: command lines the sensor cannot show whole. A truncated one says how
// long it really was. One that could not be read, or was empty, falls back to the file name
// and says which of the two it was. A set-uid image shows its effective uid, a deleted image
// and bytes that are not UTF-8 are marked, and an audit login id that was never set is absent
// from the event.
func TestArgvEdgeCases(t *testing.T) {
	s, c := testSensor(t)
	long := bytes.Repeat([]byte("A"), 4095)
	base := func(flags uint32, pid uint32) *rec {
		cr := credSet{1000, 1000, 1000, 1000, 0, 1000, 1000, 1000} // euid 0: a setuid image
		return newRec(YE_K_EXEC, flags, 5e9, pid, 5e9, 1000).ids(1, unsetID, unsetID, cr).ino(YE_F_EXE_INO, 1, 10, 0, 0, 0o104755).
			path(YE_F_EXE_PATH, "/tmp/\xffx", 0).str(YE_F_FILENAME, "./\xffx")
	}
	feed(t, s,
		base(YE_FL_ARGV_TRUNC, 1).u32(YE_F_ARGV_LEN, 2000000).field(YE_F_ARGV, long).bytes(),
		base(YE_FL_UFAULT, 2).u32(YE_F_ARGV_LEN, 30).field(YE_F_ARGV, nil).bytes(),
		base(0, 3).u32(YE_F_ARGV_LEN, 1).field(YE_F_ARGV, []byte{0}).bytes(),
	)
	ev := c.events(t)
	a := func(i int) map[string]any { return ev[i]["_af"].(map[string]any) }
	if a(0)["ArgvTruncated"] != true || a(0)["ArgvBytes"] != float64(2000000) || len(ev[0]["ProcessCommandLine"].(string)) != 4095 {
		t.Errorf("truncated argv: %v", a(0))
	}
	if a(0)["EffectiveUid"] != float64(0) || a(0)["NonUtf8"] != true || ev[0]["FolderPath"] != `/tmp/\xffx (deleted)` || ev[0]["ExecPath"] != `./\xffx` {
		t.Errorf("setuid, deleted, non-UTF-8 image: %v", ev[0])
	}
	if _, has := ev[0]["LoginUid"]; has {
		t.Errorf("unset loginuid must be absent, not 4294967295")
	}
	if a(1)["ArgvUnavailable"] != true || ev[1]["ProcessCommandLine"] != `\xffx` {
		t.Errorf("unreadable argv must fall back to the file name and say so: %v", ev[1])
	}
	if a(2)["ArgvEmpty"] != true || ev[2]["ProcessCommandLine"] != `\xffx` {
		t.Errorf("empty argv must fall back to the file name and say so: %v", ev[2])
	}
}

// TestPanicIsContained: a panic while a record is handled (here inside the output) is counted,
// and the next record is handled as usual. One bad record must not stop the sensor.
func TestPanicIsContained(t *testing.T) {
	s, c := testSensor(t)
	c.panic = true
	feed(t, s, execRec(100, 1, 5e9, 5e9, 1000, "/usr/bin/id", "id"))
	if s.cnt.panics != 1 || s.cnt.decodeErr != 1 {
		t.Fatalf("a panic while handling a record must be counted, got panics=%d decode=%d", s.cnt.panics, s.cnt.decodeErr)
	}
	c.panic = false
	feed(t, s, execRec(101, 1, 6e9, 6e9, 1000, "/usr/bin/id", "id"))
	if len(c.lines) != 1 {
		t.Fatalf("the sensor must keep working after a contained panic")
	}
}

// TestCacheBound: the process cache never holds more than its limit. With running processes
// only, entries are evicted and counted. A process that has exited makes room first and is not
// counted as an eviction.
func TestCacheBound(t *testing.T) {
	c := newCache(4)
	for i := uint32(1); i <= 10; i++ {
		c.put(&Proc{Pid: i, Start: uint64(i)})
	}
	if c.size() != 4 || c.evictions != 6 {
		t.Fatalf("size %d evictions %d, want 4 and 6", c.size(), c.evictions)
	}
	if c.get(10, 10) == nil {
		t.Fatal("the newest entry must survive")
	}
	// exited processes go first and are not counted as evictions
	c2 := newCache(2)
	a, b := &Proc{Pid: 1, Start: 1}, &Proc{Pid: 2, Start: 2}
	c2.put(a)
	c2.put(b)
	c2.exit(a, 1)
	c2.put(&Proc{Pid: 3, Start: 3})
	if c2.evictions != 0 || c2.get(1, 1) != nil || c2.get(2, 2) == nil {
		t.Fatalf("an exited process should have made room: evictions %d", c2.evictions)
	}
}

// bigEvent is an event far too large for any syslog message: long paths, a long command line
// with characters that grow when they are escaped, bytes that are not UTF-8, and a large
// AdditionalFields.
func bigEvent() *Event {
	e := &Event{}
	e.S("TimeGenerated", "2026-11-22T00:00:00.000Z")
	e.S("DeviceName", "host")
	e.S("DeviceId", "id")
	e.S("SensorBootId", "b-1")
	e.S("SensorVersion", sensorVersion)
	e.S("ActionType", "ProcessCreated")
	e.rid = len(e.f)
	e.I("ReportId", 7)
	e.S("FolderPath", "/"+strings.Repeat("d/", 2000))
	e.S("ProcessCommandLine", strings.Repeat("ü;x ", 3000))
	e.S("InitiatingProcessCommandLine", strings.Repeat("\xff", 3000))
	e.S("AdditionalFields", `{"K":"`+strings.Repeat("v", 5000)+`"}`)
	return e
}

// TestSyslogFit: for every size limit the syslog message fits, is still valid JSON and keeps
// the columns that identify the event, and the event itself is left as it was for the other
// outputs. A limit too small for those columns is refused at start, and a host name that would
// break the header is cleaned.
func TestSyslogFit(t *testing.T) {
	for _, max := range []int{480, 1024, 2048, 8000, 65000} {
		s := &syslogSink{network: "udp", max: max, host: "host", pid: 1}
		e := bigEvent()
		before := string(render(nil, e, false))
		b := s.fit(s.header(time.Unix(1790000000, 0)), e)
		if len(b) > max {
			t.Errorf("max %d: message is %d bytes", max, len(b))
		}
		i := bytes.IndexByte(b, '{')
		var m map[string]any
		if err := json.Unmarshal(b[i:], &m); err != nil {
			t.Errorf("max %d: payload is not JSON: %v", max, err)
		}
		if m["ReportId"] != float64(7) || m["ActionType"] != "ProcessCreated" {
			t.Errorf("max %d: identifying columns lost: %v", max, m)
		}
		if after := string(render(nil, e, false)); after != before {
			t.Errorf("max %d: the syslog sink changed the event the other sinks still have to write", max)
		}
	}
	if _, err := newSyslogSink("udp:127.0.0.1:9", 100, "h", 64); err == nil {
		t.Error("a syslog limit too small for the identifying columns must be refused")
	}
	s, err := newSyslogSink("udp:127.0.0.1:9", 8000, "bad host\nna;me", 64)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(s.host, " \n;") {
		t.Errorf("host name %q would break the syslog header or lose a character in Log Analytics", s.host)
	}
	if h := string(s.header(time.Unix(0, 0))); strings.Contains(h, ";") {
		t.Errorf("syslog header %q contains a semicolon", h)
	}
}

// A full disk, on one file: writes fail for a while, then work again. RLIMIT_FSIZE stands in
// for the disk: past the limit a write fails, and raising the limit is space coming back.
// Nothing in the test touches the sink in between: it has to recover by itself, count exactly
// the events that did not make it, and keep the file one event per line.
func TestFileSinkFullDisk(t *testing.T) {
	var old syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &old); err != nil {
		t.Skip("no RLIMIT_FSIZE")
	}
	signal.Ignore(syscall.SIGXFSZ) // otherwise the kernel's signal for "file too large" ends the test binary
	defer signal.Reset(syscall.SIGXFSZ)
	e := &Event{}
	e.S("ActionType", "X")
	e.I("ReportId", 1)
	line := string(render(nil, e, false)) + "\n"
	now := time.Now().UTC()
	// room: how many bytes beyond the first event fit before "the disk is full"
	for _, c := range []struct {
		room      int
		lost      int64
		wantLines []string // g: a good line, t: a torn one
	}{
		{10, 3, []string{"g", "t", "g"}},                  // none of the three fits
		{len(line) + 10, 2, []string{"g", "g", "t", "g"}}, // one fits, the next is torn
		{2 * len(line), 1, []string{"g", "g", "g", "g"}},  // two fit exactly: nothing torn
		{0, 3, []string{"g", "g"}},                        // not a byte fits
	} {
		dir := t.TempDir()
		if err := prepareDir(dir+"/out", -1); err != nil {
			t.Fatal(err)
		}
		s, err := newFileSink(dir+"/out", 0)
		if err != nil {
			t.Fatal(err)
		}
		if s.Write(e, now) != nil || s.Flush() != nil {
			t.Fatal("first write failed")
		}
		limit := syscall.Rlimit{Cur: uint64(len(line) + c.room), Max: old.Max}
		if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
			t.Skip("cannot lower RLIMIT_FSIZE")
		}
		for i := 0; i < 3; i++ {
			s.Write(e, now)
		}
		failed := s.Flush()
		syscall.Setrlimit(syscall.RLIMIT_FSIZE, &old) // space is back
		if failed == nil {
			t.Fatalf("room %d: the write past the limit should have failed", c.room)
		}
		if s.Lost() != c.lost {
			t.Errorf("room %d: %d events did not reach the file, the sink counted %d", c.room, c.lost, s.Lost())
		}
		if s.Write(e, now) != nil || s.Flush() != nil {
			t.Fatalf("room %d: the sink did not recover when space came back", c.room)
		}
		s.Close()
		b, _ := os.ReadFile(dir + "/out/events-" + now.Format("2006010215") + ".json")
		lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
		var got []string
		for _, l := range lines {
			if l+"\n" == line {
				got = append(got, "g")
			} else {
				got = append(got, "t")
			}
		}
		if strings.Join(got, "") != strings.Join(c.wantLines, "") {
			t.Errorf("room %d: file holds %v (%q), want %v", c.room, got, lines, c.wantLines)
		}
		if s.Lost() != c.lost {
			t.Errorf("room %d: recovery changed the loss count to %d", c.room, s.Lost())
		}
	}
}

// A device that never has room: every event is counted, none is silently kept forever.
func TestFileSinkNeverRoom(t *testing.T) {
	full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Skip("/dev/full not available")
	}
	defer full.Close()
	now := time.Now().UTC()
	s := &fileSink{f: full, hour: now.Format("2006010215"), hourNum: now.Unix() / 3600}
	e := &Event{}
	e.S("ActionType", "X")
	for round := 1; round <= 3; round++ {
		for i := 0; i < 5; i++ {
			s.Write(e, now)
		}
		if s.Flush() == nil {
			t.Fatal("flushing to a full device must fail")
		}
		if s.Lost() != int64(5*round) || s.LastErr() == nil {
			t.Fatalf("round %d: lost %d, want %d", round, s.Lost(), 5*round)
		}
	}
}

// TestPrepareDirRefusesSharedDirectories: the output directory has to be the sensor's own.
// Directories that group or others can write and a symbolic link are refused. Inside a good
// directory, something under the name of the hourly file that is not a regular file of this
// user (a FIFO with or without a reader, a file of another user) is refused, without waiting.
func TestPrepareDirRefusesSharedDirectories(t *testing.T) {
	d := t.TempDir()
	for _, mode := range []os.FileMode{0o777, 0o775, 0o757} {
		p := d + "/m" + mode.String()
		if err := os.Mkdir(p, 0o700); err != nil {
			t.Fatal(err)
		}
		os.Chmod(p, mode)
		if err := prepareDir(p, -1); err == nil {
			t.Errorf("a directory with mode %o was accepted", mode)
		}
	}
	link := d + "/link"
	os.Symlink(d, link)
	if err := prepareDir(link, -1); err == nil {
		t.Error("a symlink was accepted as the output directory")
	}
	ok := d + "/ok"
	if err := prepareDir(ok, -1); err != nil {
		t.Errorf("a fresh private directory was refused: %v", err)
	}
	// a file that is not ours (a FIFO here) in place of the hourly file is refused, not written to
	fs, err := newFileSink(ok, 0)
	if err != nil {
		t.Fatal(err)
	}
	hour := time.Now().UTC().Format("2006010215")
	fifo := ok + "/events-" + hour + ".json"
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("cannot create a FIFO here")
	}
	try := func(what string) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- fs.rotate(hour) }()
		select {
		case err := <-done:
			if err == nil {
				t.Errorf("%s was accepted as the events file", what)
			}
		case <-time.After(3 * time.Second):
			t.Errorf("opening the events file blocked on %s", what)
		}
	}
	try("a FIFO nobody reads")
	rd, err := syscall.Open(fifo, syscall.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer syscall.Close(rd)
	try("a FIFO with a reader") // now the open succeeds: only the file-type check stands in the way
	if os.Geteuid() == 0 {
		os.Remove(fifo)
		os.WriteFile(fifo, nil, 0o640)
		os.Chown(fifo, 65534, -1)
		try("a file that belongs to another user")
	}
}

// TestISOTime: the hand-written time formatter gives the same text as Go's own for ordinary
// times, the last moment of a year, a time in another zone, and years that do not fit four
// digits.
func TestISOTime(t *testing.T) {
	for _, ts := range []time.Time{time.Unix(0, 0), time.Unix(1790000000, 123456789), time.Unix(1790000000, 999999999),
		time.Date(2026, 12, 31, 23, 59, 59, 999e6, time.UTC), time.Date(2028, 2, 29, 0, 0, 0, 1e6, time.FixedZone("x", -5*3600)),
		time.Date(1, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC), time.Date(12345, 1, 1, 0, 0, 0, 0, time.UTC)} {
		if got, want := isoTime(ts), ts.UTC().Format(isoLayout); got != want {
			t.Errorf("isoTime(%v) = %q, want %q", ts, got, want)
		}
	}
}

// TestHasAny: the needle test in front of a redaction rule. A rule without needles always runs.
func TestHasAny(t *testing.T) {
	if !hasAny("anything", nil) {
		t.Error("a rule without needles must always run")
	}
	if hasAny("curl -u x", []string{"--password", "token"}) || !hasAny("x --password=y", []string{"--password", "token"}) {
		t.Error("needle matching is wrong")
	}
}

// TestHasherSkips: a file is hashed only while it is still the file the kernel executed. A
// changed size, another inode at the path and a network file system each give no hash. Neither
// does a second whose byte budget is used up; the next second hashes again.
func TestHasherSkips(t *testing.T) {
	d := t.TempDir()
	p := d + "/bin"
	os.WriteFile(p, []byte("hello"), 0o755)
	var st syscall.Stat_t
	syscall.Stat(p, &st)
	ino := inoInfo{Ino: st.Ino, Size: 5, Dev: kernelDev(st.Dev), Nlink: 1, Magic: 0xef53}
	h := newHasher(true)
	const want = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
	if got := h.sum(p, ino); got != want {
		t.Fatalf("hash = %q", got)
	}
	changed := ino
	changed.Size = 6 // the file is not the size it had when it was executed
	if got := h.sum(p, changed); got != "" {
		t.Error("a file that changed since exec was hashed")
	}
	other := ino
	other.Ino++
	if got := h.sum(p, other); got != "" {
		t.Error("a different inode at the same path was hashed")
	}
	remote := ino
	remote.Magic = 0x6969
	if got := h.sum(p, remote); got != "" {
		t.Error("a file on NFS was read on the event path")
	}
	h2 := newHasher(true)
	h2.now = func() int64 { return 42 }
	h2.window, h2.budget = 42, 4 // one byte short for this file, in this second
	if got := h2.sum(p, ino); got != "" || h2.Skipped != 1 {
		t.Error("the hashing budget was ignored")
	}
	h2.now = func() int64 { return 43 } // a new second, a new budget
	if got := h2.sum(p, ino); got != want {
		t.Error("the budget did not refill")
	}
}

// TestRedactionCorpusAndPrefilter: the embedded corpus passes under Go's regular expressions,
// and the pre-filter is an optimization and nothing else: with it and without it the result
// is the same for every line of the corpus, for the same line in upper case, inside other
// text and doubled, and for every string of nasty.
func TestRedactionCorpusAndPrefilter(t *testing.T) {
	r, err := newRedactor(true)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, bad, msgs := r.selftest(); bad != 0 {
		t.Fatalf("redaction corpus: %v", msgs)
	}
	off, _ := newRedactor(true)
	off.prefilter = false
	var lines []string
	for _, c := range r.corpus.Positive {
		lines = append(lines, c[0], strings.ToUpper(c[0]), "x "+c[0]+" y", c[0]+c[0])
	}
	lines = append(lines, r.corpus.Negative...)
	lines = append(lines, nasty...)
	for _, l := range lines {
		if a, b := r.apply(l), off.apply(l); a != b {
			t.Errorf("the needle pre-filter changed the result for %q: %q vs %q", l, a, b)
		}
	}
}

// The heartbeat is decided when a statistics frame arrives. A frame that arrives a moment
// before the interval is over must produce it (or the heartbeat slips by a whole frame);
// a frame that is clearly early must not.
func TestHeartbeatDueWithSlack(t *testing.T) {
	s, c := testSensor(t)
	s.beatEvery = time.Minute
	t0 := s.lastBeat
	frame := make([]byte, (4+YE_ST_MAX)*8)
	beats := func() int {
		n := 0
		for _, e := range c.events(t) {
			if e["ActionType"] == "SensorHeartbeat" {
				n++
			}
		}
		return n
	}
	if s.onStats(frame, t0.Add(59*time.Second)); beats() != 0 {
		t.Fatal("a heartbeat a full second before it was due")
	}
	if s.onStats(frame, t0.Add(time.Minute-3*time.Millisecond)); beats() != 1 {
		t.Fatal("a statistics frame 3 ms before the interval ended did not produce the heartbeat")
	}
	if s.onStats(frame, t0.Add(time.Minute+time.Second)); beats() != 1 {
		t.Fatal("a second heartbeat one second after the first")
	}
	if s.onStats(frame, t0.Add(2*time.Minute)); beats() != 2 {
		t.Fatal("no heartbeat one interval after the first")
	}
}

// TestStatsFrame: loss accounting from the kernel's counters. A clean frame writes nothing. A
// frame with new drops writes one SensorDropped per reason, with the right count. The same
// numbers again write nothing. A counter the kernel would not report is not turned into loss
// and shows as -1 in the heartbeat. A frame that is too short is a decode error.
func TestStatsFrame(t *testing.T) {
	s, c := testSensor(t)
	frame := func(unacct, misses uint64, set map[int]uint64) []byte {
		b := make([]byte, (4+YE_ST_MAX)*8)
		le.PutUint64(b[0:], 4096)
		le.PutUint64(b[8:], 8<<20)
		le.PutUint64(b[16:], misses)
		le.PutUint64(b[24:], unacct)
		for k, v := range set {
			le.PutUint64(b[32+k*8:], v)
		}
		return b
	}
	now := time.Unix(1790000000, 0)
	s.onStats(frame(0, 0, map[int]uint64{YE_ST_SUBMIT + YE_K_EXEC: 10}), now)
	if len(c.lines) != 0 {
		t.Fatalf("a clean stats frame produced %d event(s)", len(c.lines))
	}
	s.onStats(frame(3, ^uint64(0), map[int]uint64{YE_ST_DROP + YE_K_FILE_CREATE: 5, YE_ST_RATE + YE_K_FILE_DELETE: 2, YE_ST_NOOWNER: 1}), now)
	got := map[string]float64{}
	for _, e := range c.events(t) {
		a := e["_af"].(map[string]any)
		got[a["Reason"].(string)] = a["Count"].(float64)
	}
	want := map[string]float64{"ring_full": 5, "rate_limit": 2, "no_owner": 1, "unaccounted": 3}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("SensorDropped %s: got %v want %v (all: %v)", k, got[k], v, got)
		}
	}
	if _, has := got["recursion"]; has || !s.missUnknown {
		t.Errorf("an unavailable recursion counter must not be reported as loss")
	}
	c.lines = nil
	s.onStats(frame(3, ^uint64(0), map[int]uint64{YE_ST_DROP + YE_K_FILE_CREATE: 5, YE_ST_RATE + YE_K_FILE_DELETE: 2, YE_ST_NOOWNER: 1}), now)
	if len(c.lines) != 0 {
		t.Fatalf("unchanged counters must not be reported twice")
	}
	s.heartbeat("interval", now)
	hb := c.events(t)[0]["_af"].(map[string]any)
	if hb["RecursionMisses"] != float64(-1) || hb["Unaccounted"] != float64(3) || hb["KernelDropped"] != float64(5) {
		t.Errorf("heartbeat counters: %v", hb)
	}
	// With programs that can be preempted the number is an upper bound: told, and not called a loss.
	s.missUnknown, s.missAtMost, c.lines = false, true, nil
	s.onStats(frame(3, 7, map[int]uint64{YE_ST_DROP + YE_K_FILE_CREATE: 5, YE_ST_RATE + YE_K_FILE_DELETE: 2, YE_ST_NOOWNER: 1}), now)
	if len(c.lines) != 0 {
		t.Errorf("an upper bound was reported as loss: %s", c.lines)
	}
	s.heartbeat("interval", now)
	hb = c.events(t)[0]["_af"].(map[string]any)
	if _, has := hb["RecursionMisses"]; has || hb["RecursionMissesAtMost"] != float64(7) {
		t.Errorf("heartbeat counters: %v", hb)
	}
	if s.onStats(make([]byte, 10), now); s.cnt.decodeErr != 1 {
		t.Errorf("a short stats frame must be a decode error")
	}
}
