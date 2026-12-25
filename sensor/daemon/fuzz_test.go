// fuzz_test.go: fuzz targets for everything that reads bytes the daemon does not control:
// records from the kernel, strings from processes, the messages of ye-kern, the heartbeat the
// doctor reads from a file. Run as ordinary tests they replay their seed inputs; with
// "go test -fuzz NAME" they generate new ones.

package main

import (
	"bytes"
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// mustIP parses a test address into 16 bytes.
func mustIP(t testing.TB, s string) []byte {
	t.Helper()
	ip := net.ParseIP(s)
	if ip == nil {
		t.Fatalf("bad test address %q", s)
	}
	return ip.To16()
}

// seedRecords is one well-formed record of every kind, plus the awkward ones.
func seedRecords() [][]byte {
	v4 := []byte{127, 0, 0, 1}
	notice := func(code, about byte) []byte {
		return newRec(YE_K_NOTICE, 0, 6e9, 100, 5e9, 0).field(YE_F_NOTICE, []byte{code, 0, 0, 0, about, 0, 0, 0}).bytes()
	}
	return [][]byte{
		execRec(100, 1, 5e9, 5e9, 1000, "/usr/bin/bash", "bash", "-c", "echo hi; id"),
		newRec(YE_K_EXEC, 0, 5e9, 101, 5e9, 1000).ids(1, 1000, 4, credSet{}).bytes(), // the program had ended before its file could be asked for
		execRec(101, 100, 6e9, 6e9, 0, "/usr/bin/curl", "curl", "--password=TelemetrySecret123", "bad\xff\xfe", ""),
		newRec(YE_K_EXEC, YE_FL_ARGV_TRUNC|YE_FL_UFAULT, 5e9, 7, 5e9, 0).path(YE_F_EXE_PATH, "/memfd:x", YE_PF_PSEUDO).bytes(),
		newRec(YE_K_SNAP, YE_FL_KTHREAD, 1e9, 2, 1e9, 0).field(YE_F_COMM, []byte("kthreadd\x00\x00\x00\x00\x00\x00\x00\x00")).bytes(),
		newRec(YE_K_SNAP, YE_FL_NOARGV, 1e9, 1, 1e9, 0).path(YE_F_EXE_PATH, "/usr/lib/systemd/systemd", 0).bytes(),
		newRec(YE_K_FORK, 0, 6e9, 100, 5e9, 1000).proc(YE_F_CHILD, 200, 100, 6e9).bytes(),
		newRec(YE_K_EXIT, 0, 9e9, 100, 5e9, 1000).u32(YE_F_EXIT, 9).bytes(),
		newRec(YE_K_FILE_CREATE, YE_FL_COMPAT, 8e9, 100, 5e9, 1000).ino(YE_F_PATH_INO, 9, 0, 1, 0xef53, 0o100640).path(YE_F_PATH, "/tmp/new\nline", YE_PF_TRUNC).bytes(),
		newRec(YE_K_FILE_DELETE, 0, 8e9, 100, 5e9, 1000).u32(YE_F_MODE, 0).str(YE_F_UPATH, "../x").path(YE_F_BASE, "/home/alice", 0).path(YE_F_ROOT, "/srv/jail", 0).bytes(),
		newRec(YE_K_FILE_DELETE, YE_FL_UFAULT, 8e9, 100, 5e9, 1000).str(YE_F_UPATH, "").bytes(),
		newRec(YE_K_FILE_RENAME, 0, 8e9, 100, 5e9, 1000).str(YE_F_UPATH, "/a").str(YE_F_UPATH2, "b").path(YE_F_BASE2, "/tmp", 0).bytes(),
		newRec(YE_K_FILE_CHMOD, 0, 8e9, 100, 5e9, 1000).u32(YE_F_MODE, 0o4755).path(YE_F_PATH, "/usr/local/bin/x", 0).bytes(),
		newRec(YE_K_FILE_CREATE, YE_FL_UNNAMED, 8e9, 100, 5e9, 1000).ino(YE_F_PATH_INO, 77, 0, 0, 0xef53, 0o100600).path(YE_F_PATH, "/tmp/#77", 0).bytes(),
		newRec(YE_K_FILE_LINK, YE_FL_FILTERED, 8e9, 100, 5e9, 1000).str(YE_F_UPATH, "/proc/self/fd/3").str(YE_F_UPATH2, "payload").path(YE_F_BASE2, "/dev/shm", 0).bytes(),
		newRec(YE_K_FILE_SYMLINK, 0, 8e9, 100, 5e9, 1000).str(YE_F_NAME, "../../etc/shadow").str(YE_F_UPATH, "/tmp/innocent.txt").bytes(),
		newRec(YE_K_TCP_CONNECT, 0, 8e9, 100, 5e9, 1000).sock(2, 40000, 443, v4, v4).u32(YE_F_ERR, 0).bytes(),
		newRec(YE_K_TCP_FAIL, 0, 8e9, 100, 5e9, 1000).sock(10, 0, 443, make([]byte, 16), make([]byte, 16)).u32(YE_F_ERR, 111).bytes(),
		newRec(YE_K_TCP_LISTEN, 0, 8e9, 100, 5e9, 1000).sock(2, 22, 0, v4, v4).bytes(),
		newRec(YE_K_TCP_ACCEPT, 0, 8e9, 100, 5e9, 1000).sock(2, 22, 50000, v4, v4).bytes(),
		newRec(YE_K_MEMFD, 0, 8e9, 100, 5e9, 1000).u32(YE_F_FLAGS, 1).path(YE_F_PATH, "/memfd:payload", YE_PF_PSEUDO).bytes(),
		newRec(YE_K_MEMFD, YE_FL_OBJ_MISMATCH, 8e9, 100, 5e9, 1000).u32(YE_F_FLAGS, 1).bytes(),
		newRec(YE_K_PTRACE, 0, 8e9, 100, 5e9, 1000).u32(YE_F_TARGET, 7).u32(YE_F_REQUEST, 16).proc(YE_F_PROC, 101, 101, 6e9).bytes(),
		newRec(YE_K_PTRACE, 0, 8e9, 100, 5e9, 1000).u32(YE_F_TARGET, 0).u32(YE_F_REQUEST, 0).bytes(),
		newRec(YE_K_CRED, 0, 8e9, 100, 5e9, 0).field(YE_F_CREDS, make([]byte, 32)).bytes(),
		newRec(YE_K_BPF_LOAD, 0, 8e9, 100, 5e9, 0).field(YE_F_PROG, []byte{7, 0, 0, 0, 1, 0, 0, 0}).str(YE_F_NAME, "yetest").bytes(),
		newRec(YE_K_KMOD, 0, 8e9, 100, 5e9, 0).str(YE_F_NAME, "dummy").bytes(),
		notice(YE_N_RATE_LIMIT, YE_K_FILE_CREATE), notice(YE_N_SKIPPED, YE_SC_UNLINK), notice(YE_N_MISMATCH, YE_K_TCP_ACCEPT),
	}
}

// FuzzRecord: any bytes that arrive as a record either fail to parse or are handled without
// a panic, and everything the sensor then writes is one line of valid JSON whose
// AdditionalFields is valid JSON too.
func FuzzRecord(f *testing.F) {
	for _, r := range seedRecords() {
		f.Add(r)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) >= 2 && len(data) <= 0xffff { // let the fuzzer reach past the length check
			data = append([]byte(nil), data...)
			le.PutUint16(data[0:], uint16(len(data)))
		}
		s, c := testSensor(t)
		feed(t, s, execRec(100, 1, 5e9, 5e9, 1000, "/usr/bin/bash", "bash")) // a known actor for half the inputs
		c.lines = nil
		var r Record
		if parseRecord(data, &r) != nil {
			return
		}
		s.handle(&r)
		if s.cnt.panics != 0 {
			t.Fatalf("a record made a handler panic")
		}
		for _, l := range c.lines {
			var m map[string]any
			if err := json.Unmarshal(l, &m); err != nil {
				t.Fatalf("output is not JSON: %v: %q", err, l)
			}
			if !utf8.Valid(l) || bytes.ContainsAny(l, "\n\r\x00") {
				t.Fatalf("output line is not clean: %q", l)
			}
			if af, ok := m["AdditionalFields"].(string); ok && !json.Valid([]byte(af)) {
				t.Fatalf("AdditionalFields is not JSON: %q", af)
			}
			for _, k := range []string{"TimeGenerated", "DeviceName", "ActionType", "ReportId", "SensorBootId"} {
				if _, ok := m[k]; !ok {
					t.Fatalf("event without %s: %q", k, l)
				}
			}
			for _, k := range []string{"FolderPath", "InitiatingProcessFolderPath", "PreviousFolderPath"} {
				a, _ := m["AdditionalFields"].(string)
				// "unknown" stands for a program that had ended before its file could be asked for. The
				// event about that program says so; one that only names it as the actor need not.
				gone := m[k] == unknown && (k == "InitiatingProcessFolderPath" || strings.Contains(a, "ImageUnavailable"))
				if v, ok := m[k].(string); ok && !gone && !strings.HasPrefix(v, "/") && !strings.Contains(a, "PathUnresolved") &&
					!strings.HasPrefix(v, ".../") {
					t.Fatalf("%s is not absolute and not marked unresolved: %q", k, l)
				}
			}
		}
	})
}

// FuzzJSONString: the encoder's guarantees hold for every string.
func FuzzJSONString(f *testing.F) {
	for _, s := range nasty {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) { checkJSONString(t, s) })
}

// FuzzSyslogFit: a syslog message never exceeds the limit and is always valid JSON, whatever
// is in the event, and the event itself is left alone.
func FuzzSyslogFit(f *testing.F) {
	f.Add("cmd --flag", "/a/b", `{"k":1}`, uint16(600))
	f.Add(strings.Repeat("ü;", 4000), strings.Repeat("/d", 3000), strings.Repeat("x", 9000), uint16(480))
	f.Fuzz(func(t *testing.T, cmd, path, extra string, max uint16) {
		limit := 480 + int(max)%8000
		s := &syslogSink{network: "udp", max: limit, host: "host", pid: 1}
		e := &Event{}
		e.S("TimeGenerated", "2026-11-22T00:00:00.000Z")
		e.S("DeviceName", "host")
		e.S("DeviceId", "id")
		e.S("SensorBootId", "b-1")
		e.S("SensorVersion", sensorVersion)
		e.S("ActionType", "ProcessCreated")
		e.I("ReportId", 7)
		e.S("FolderPath", path)
		e.S("ProcessCommandLine", cmd)
		e.S("FileName", extra) // a column the size guard does not know about
		e.S("AdditionalFields", extra)
		before := string(render(nil, e, false))
		b := s.fit(s.header(time.Unix(1790000000, 0)), e)
		if len(b) > limit {
			t.Fatalf("message of %d bytes with a limit of %d", len(b), limit)
		}
		i := bytes.IndexByte(b, '{')
		if i < 0 || !json.Valid(b[i:]) {
			t.Fatalf("payload is not JSON: %q", b)
		}
		for _, c := range b {
			if c < 0x20 || c > 0x7e {
				t.Fatalf("byte %#x in a syslog message", c)
			}
		}
		if string(render(nil, e, false)) != before {
			t.Fatal("the event was modified")
		}
	})
}

// plant is every way redaction knows to give a secret on a command line. The S at the end of the
// last argument stands for the secret.
var plant = [][]string{
	{"app", "--password", "S"}, {"app", "--PASSWD", "S"}, {"app", "--passphrase", "S"}, {"app", "--pass", "S"}, {"app", "--pwd", "S"},
	{"app", "--secret", "S"}, {"app", "--client-secret", "S"}, {"app", "--token", "S"}, {"app", "--access_token", "S"}, {"app", "--api-key", "S"},
	{"app", "--apikey", "S"}, {"app", "--access-key", "S"}, {"app", "--secret-key", "S"}, {"app", "--db-password", "S"}, {"app", "-token", "S"},
	{"keytool", "-storepass", "S"}, {"keytool", "-keypass", "S"}, {"app", "--password=S"}, {"app", "-token=S"}, {"app", "--api-key=S"},
	{"env", "DB_PASSWORD=S"}, {"env", "x_token_2=S"}, {"env", "MYSQL_PWD=S"}, {"env", "DB_PASS=S"}, {"env", "GPG_PASSPHRASE=S"}, {"env", "API_KEY=S"},
	{"curl", "-u", "u:S"}, {"curl", "-uu:S"}, {"curl", "-su", "u:S"}, {"curl", "-U", "u:S"}, {"curl", "--user", "u:S"}, {"curl", "--user=u:S"},
	{"curl", "--proxy-user", "u:S"}, {"curl", "--oauth2-bearer", "S"}, {"curl", "-H", "Authorization: Bearer S"}, {"curl", "-H", "X-Auth-Token: S"},
	{"mysql", "-pS"}, {"mariadb-dump", "-pS"}, {"sudo", "mysql", "-pS"}, {"sshpass", "-p", "S"}, {"sshpass", "-v", "-pS"}, {"openssl", "enc", "-k", "S"},
	{"openssl", "rsa", "-passin", "pass:S"}, {"openssl", "rsa", "-passout", "pass:S"}, {"redis-cli", "-a", "S"}, {"docker", "login", "-p", "S"},
}

// checkRedact holds what is true of every command line: the result is never longer than three
// times the line, and what has been replaced stays as it is when the result is redacted again
// with its arguments known or not.
func checkRedact(t *testing.T, r *redactor, args []byte, exe string, truncated bool) string {
	t.Helper()
	line, _, _ := joinArgv(args, true, truncated)
	out := r.command(line, args, exe, truncated)
	if len(out) > 3*len(line)+32 {
		t.Fatalf("redaction grew %d bytes into %d", len(line), len(out))
	}
	text := r.apply(line)
	if len(text) > 3*len(line)+32 {
		t.Fatalf("redaction grew %d bytes into %d", len(line), len(text))
	}
	if again := r.apply(text); again != text {
		t.Fatalf("not the same the second time: %q, %q, %q", line, text, again)
	}
	return out
}

// FuzzRedact: whatever a command line holds, redaction does not panic and keeps to the rules in
// checkRedact, and a secret behind each known flag, name or header is gone, whatever it is made
// of and whatever stands in front of it and after it.
func FuzzRedact(f *testing.F) {
	r := newTestRedactor(f)
	for _, l := range [][]redactCase{r.rules.Positive, r.rules.PositiveArgs, r.rules.Negative} {
		for _, c := range l {
			f.Add(area(c.Args...), "x y", uint8(0))
			f.Add([]byte(c.Line), "pa'ss", uint8(1))
		}
	}
	for i := range plant {
		f.Add([]byte("sh\x00-c\x00a \"b 'c"), "corr\"ect ho'rse", uint8(i))
	}
	for _, line := range hostile() {
		f.Add([]byte(line), line[:40], uint8(2))
		f.Add([]byte("sh\x00-c\x00"+line), "x", uint8(3))
	}
	f.Fuzz(func(t *testing.T, args []byte, secret string, n uint8) {
		checkRedact(t, r, args, "", false)
		checkRedact(t, r, args, "bash", true)

		// The planted one: marked, so that it can be told from the rest of the line. The marks
		// keep it from looking like a flag, an empty value, a path or a version, which stay.
		secret = "q7" + strings.ReplaceAll(secret, "\x00", "") + "7q"
		p := plant[int(n)%len(plant)]
		var with []string
		for i, a := range p {
			if i == len(p)-1 {
				a = strings.TrimSuffix(a, "S") + secret
			}
			with = append(with, a)
		}
		if strings.Contains(string(args), "q7") || strings.Contains(string(args), "7q") {
			return
		}
		for _, line := range [][]byte{area(with...), append(area(with...), args...)} {
			if out := checkRedact(t, r, line, "", false); strings.Contains(out, "q7") || strings.Contains(out, "7q") {
				t.Fatalf("%q in %q is still in %q", secret, line, out)
			}
		}
	})
}

// FuzzHello: whatever arrives as ye-kern's hello or as its last word, the daemon does not
// panic, the module lists stay within the known modules, and the event types reported as
// missing come from the table and from nowhere else.
func FuzzHello(f *testing.F) {
	f.Add([]byte(`{"kern":"0.4.0","abi":3,"release":"6.8.0","active":"process,network","snapshot":"lite","missing":{"ye_sys_exit":"no task storage"}}`))
	f.Add([]byte(`{"active":"process","missing":{"ye_tcp_state":"x","ye_kmod":"y"},"skipped":{"ye_kmod":"kernel has no module support"}}`))
	f.Add([]byte(`{"code":11,"reason":"cannot run on this kernel: the kernel has no BTF","hint":"rebuild"}`))
	f.Add([]byte(`{"active":5,"missing":[1,2],"snapshot":{}}`))
	f.Add([]byte(`[]`))
	f.Add([]byte{0xff, '{', '"'})
	known := map[string]bool{"process": true, "file": true, "network": true, "kernel": true, "logon": true}
	inTable := map[string]bool{}
	for i := range actionTable {
		inTable[actionTable[i].name] = true
	}
	old := lg.level.Swap(lvError) // the warnings about a degraded sensor are not the subject here
	f.Cleanup(func() { lg.level.Store(old) })
	f.Fuzz(func(t *testing.T, data []byte) {
		s := &Sensor{asked: "process,file,network,kernel", modules: "process,file,network,kernel"}
		s.onHello(data)
		s.onFatal(data)
		if !strings.HasPrefix(s.modules, "process") {
			t.Fatalf("modules %q do not start with process", s.modules)
		}
		for _, m := range strings.Split(s.modules+","+s.missing, ",") {
			if m != "" && !known[m] {
				t.Fatalf("unknown module %q (running %q, missing %q)", m, s.modules, s.missing)
			}
		}
		for _, a := range strings.Split(s.missingActions, ",") {
			if a != "" && !inTable[a] {
				t.Fatalf("event type %q is reported as missing and is not in the table", a)
			}
		}
		if s.missingActions != "" && s.missingProgs == "" {
			t.Fatalf("event types %q missing without a missing program", s.missingActions)
		}
		if s.kernErr != nil && s.kernErr.Reason == "" {
			t.Fatal("a last word without a reason was kept")
		}
		if len(s.hello) >= 8192 {
			t.Fatalf("a hello of %d bytes was kept", len(s.hello))
		}
	})
}

// FuzzKernelVersion: any release string either is not understood or yields a sane version.
func FuzzKernelVersion(f *testing.F) {
	for _, s := range []string{"6.8.0-31-generic", "5.10.0-28-amd64", "4.18.0-553.el8_10.x86_64", "7.0", "6", "", "5.x", "999999999999999999999.1", "6.-1", "\x00.\x00"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, release string) {
		major, minor, ok := kernelVersion(release)
		if ok && (major < 2 || major > 99 || minor < 0) {
			t.Fatalf("kernelVersion(%q) = %d.%d", release, major, minor)
		}
		if !ok && (major != 0 || minor != 0) {
			t.Fatalf("kernelVersion(%q) is not understood and still returns %d.%d", release, major, minor)
		}
	})
}

// FuzzRelay: whatever ye-kern (or libbpf through it) writes to stderr, the relay ends when
// the stream ends, and every line it passes on is one line of bounded length.
func FuzzRelay(f *testing.F) {
	f.Add([]byte("ye-kern: DEGRADED: 1 program(s) asked for are not running\nlibbpf: prog 'ye_exec': relo #1\n"))
	f.Add([]byte(strings.Repeat("x", 9000) + "\nye-kern: after\n"))
	f.Add([]byte("no newline at the end"))
	f.Add([]byte{'\r', '\n', 0, 0xff, '\n'})
	f.Fuzz(func(t *testing.T, data []byte) {
		var buf bytes.Buffer
		old := lg
		lg = newLogger(&buf, false)
		lg.level.Store(lvDebug)
		done := make(chan struct{})
		go relayStderr(bytes.NewReader(data), done)
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("the relay did not end with its input")
		}
		lg.close(2 * time.Second)
		out := buf.String()
		lg = old
		for _, line := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
			if len(line) > 4096+len(" ...")+80 {
				t.Fatalf("a relayed line of %d bytes", len(line))
			}
		}
	})
}

// FuzzHeartbeatFinding: the doctor reads a heartbeat from a file. Whatever is in it, the
// finding is ok or a warning, and what is printed is printable and of bounded length.
func FuzzHeartbeatFinding(f *testing.F) {
	f.Add(`{"Reason":"interval","UptimeSec":120,"Modules":"process,file","ProgramsMissing":"","Snapshot":"full","SelfCheck":"file:ok","KernelDropped":0}`, "2026-11-23T08:00:00Z")
	f.Add(`{"Reason":"start","ProgramsMissing":"ye_sys_exit,ye_kmod","ModulesMissing":"file","Snapshot":"unavailable","SelfChecksFailed":3}`, "not a time")
	f.Add(`{"Reason":{},"UptimeSec":"x","Modules":7,"ProgramsMissing":null}`, "")
	f.Add(`[1,2]`, "2026-11-23T08:00:00Z")
	f.Add("{\"Reason\":\"a\\nb\\u001b[31m\"}", "9999-12-31T23:59:59Z")
	now := time.Date(2026, 11, 23, 8, 5, 0, 0, time.UTC)
	f.Fuzz(func(t *testing.T, af, when string) {
		status, detail, fix, missing, ok := heartbeatFinding(map[string]any{"ActionType": "SensorHeartbeat", "TimeGenerated": when, "AdditionalFields": af}, now)
		if !ok {
			if status != "" || detail != "" || missing != nil {
				t.Fatal("something was said about a heartbeat that could not be read")
			}
			return
		}
		if status != "ok" && status != "warn" {
			t.Fatalf("status %q", status)
		}
		if (status == "warn") != (fix != "") {
			t.Fatalf("status %q with the note %q", status, fix)
		}
		if len(detail) > 600 {
			t.Fatalf("a detail of %d bytes", len(detail))
		}
		for i := 0; i < len(detail); i++ {
			if detail[i] < 0x20 || detail[i] > 0x7e {
				t.Fatalf("byte %#x in what the doctor prints: %q", detail[i], detail)
			}
		}
		if missing != nil {
			missing("ye_sys_exit") // must not panic
		}
	})
}
