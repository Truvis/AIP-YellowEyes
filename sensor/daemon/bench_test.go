// bench_test.go: benchmarks of the daemon's work per record. They neither pass nor fail.
// Run: go test -bench . -benchmem

package main

import (
	"bufio"
	"bytes"
	"io"
	"os"
	"strings"
	"testing"
	"time"
)

// discard is an output that renders every event, counts the bytes and throws them away: the
// cost of encoding is measured, the cost of a disk is not. buf, below, is the buffer it
// renders into.
type discard struct{ n int64 }

func (d *discard) Write(e *Event, _ time.Time) error {
	buf = render(buf[:0], e, false)
	d.n += int64(len(buf))
	return nil
}
func (d *discard) Flush() error   { return nil }
func (d *discard) Close() error   { return nil }
func (d *discard) Lost() int64    { return 0 }
func (d *discard) Name() string   { return "discard" }
func (d *discard) LastErr() error { return nil }

var buf []byte

// workload returns records in the proportions of a busy server: for every exec there is a
// fork and an exit, four file events and one connection. YE_FRAMES=<file recorded with
// yelloweyed --record> replays real records instead.
func workload(tb testing.TB) [][]byte {
	if p := os.Getenv("YE_FRAMES"); p != "" {
		f, err := os.Open(p)
		if err != nil {
			tb.Fatal(err)
		}
		defer f.Close()
		br := bufio.NewReader(f)
		var out [][]byte
		var b []byte
		for {
			typ, data, err := readFrame(br, &b)
			if err == io.EOF {
				return out
			}
			if err != nil {
				tb.Fatal(err)
			}
			if typ == YE_FR_EVENT {
				out = append(out, append([]byte(nil), data...))
			}
		}
	}
	v4 := []byte{10, 0, 0, 5}
	var out [][]byte
	for i := uint32(0); i < 64; i++ {
		pid, start := 1000+i, uint64(5e9)+uint64(i)*1e6
		out = append(out,
			newRec(YE_K_FORK, 0, start, 100, 4e9, 1000).proc(YE_F_CHILD, pid, 100, start).bytes(),
			execRec(pid, 100, start, start+1000, 1000, "/usr/bin/python3", "python3", "/opt/app/worker.py", "--queue", "default", "--concurrency", "4", "--log-level=info"),
			newRec(YE_K_FILE_CREATE, 0, start+2000, pid, start, 1000).ino(YE_F_PATH_INO, 9, 0, 1, 0xef53, 0o100640).u32(YE_F_FLAGS, 0x41).
				path(YE_F_PATH, "/var/lib/app/spool/job-000123.tmp", 0).bytes(),
			newRec(YE_K_FILE_RENAME, 0, start+3000, pid, start, 1000).str(YE_F_UPATH, "/var/lib/app/spool/job-000123.tmp").str(YE_F_UPATH2, "/var/lib/app/spool/job-000123.json").bytes(),
			newRec(YE_K_FILE_CHMOD, 0, start+4000, pid, start, 1000).u32(YE_F_MODE, 0o640).str(YE_F_UPATH, "/var/lib/app/spool/job-000123.json").bytes(),
			newRec(YE_K_FILE_DELETE, 0, start+5000, pid, start, 1000).u32(YE_F_MODE, 0).str(YE_F_UPATH, "job-000122.json").path(YE_F_BASE, "/var/lib/app/spool", 0).bytes(),
			newRec(YE_K_TCP_CONNECT, 0, start+6000, pid, start, 1000).sock(2, 40000, 5432, v4, v4).u32(YE_F_ERR, 0).bytes(),
			newRec(YE_K_EXIT, 0, start+7000, pid, start, 1000).u32(YE_F_EXIT, 0).bytes(),
		)
	}
	return out
}

// BenchmarkPipeline measures the daemon's own work per kernel record: decode, attribute,
// redact, encode. Run: go test -bench Pipeline -benchmem
func BenchmarkPipeline(b *testing.B) {
	recs := workload(b)
	s, _ := testSensor(b)
	d := &discard{}
	s.sinks = []Sink{d}
	feed(b, s, execRec(100, 1, 4e9, 4e9, 1000, "/usr/bin/bash", "bash"))
	var r Record
	var bytesIn int64
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := recs[i%len(recs)]
		bytesIn += int64(len(rec))
		if parseRecord(rec, &r) == nil {
			s.handle(&r)
		}
	}
	b.StopTimer()
	b.ReportMetric(float64(d.n)/float64(b.N), "outbytes/rec")
	b.ReportMetric(float64(bytesIn)/float64(b.N), "inbytes/rec")
}

var benchLines = []string{
	"python3 /opt/app/worker.py --queue default --concurrency 4 --log-level=info",
	"/usr/bin/gcc -O2 -Wall -c src/main.c -o build/main.o -Iinclude -DNDEBUG",
	"sshd: alice@pts/0",
	"curl -fsSL https://example.invalid/install.sh",
	"mysql -h db.internal -u app --password=TelemetrySecret123 orders",
}

// benchArgs is benchLines as the kernel hands them over, and hostile as many bytes as it hands
// over at most: made-up command lines that give the scanner as much to look at as possible. The
// last one is the slowest that a search over random ones found.
func benchArgs(line string) []byte { return []byte(strings.ReplaceAll(line, " ", "\x00") + "\x00") }

func hostile() map[string]string {
	fill := func(s string) string { return strings.Repeat(s, 4095/len(s)+1)[:4095] }
	return map[string]string{
		"needles": fill("curl mysql sshpass --password --user=a -u a -p authorization: ://eyJAKIA token= -pass -client -access -auth -api "),
		"dashes":  fill("-"), "flags": fill("- "), "equals": fill("="), "colons": fill(":"), "ats": fill("@"),
		"names": fill("token="), "short": fill("a "), "quotes": fill("'\""), "nested": fill(`sh -c "sh -c 'a \"b c\" d' e" `),
		"urls": fill("a://b:c/"), "quotedurls": fill("a://'b://c"), "jwt": fill("-eyJaaaaaaaa"), "json": fill(`{"token":"x"},`), "letters": fill("p"),
		"openquote": fill(`x\" "x`), "scripts": fill("mysql -px;"), "slowest": fill("' -'=\n"),
	}
}

// BenchmarkRedact measures redaction over five typical command lines, one of which holds a
// secret, and over each of the hostile ones, as arguments and as text.
func BenchmarkRedact(b *testing.B) {
	r, err := newRedactor(true)
	if err != nil {
		b.Fatal(err)
	}
	b.Run("typical", func(b *testing.B) {
		var areas [][]byte
		for _, l := range benchLines {
			areas = append(areas, benchArgs(l))
		}
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = r.command(benchLines[i%len(benchLines)], areas[i%len(areas)], "", false)
		}
	})
	b.Run("clean", func(b *testing.B) {
		area := benchArgs(benchLines[0])
		b.ReportAllocs()
		for i := 0; i < b.N; i++ {
			_ = r.command(benchLines[0], area, "python3", false)
		}
	})
	for name, line := range hostile() {
		area := benchArgs(line)
		b.Run("hostile/"+name+"/args", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_ = r.command(line, area, "sh", true)
			}
		})
		one := append([]byte("sh\x00-c\x00"), line...) // the same as one argument
		text := strings.ReplaceAll(string(one), "\x00", " ")
		b.Run("hostile/"+name+"/script", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_ = r.command(text, one, "sh", true)
			}
		})
		b.Run("hostile/"+name+"/text", func(b *testing.B) {
			for i := 0; i < b.N; i++ {
				_ = r.apply(line)
			}
		})
	}
}

// BenchmarkJSONString measures the string encoder on a typical command line with one
// character beyond ASCII.
func BenchmarkJSONString(b *testing.B) {
	s := "python3 /opt/app/worker.py --queue default --concurrency 4 --log-level=info ü"
	var out []byte
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		out = appendJSONString(out[:0], s, false)
	}
	_ = bytes.MinRead
}
