// build_test.go: helpers that build kernel records and a sensor that captures its output.
// The builders mirror bpf/ye_abi.h field for field, so the tests need no kernel.
package main

import (
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// rec is a kernel record under construction. Every method appends one field and returns the
// record, so that a test reads as one chained line; bytes() closes it. The offsets are those
// of struct ye_hdr and of the fixed-size structs in ye_abi.h. A change there has to be made
// here as well, or the tests would go on passing against the old format.
type rec struct{ b []byte }

// newRec starts a record: kind, flags, boot-time timestamp, process key and uid.
func newRec(kind uint8, flags uint32, ts uint64, tgid uint32, start uint64, uid uint32) *rec {
	b := make([]byte, hdrSize)
	b[2] = YE_ABI_VERSION
	b[3] = kind
	binary.LittleEndian.PutUint32(b[4:], flags)
	binary.LittleEndian.PutUint64(b[8:], ts)
	binary.LittleEndian.PutUint32(b[16:], tgid)
	binary.LittleEndian.PutUint32(b[20:], tgid)
	binary.LittleEndian.PutUint64(b[24:], start)
	binary.LittleEndian.PutUint32(b[32:], uid)
	return &rec{b}
}

// field appends one field: its 4-byte header (id, length) and the value.
func (r *rec) field(id uint16, v []byte) *rec {
	var h [4]byte
	binary.LittleEndian.PutUint16(h[0:], id)
	binary.LittleEndian.PutUint16(h[2:], uint16(len(v)))
	r.b = append(append(r.b, h[:]...), v...)
	return r
}

// u32 appends a field whose value is one 32-bit number. str, after it, appends one whose value
// is the bytes of a string, without a terminator.
func (r *rec) u32(id uint16, v uint32) *rec {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return r.field(id, b[:])
}

func (r *rec) str(id uint16, s string) *rec { return r.field(id, []byte(s)) }

// path encodes an absolute path the way the kernel walk does: flag byte, then segments leaf first.
func (r *rec) path(id uint16, p string, flags byte) *rec {
	out := []byte{flags}
	segs := strings.Split(strings.Trim(p, "/"), "/")
	for i := len(segs) - 1; i >= 0; i-- {
		if segs[i] == "" {
			continue
		}
		out = append(out, byte(len(segs[i])))
		out = append(out, segs[i]...)
	}
	return r.field(id, out)
}

// ids appends YE_F_IDS (struct ye_ids, 48 bytes): parent, audit login id, audit session,
// padding, and the eight credentials.
func (r *rec) ids(ppid, loginuid, session uint32, creds credSet) *rec {
	b := make([]byte, 48)
	binary.LittleEndian.PutUint32(b[0:], ppid)
	binary.LittleEndian.PutUint32(b[4:], loginuid)
	binary.LittleEndian.PutUint32(b[8:], session)
	for i, c := range creds {
		binary.LittleEndian.PutUint32(b[16+i*4:], c)
	}
	return r.field(YE_F_IDS, b)
}

// ino appends a struct ye_ino field (40 bytes). The device is fixed at 0x800001, the kernel's
// number for major 8, minor 1. The owner ids stay 0.
func (r *rec) ino(id uint16, ino, size uint64, nlink, magic, mode uint32) *rec {
	b := make([]byte, 40)
	binary.LittleEndian.PutUint64(b[0:], ino)
	binary.LittleEndian.PutUint64(b[8:], size)
	binary.LittleEndian.PutUint32(b[16:], 0x800001)
	binary.LittleEndian.PutUint32(b[20:], nlink)
	binary.LittleEndian.PutUint32(b[24:], magic)
	binary.LittleEndian.PutUint32(b[28:], mode)
	return r.field(id, b)
}

// proc appends a struct ye_child field: a process id, a second number (the parent or the
// thread id, depending on the field) and a start time.
func (r *rec) proc(id uint16, tgid, tid uint32, start uint64) *rec {
	b := make([]byte, 16)
	binary.LittleEndian.PutUint32(b[0:], tgid)
	binary.LittleEndian.PutUint32(b[4:], tid)
	binary.LittleEndian.PutUint64(b[8:], start)
	return r.field(id, b)
}

// sock appends YE_F_SOCK (struct ye_sock): family, local and remote port, and the two
// addresses in 16 bytes each.
func (r *rec) sock(fam uint16, lport, rport uint16, laddr, raddr []byte) *rec {
	b := make([]byte, 40)
	binary.LittleEndian.PutUint16(b[0:], fam)
	binary.LittleEndian.PutUint16(b[2:], lport)
	binary.LittleEndian.PutUint16(b[4:], rport)
	copy(b[8:24], laddr)
	copy(b[24:40], raddr)
	return r.field(YE_F_SOCK, b)
}

// bytes finishes the record: the length goes into the header.
func (r *rec) bytes() []byte {
	binary.LittleEndian.PutUint16(r.b[0:], uint16(len(r.b)))
	return r.b
}

// argv joins arguments the way the kernel holds them: each one followed by a NUL.
func argv(args ...string) []byte {
	var b []byte
	for _, a := range args {
		b = append(append(b, a...), 0)
	}
	return b
}

// execRec is a typical exec record.
func execRec(pid, ppid uint32, start, ts uint64, uid uint32, exe string, args ...string) []byte {
	c := credSet{uid, uid, uid, uid, uid, uid, uid, uid}
	comm := make([]byte, 16)
	copy(comm, exe[strings.LastIndex(exe, "/")+1:])
	a := argv(args...)
	return newRec(YE_K_EXEC, 0, ts, pid, start, uid).ids(ppid, 1000, 4, c).field(YE_F_COMM, comm).str(YE_F_TTY, "pts0").
		ino(YE_F_EXE_INO, 4242, 35000, 1, 0xef53, 0o100755).path(YE_F_CWD, "/home/user", 0).path(YE_F_EXE_PATH, exe, 0).
		str(YE_F_FILENAME, exe).str(YE_F_INTERP, exe).u32(YE_F_ARGV_LEN, uint32(len(a))).field(YE_F_ARGV, a).bytes()
}

// capture is a sink that keeps every rendered event.
type capture struct {
	lines [][]byte
	panic bool
}

// Write keeps the event as the file output would render it. With panic set it panics instead:
// a test uses that to show what a failing output does to the event loop.
func (c *capture) Write(e *Event, _ time.Time) error {
	if c.panic {
		panic("sink failure injected by a test")
	}
	c.lines = append(c.lines, render(nil, e, false))
	return nil
}
func (c *capture) Flush() error   { return nil }
func (c *capture) Close() error   { return nil }
func (c *capture) Lost() int64    { return 0 }
func (c *capture) Name() string   { return "test" }
func (c *capture) LastErr() error { return nil }

// events returns what was written, decoded: one map per event, with AdditionalFields decoded
// as well under the key _af (an empty map when the event has none). Output that is not valid
// JSON fails the test at once.
func (c *capture) events(t testing.TB) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range c.lines {
		var m map[string]any
		if err := json.Unmarshal(l, &m); err != nil {
			t.Fatalf("output is not JSON: %v\n%s", err, l)
		}
		if s, ok := m["AdditionalFields"].(string); ok {
			var a map[string]any
			if err := json.Unmarshal([]byte(s), &a); err != nil {
				t.Fatalf("AdditionalFields is not JSON: %v\n%s", err, s)
			}
			m["_af"] = a
		} else {
			m["_af"] = map[string]any{}
		}
		out = append(out, m)
	}
	return out
}

// testSensor returns a sensor that needs no kernel and no host: a fixed identity and start
// time, two known accounts (0 root, 1000 alice), redaction on, hashing off, all modules, and
// the capture as its only output.
func testSensor(tb testing.TB) (*Sensor, *capture) {
	tb.Helper()
	red, err := newRedactor(true)
	if err != nil {
		tb.Fatal(err)
	}
	c := &capture{}
	now := time.Unix(1790000000, 0)
	s := &Sensor{host: hostInfo{Name: "testhost", DeviceID: "dev", BootID: "b007b007", Session: "b007b007-test"}, cache: newCache(0),
		red: red, hasher: newHasher(false), started: now, lastBeat: now, lastSweep: now, beatEvery: time.Hour, modules: "process,file,network,kernel"}
	s.users.m = map[uint32]string{0: "root", 1000: "alice"}
	s.users.check = time.Now().Add(time.Hour) // never re-read /etc/passwd in a test
	s.sinks = []Sink{c}
	return s, c
}

// feed passes records through the two steps of the daemon's read loop: parseRecord, then
// handle. A test record that does not parse is a mistake in the test and fails it.
func feed(tb testing.TB, s *Sensor, records ...[]byte) {
	tb.Helper()
	var r Record
	for _, b := range records {
		if err := parseRecord(b, &r); err != nil {
			tb.Fatalf("test record does not parse: %v", err)
		}
		s.handle(&r)
	}
}
