// frames.go: read frames from ye-kern and decode records.
//
// Everything in here handles bytes that originate from other processes on the host (argv,
// file names) and arrive through the kernel, so it is written to be total: any input either
// decodes or returns an error, and nothing indexes without a bounds check. FuzzRecord in
// fuzz_test.go holds it to that.
//
// The format is defined in ../bpf/ye_abi.h. A frame is two 32-bit numbers (the length of the
// payload and the frame type) and the payload. The payload of an EVENT frame is one record: a
// 40-byte header followed by fields, each with a 4-byte header of its own (id, length). There
// are no struct definitions on this side. Every value is read by offset, and the offsets are
// repeated at the structs in ye_abi.h so that a change there is not made without a look here.
package main

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"unsafe"
)

// hdrSize is the size of struct ye_hdr. maxFrame is the largest payload accepted: ye-kern never
// sends more than a record of 32 KiB, a hello message or the counters, so a larger length means
// the stream is out of step. maxFields is one more than the highest field id that is kept: the
// fields a record has are remembered as bits of one 64-bit word.
const (
	hdrSize   = 40
	maxFrame  = 1 << 20
	maxFields = 64
)

// Every integer on the wire is little-endian.
var le = binary.LittleEndian

// The reasons a record or one of its fields is refused. The read loop in main.go counts a
// record that fails as one decode error (DecodeErrors in the heartbeat).
var (
	errShort  = errors.New("record shorter than its header")
	errABI    = errors.New("record has an unknown ABI version")
	errLength = errors.New("record length does not match the frame")
	errField  = errors.New("field runs past the end of the record")
	errPath   = errors.New("malformed path field")
)

// readFrame returns the next frame. data is only valid until the next call: it points into
// *buf, which is reused and grows to the largest frame seen. An error is the end of the pipe
// (io.EOF between two frames, io.ErrUnexpectedEOF inside one) or a length above maxFrame.
// After either there is nothing more to read.
func readFrame(r *bufio.Reader, buf *[]byte) (typ uint32, data []byte, err error) {
	var h [8]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return 0, nil, err
	}
	n := le.Uint32(h[0:4])
	typ = le.Uint32(h[4:8])
	if n > maxFrame {
		return 0, nil, fmt.Errorf("frame of %d bytes exceeds the %d byte limit", n, maxFrame)
	}
	if uint32(cap(*buf)) < n {
		*buf = make([]byte, n)
	}
	data = (*buf)[:n]
	if _, err = io.ReadFull(r, data); err != nil {
		return 0, nil, err
	}
	return typ, data, nil
}

// Record is one decoded kernel record: the members of the header and, for every field id, the
// bytes of its value. Field values alias the frame buffer, so a Record is good until the next
// readFrame. f[id] means something only while bit id of has is set: parseRecord clears has and
// leaves f as it was.
type Record struct {
	Kind  uint8
	Flags uint32
	TS    uint64 // CLOCK_BOOTTIME ns
	Tgid  uint32
	Tid   uint32
	Start uint64
	UID   uint32
	f     [maxFields][]byte
	has   uint64
}

// parseRecord checks a record and indexes its fields. Refused are: fewer bytes than a header,
// another ABI version, a length in the header that is not the length of the frame, a field that
// runs past the end, and bytes behind the last field that are not zero. Accepted and not kept
// are: padding (id 0), ids of 64 and above (fields of a newer kernel side), and a second field
// with an id that was seen already. The values are not looked at here: each of the readers
// below checks the size it needs.
func parseRecord(data []byte, r *Record) error {
	if len(data) < hdrSize {
		return errShort
	}
	if data[2] != YE_ABI_VERSION {
		return errABI
	}
	if int(le.Uint16(data[0:2])) != len(data) {
		return errLength
	}
	r.Kind = data[3]
	r.Flags = le.Uint32(data[4:8])
	r.TS = le.Uint64(data[8:16])
	r.Tgid = le.Uint32(data[16:20])
	r.Tid = le.Uint32(data[20:24])
	r.Start = le.Uint64(data[24:32])
	r.UID = le.Uint32(data[32:36])
	r.has = 0
	for off := hdrSize; off < len(data); {
		if len(data)-off < 4 {
			// fewer than four bytes left: tail padding of a stack-built record
			for _, b := range data[off:] {
				if b != 0 {
					return errField
				}
			}
			break
		}
		id := le.Uint16(data[off : off+2])
		n := int(le.Uint16(data[off+2 : off+4]))
		off += 4
		if n > len(data)-off {
			return errField
		}
		if id != 0 && id < maxFields && r.has&(1<<id) == 0 { // first occurrence wins; unknown ids are skipped
			r.f[id] = data[off : off+n]
			r.has |= 1 << id
		}
		off += n
	}
	return nil
}

// bytes returns the value of a field and whether the record has it.
func (r *Record) bytes(id uint16) ([]byte, bool) {
	if id >= maxFields || r.has&(1<<id) == 0 {
		return nil, false
	}
	return r.f[id], true
}

// u64 returns a field as a 64-bit number, u32 as a 32-bit one. A field that is
// too short for it is reported as absent.
func (r *Record) u64(id uint16) (uint64, bool) {
	b, ok := r.bytes(id)
	if !ok || len(b) < 8 {
		return 0, false
	}
	return le.Uint64(b), true
}
func (r *Record) u32(id uint16) (uint32, bool) {
	b, ok := r.bytes(id)
	if !ok || len(b) < 4 {
		return 0, false
	}
	return le.Uint32(b), true
}

// str returns a string field, cut at the first NUL (fixed-size names are NUL padded).
func (r *Record) str(id uint16) string {
	b, ok := r.bytes(id)
	if !ok {
		return ""
	}
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// Path is a decoded path field.
type Path struct {
	Full   string // "/" joined, always absolute; "" when the field was absent or empty
	Name   string // last component
	Trunc  bool   // the root end is missing
	Pseudo bool   // not reachable from a mount root (memfd, pipe, ...)
	Other  bool   // as a mount namespace shows it that is not the process's own
}

// odd reports that the path need not be what it looks like: see Event.ns.
func (p *Path) odd() bool { return p.Trunc || p.Other }

// path decodes a path field: one flag byte, then segments leaf first, each a length byte
// and that many name bytes. Two passes. The first checks that every segment lies inside the
// field and adds up the size. The second writes the segments from the end of the result
// towards its start, each with its slash in front, so the leaf comes last. An absent or empty
// field is an empty Path and no error. A field without segments is the root "/", or nothing
// when the flag says that the root end is missing. A path without its root end begins with "...", so that
// it cannot pass for one that begins where it is cut: anybody can make directories 70 levels deep.
func (r *Record) path(id uint16) (Path, error) {
	var p Path
	b, ok := r.bytes(id)
	if !ok || len(b) == 0 {
		return p, nil
	}
	p.Trunc = b[0]&YE_PF_TRUNC != 0
	p.Pseudo = b[0]&YE_PF_PSEUDO != 0
	p.Other = b[0]&YE_PF_OTHERNS != 0
	b = b[1:]
	total, nseg := 0, 0
	for i := 0; i < len(b); {
		n := int(b[i])
		if n > len(b)-i-1 {
			return Path{}, errPath
		}
		total += n + 1
		nseg++
		i += n + 1
	}
	if nseg == 0 {
		if !p.Trunc {
			p.Full = "/" // the namespace root itself
		}
		return p, nil
	}
	lead := 0
	if p.Trunc {
		lead = 3
	}
	out := make([]byte, total+lead)
	copy(out, "...")
	w := total + lead
	first, leaf := true, 0
	for i := 0; i < len(b); {
		n := int(b[i])
		seg := b[i+1 : i+1+n]
		w -= n
		copy(out[w:], seg)
		w--
		out[w] = '/'
		if first {
			leaf, first = n, false
		}
		i += n + 1
	}
	p.Full = unsafe.String(&out[0], len(out)) // nothing writes to out from here on
	p.Name = p.Full[len(p.Full)-leaf:]        // the end of the same text, not a copy of its own
	return p, nil
}

// inoInfo is struct ye_ino: an inode as the kernel program saw it. Dev is the kernel's internal
// device number (see kernelDev in host.go), Magic the type of the file system, Mode the file
// type and permission bits, Nlink the number of names the file has (0: deleted).
type inoInfo struct {
	Ino, Size                         uint64
	Dev, Nlink, Magic, Mode, UID, GID uint32
}

// inode decodes a struct ye_ino field (40 bytes).
func (r *Record) inode(id uint16) (inoInfo, bool) {
	b, ok := r.bytes(id)
	if !ok || len(b) < 40 {
		return inoInfo{}, false
	}
	return inoInfo{Ino: le.Uint64(b[0:8]), Size: le.Uint64(b[8:16]), Dev: le.Uint32(b[16:20]), Nlink: le.Uint32(b[20:24]),
		Magic: le.Uint32(b[24:28]), Mode: le.Uint32(b[28:32]), UID: le.Uint32(b[32:36]), GID: le.Uint32(b[36:40])}, true
}

// credSet is struct ye_creds, the eight ids of a task in the order of the note behind it.
// Index 0 is the real user id, which account names are taken from; index 4 is the effective one.
type credSet [8]uint32 // uid gid suid sgid euid egid fsuid fsgid

// credsFrom decodes 32 bytes of credentials. Fewer bytes are reported as absent.
func credsFrom(b []byte) (credSet, bool) {
	var c credSet
	if len(b) < 32 {
		return c, false
	}
	for i := range c {
		c[i] = le.Uint32(b[i*4:])
	}
	return c, true
}

// sockInfo is struct ye_sock. Family is 2 for IPv4 and 10 for IPv6. An IPv4 address occupies
// the first four of its 16 bytes. Ports are in host byte order.
type sockInfo struct {
	Family       uint16
	LPort, RPort uint16
	LAddr, RAddr [16]byte
}

// sock decodes a struct ye_sock field (40 bytes). Bytes 6 and 7 are padding.
func (r *Record) sock(id uint16) (sockInfo, bool) {
	b, ok := r.bytes(id)
	if !ok || len(b) < 40 {
		return sockInfo{}, false
	}
	s := sockInfo{Family: le.Uint16(b[0:2]), LPort: le.Uint16(b[2:4]), RPort: le.Uint16(b[4:6])}
	copy(s.LAddr[:], b[8:24])
	copy(s.RAddr[:], b[24:40])
	return s, true
}
