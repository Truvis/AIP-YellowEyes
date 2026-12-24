// jsonenc.go: build one flat JSON object per event and encode it.
//
// Strings here are whatever bytes a process chose for its arguments and file names. The
// encoder guarantees, for any input: one line, valid UTF-8, valid JSON (RFC 8259), no raw
// control characters. Bytes that are not valid UTF-8 are written as the four characters
// \xNN so nothing is lost and nothing can forge a line break or a second record.
// In ASCII mode (syslog) every non-ASCII character and every semicolon is \u-escaped, so
// the line survives relays that mangle 8-bit data and Log Analytics' removal of semicolons
// from syslog messages; a JSON parser restores the original text.
package main

import (
	"strconv"
	"unicode/utf8"
)

// fkind is the type of a column's value: string, integer or boolean.
type fkind uint8

const (
	fStr fkind = iota
	fInt
	fBool
)

// field is one column: its name and its value (s for a string; n for an integer and, as 0 or
// 1, for a boolean).
type field struct {
	k string
	t fkind
	s string
	n int64
}

// Event is an ordered list of columns. Empty strings are not added: an absent JSON
// property becomes a null column, which is what the table expects.
// rid is where ReportId stands in the list; Sensor.begin sets it.
type Event struct {
	f   []field
	rid int
	ns  bool // the process is in a user namespace of its own (filter.go)
}

// Reset empties the event for reuse and keeps its memory. S adds a string column unless the
// string is empty. I adds an integer column, always: 0 is a value. B adds a boolean column.
func (e *Event) Reset() { e.f, e.rid, e.ns = e.f[:0], 0, false }
func (e *Event) S(k, v string) {
	if v != "" {
		e.f = append(e.f, field{k: k, t: fStr, s: v})
	}
}
func (e *Event) I(k string, n int64) { e.f = append(e.f, field{k: k, t: fInt, n: n}) }
func (e *Event) B(k string, b bool) {
	var n int64
	if b {
		n = 1
	}
	e.f = append(e.f, field{k: k, t: fBool, n: n})
}

// find returns a column, nil when the event does not have it.
func (e *Event) find(k string) *field {
	for i := range e.f {
		if e.f[i].k == k {
			return &e.f[i]
		}
	}
	return nil
}

// Get returns a string column.
func (e *Event) Get(k string) (string, bool) {
	if f := e.find(k); f != nil {
		return f.s, true
	}
	return "", false
}

// Set replaces a string column if it exists.
func (e *Event) Set(k, v string) {
	if f := e.find(k); f != nil {
		f.s = v
	}
}

// The digits of the hex escapes, in lower case.
const hexdig = "0123456789abcdef"

// plain[c] is true for the bytes that go into a JSON string unchanged in both modes: printable
// ASCII except the quote, the backslash and (for the syslog mode) the semicolon.
var plain = func() (t [256]bool) {
	for c := 0x20; c < 0x7f; c++ {
		t[c] = c != '"' && c != '\\' && c != ';'
	}
	return
}()

// appendJSONString appends s as a JSON string literal. Going through s from the left:
//   - a run of plain bytes is copied as it is;
//   - quote and backslash get a backslash in front; newline, tab and carriage return are
//     written in their short form;
//   - other control characters, DEL and (in ASCII mode) the semicolon become a unicode
//     escape of four hex digits;
//   - a byte that is not part of valid UTF-8 becomes two backslashes, x and two hex digits,
//     which a JSON parser reads as the four visible characters backslash, x, digit, digit;
//   - a valid character beyond ASCII is copied. In ASCII mode it is escaped instead, and so
//     are, in both modes, the line and paragraph separators and the C1 control range, which
//     some readers take for line breaks or control characters.
func appendJSONString(dst []byte, s string, ascii bool) []byte {
	dst = append(dst, '"')
	for i := 0; i < len(s); {
		// Most of every string is plain ASCII: copy such a run in one piece.
		j := i
		for j < len(s) && plain[s[j]] {
			j++
		}
		if j > i {
			dst = append(dst, s[i:j]...)
			i = j
			continue
		}
		c := s[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"' || c == '\\':
				dst = append(dst, '\\', c)
			case c == '\n':
				dst = append(dst, '\\', 'n')
			case c == '\t':
				dst = append(dst, '\\', 't')
			case c == '\r':
				dst = append(dst, '\\', 'r')
			case c < 0x20 || c == 0x7f || (ascii && c == ';'):
				dst = append(dst, '\\', 'u', '0', '0', hexdig[c>>4], hexdig[c&15])
			default:
				dst = append(dst, c)
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 { // not UTF-8: keep the byte, visibly
			dst = append(dst, '\\', '\\', 'x', hexdig[c>>4], hexdig[c&15])
			i++
			continue
		}
		if ascii || r == 0x2028 || r == 0x2029 || r == 0x85 || (r >= 0x80 && r < 0xa0) {
			// Beyond the basic plane JSON wants two escapes, a surrogate pair. In Go the & operator
			// binds tighter than +, so the two expressions are base + (bits & mask).
			if r >= 0x10000 {
				r -= 0x10000
				dst = appendU(dst, 0xd800+(r>>10)&0x3ff)
				dst = appendU(dst, 0xdc00+r&0x3ff)
			} else {
				dst = appendU(dst, r)
			}
		} else {
			dst = append(dst, s[i:i+size]...)
		}
		i += size
	}
	return append(dst, '"')
}

// appendU appends one unicode escape for a value below 0x10000: backslash, u, four hex digits.
func appendU(dst []byte, r rune) []byte {
	return append(dst, '\\', 'u', hexdig[(r>>12)&15], hexdig[(r>>8)&15], hexdig[(r>>4)&15], hexdig[r&15])
}

// render appends the event as one JSON object, without a trailing newline. Column names are
// constants of this program and are written as they are. A string goes through
// appendJSONString, an integer is written in decimal, a boolean as true or false.
func render(dst []byte, e *Event, ascii bool) []byte {
	dst = append(dst, '{')
	for i := range e.f {
		f := &e.f[i]
		if i > 0 {
			dst = append(dst, ',')
		}
		dst = append(dst, '"')
		dst = append(dst, f.k...) // keys are compile-time column names
		dst = append(dst, '"', ':')
		dst = appendValue(dst, f, ascii)
	}
	return append(dst, '}')
}

// appendValue appends the value of one column.
func appendValue(dst []byte, f *field, ascii bool) []byte {
	switch f.t {
	case fInt:
		return strconv.AppendInt(dst, f.n, 10)
	case fBool:
		return strconv.AppendBool(dst, f.n != 0)
	}
	return appendJSONString(dst, f.s, ascii)
}

// af builds the JSON text that goes into the AdditionalFields column: a small JSON object of
// its own, stored as a string. S adds a string member, I a number, T a marker (the value true)
// and Raw a value that is JSON already. Nothing added gives the empty string, and the column
// is then left out of the event. Strings inside are never written in ASCII mode: when the
// event is rendered for syslog the whole text is escaped once more, as one string.
type af struct{ b []byte }

// key opens the object in front of the first member and puts a comma in front of every later
// one, then writes the member's name.
func (a *af) key(k string) {
	if len(a.b) == 0 {
		a.b = append(make([]byte, 0, 192), '{') // room for nearly every event, in one piece
	} else {
		a.b = append(a.b, ',')
	}
	a.b = append(a.b, '"')
	a.b = append(a.b, k...)
	a.b = append(a.b, '"', ':')
}
func (a *af) S(k, v string)       { a.key(k); a.b = appendJSONString(a.b, v, false) }
func (a *af) I(k string, n int64) { a.key(k); a.b = strconv.AppendInt(a.b, n, 10) }
func (a *af) T(k string)          { a.key(k); a.b = append(a.b, "true"...) }
func (a *af) Raw(k, json string)  { a.key(k); a.b = append(a.b, json...) }
func (a *af) String() string {
	if len(a.b) == 0 {
		return ""
	}
	return string(append(a.b, '}'))
}
