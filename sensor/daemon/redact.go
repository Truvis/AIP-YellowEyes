// redact.go: remove secrets from command lines before they are stored or leave the host.
//
// A secret is found by what stands in front of it: a flag (--password X, and in curl
// -u user:X), a name (DB_PASSWORD=X), a header or a JSON key ("Authorization: Bearer X"), or by
// its own shape (an address with a password in it, a JWT, an AWS key id). The words, the flags
// and the programs that give a short flag its meaning are written in one place,
// sentinel/tools/redaction.py, which also makes the DCR transform and the test corpus from
// them. They are embedded here at build time as redact_rules.json.
//
// This is one scanner written by hand and not a list of regular expressions, for two reasons.
// The kernel hands over the arguments one by one, so where a value ends is known, even when
// there are spaces and quotes in it; in the joined line it is not. And the time is bounded: a
// command line is read once from left to right, and once more for each level of quoting inside
// it, up to maxDepth. The longest line the kernel programs capture takes some tens of
// microseconds, however it is made up (BenchmarkRedact, TestRedactTime).
//
// How it reads a command line:
//   - words() cuts a range into words: at the zero bytes the kernel left between the arguments,
//     or, for a script (sh -c '...') and for text that has lost its arguments, at white space
//     outside quotes. The two are then treated alike.
//   - arg() looks at one word. It is what the flag before it takes as its value, or a flag, or
//     the name of a program, or something else, in which leaf() looks for the rest. A word with
//     white space in it is cut into words again, one level down.
//   - cut() replaces a range. Ranges come from left to right and are never taken back.
package main

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"math/bits"
	"strings"
)

//go:embed redact_rules.json
var redactJSON []byte

// redactFile is redact_rules.json. redaction.py says what each list means. transform has the
// patterns of the DCR transform; the daemon does not use them, its tests do. A case of the
// corpus is a line as typed in a shell, the arguments a shell makes of it, and the secret in it
// that must be gone afterwards (positive), or none if it must come back unchanged (negative).
// The secret of a case in positive_args can be found in the arguments only.
type redactFile struct {
	Words        []string        `json:"words"`
	Endings      []string        `json:"endings"`
	Flags        []string        `json:"flags"`
	Switches     []string        `json:"switches"`
	Schemes      []string        `json:"schemes"`
	Naming       []string        `json:"naming"`
	Programs     []redactProgram `json:"programs"`
	Transform    []redactPattern `json:"transform"`
	Positive     []redactCase    `json:"positive"`
	PositiveArgs []redactCase    `json:"positive_args"`
	Negative     []redactCase    `json:"negative"`
}

type redactPattern struct {
	Name    string `json:"name"`
	Guard   string `json:"guard"`
	Longer  int    `json:"longer"`
	Pattern string `json:"pattern"`
	Rewrite string `json:"rewrite"`
}

type redactCase struct {
	Line   string   `json:"line"`
	Args   []string `json:"args"`
	Secret string   `json:"secret"`
}

// redactProgram is a program with flags of its own, or one that runs a script it gets as an
// argument. short and long are Flags in the form the scanner needs: by letter, and a list of the
// others. Lists of a few names are compared one by one here, which takes less time than a map.
type redactProgram struct {
	Names    []string          `json:"names"`
	Prefix   bool              `json:"prefix"`
	Switches string            `json:"switches"`
	Flags    map[string]string `json:"flags"`
	Front    bool              `json:"front"`
	After    string            `json:"after"`
	Code     string            `json:"code"`
	Shell    bool              `json:"shell"`
	short    [256]want
	long     []redactFlag
}

type redactFlag struct {
	name string
	want want
}

// flag returns what the flag called name takes in this program.
func (p *redactProgram) flag(name []byte) want {
	for i := range p.long {
		if f := &p.long[i]; len(f.name) == len(name) && f.name == string(name) {
			return f.want
		}
	}
	return wNothing
}

// want says what an argument is, from the flag in front of it.
type want uint8

const (
	wNothing  want = iota
	wSecret        // a secret, unless it is a flag itself: the flag before it is known by its name only
	wValue         // a secret whatever it looks like
	wAttached      // a secret when it is in the same argument as the flag
	wUser          // user:secret
	wPercent       // user%secret
	wSource        // pass:secret, or where OpenSSL reads the secret from
	wSkip          // the value of a flag, and nothing secret
	wSwitch        // no value: a letter that can stand in front of another flag
	wHeader        // what follows "Authorization:"
	wJSON          // what follows the key of a JSON object
)

var wantNames = map[string]want{"secret": wValue, "attached": wAttached, "user": wUser, "percent": wPercent, "source": wSource, "skip": wSkip}

// redactor holds the lists in the form the scanner uses. on is false with --redact=false: the
// lists are still loaded, and nothing is replaced. words and flags are by their first and by
// their last letter, so that most names are done with after one look.
type redactor struct {
	on       bool
	rules    redactFile
	words    [256][]string
	flags    [256][]string
	switches map[string]bool
	byName   map[string]uint16 // program name -> its bit
	initial  [256]bool         // the first letters of the names in byName
	naming   [256]bool         // the first letters of the flags in Naming
	prefixes [256][]redactPrefix
	front    uint16 // the bits of the programs with Front
	after    uint16 // the bits of the programs with After
}

type redactPrefix struct {
	name string
	bit  uint16
}

// newRedactor reads the embedded file. A mistake in it is an error at start, not a rule that is
// quietly skipped: a sensor that says it redacts and does not would be worse than one that does
// not start.
func newRedactor(on bool) (*redactor, error) {
	r := &redactor{on: on, switches: map[string]bool{}, byName: map[string]uint16{}}
	if err := json.Unmarshal(redactJSON, &r.rules); err != nil {
		return nil, fmt.Errorf("redact_rules.json: %v", err)
	}
	for _, l := range [][]string{r.rules.Words, r.rules.Endings, r.rules.Flags, r.rules.Schemes} {
		if len(l) == 0 {
			return nil, fmt.Errorf("redact_rules.json: an empty list")
		}
		for _, w := range l {
			if w == "" {
				return nil, fmt.Errorf("redact_rules.json: an empty word")
			}
		}
	}
	for _, w := range r.rules.Words {
		r.words[w[0]] = append(r.words[w[0]], w)
	}
	for _, w := range r.rules.Flags {
		r.flags[w[len(w)-1]] = append(r.flags[w[len(w)-1]], w)
	}
	for _, w := range r.rules.Switches {
		r.switches[w] = true
	}
	for _, w := range r.rules.Naming {
		if len(w) < 2 {
			return nil, fmt.Errorf("redact_rules.json: %q is not a flag", w)
		}
		r.naming[w[1]] = true
	}
	if len(r.rules.Programs) > 16 {
		return nil, fmt.Errorf("redact_rules.json: %d programs, and room for 16", len(r.rules.Programs))
	}
	for i := range r.rules.Programs {
		p, bit := &r.rules.Programs[i], uint16(1)<<i
		for f, kind := range p.Flags {
			w, ok := wantNames[kind]
			if !ok || f == "" {
				return nil, fmt.Errorf("redact_rules.json: flag %q of %v is %q", f, p.Names, kind)
			}
			if len(f) == 1 {
				p.short[f[0]] = w
			} else {
				p.long = append(p.long, redactFlag{f, w})
			}
		}
		for _, c := range []byte(p.Switches) {
			p.short[c] = wSwitch
		}
		for _, n := range p.Names {
			if n == "" {
				return nil, fmt.Errorf("redact_rules.json: a program without a name")
			}
			r.byName[n], r.initial[n[0]] = bit, true
			if p.Prefix {
				r.prefixes[n[0]] = append(r.prefixes[n[0]], redactPrefix{n, bit})
			}
		}
		if p.Front {
			r.front |= bit
		}
		if p.After != "" {
			r.after |= bit
		}
	}
	return r, nil
}

// The two replacements that stand for something found by its own shape say what it was.
const (
	redacted    = "[REDACTED]"
	redactedJWT = "[REDACTED-JWT]"
	redactedAWS = "[REDACTED-AWS-KEY-ID]"
)

// maxDepth is how many levels of quoting are taken apart. ssh h "sh -c 'mysql -p\"x\"'" has
// three. Below the last level quotes count as white space.
const maxDepth = 3

// The classes of a byte.
const (
	cSpace = 1 << iota // white space
	cQuote             // ' " and the backslash
	cName              // letters, digits and _, what a variable's name is made of
	cDash              // -
	cEnd               // ends a word of a shell script
	cHot               // leaf() has to look: = and : end a name, J and I are in eyJ, AKIA and ASIA
)

var class = func() (t [256]uint8) {
	for c := 0; c < 256; c++ {
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' {
			t[c] |= cName
		}
	}
	for set, bit := range map[string]uint8{" \t\n\v\f\r": cSpace, "'\"\\": cQuote, "-": cDash, ";|&()<>`\n": cEnd, "=:JI": cHot} {
		for i := 0; i < len(set); i++ {
			t[set[i]] |= bit
		}
	}
	return
}()

// command returns the command line of a process with every secret replaced. line is what
// joinArgv made of area, the arguments with a zero byte behind each; exe is the name of the file
// that runs, which can differ from the first argument. truncated says that the kernel
// programs did not capture all of it, so the last argument has lost its end.
func (r *redactor) command(line string, area []byte, exe string, truncated bool) string {
	if r == nil || !r.on || line == "" {
		return line
	}
	b := area[:len(line)] // without the zero bytes joinArgv took off the end
	x := scan{r: r, b: b, tail: len(b)}
	if truncated {
		x.tail = bytes.LastIndexByte(b, 0) + 1
	}
	var st scanState
	r.name(&st, []byte(exe), true)
	x.words(0, len(line), byZero, 0, st, false)
	if x.last == 0 {
		return line
	}
	out := append(x.out, x.b[x.last:]...)
	for i, c := range out {
		if c == 0 {
			out[i] = ' '
		}
	}
	return string(out)
}

// apply does the same for a text whose arguments are not known: the command in an audit
// message, the source of a mount. A secret with white space in it is found there only in quotes.
func (r *redactor) apply(s string) string {
	if r == nil || !r.on || s == "" {
		return s
	}
	x := scan{r: r, b: []byte(s), tail: len(s)}
	x.words(0, len(s), bySpace, 0, scanState{}, false)
	if x.last == 0 {
		return s
	}
	return string(append(x.out, s[x.last:]...))
}

// scan is one pass over a command line. out is the result up to b[:last]; it stays empty for a
// line without a secret, which then costs no memory. tail is where an argument begins that was
// not captured to its end, and len(b) if there is none. noAt and noJWT save a second look at the
// same bytes: there is no @ in b between noAt[0] and noAt[1], and no JWT begins before noJWT.
type scan struct {
	r     *redactor
	b     []byte
	tail  int
	out   []byte
	last  int
	noAt  [2]int
	noJWT int
}

// cut replaces b[lo:hi]. An empty value and a pair of quotes with nothing inside stay as they
// are, and so does what has been replaced before.
func (x *scan) cut(lo, hi int, mark string) {
	if lo < x.last {
		lo = x.last
	}
	if lo >= hi || hi-lo == 2 && x.b[lo] == x.b[lo+1] && class[x.b[lo]]&cQuote != 0 || isMark(x.b[lo:hi]) {
		return
	}
	if x.out == nil {
		x.out = make([]byte, 0, len(x.b)+64)
	}
	x.out = append(append(x.out, x.b[x.last:lo]...), mark...)
	x.last = hi
}

// isMark reports whether b begins with one of the marks themselves, and not with something like it.
func isMark(b []byte) bool {
	return bytes.HasPrefix(b, []byte(redacted)) || bytes.HasPrefix(b, []byte(redactedJWT)) || bytes.HasPrefix(b, []byte(redactedAWS))
}

// The ways words() cuts a range into words. byShell is bySpace for a script: a semicolon, a
// pipe and the like end a word as well, and what follows is another command.
const (
	byZero = iota
	bySpace
	byShell
)

// scanState is what one word tells about the next ones on the same level.
type scanState struct {
	programs uint16 // the programs named so far, as bits: their flags are understood
	waiting  uint16 // the ones whose flags are meant only after a certain word (docker login)
	next     want   // what the next word is
	naming   bool   // the next word names something that is not a program
	code     bool   // the next word is a script
}

// How a word stands in the text.
const (
	fPlain  = iota // no quotes, or an argument, in which quotes are ordinary bytes
	fQuoted        // the inside of a quoted text that is all of the word
	fMixed         // quotes and other text: --password="a b"
)

// words cuts b[lo:hi] into words and hands each to arg. whole says that the range is one
// argument and not a script. Its first word can then have a value that goes to the end of the
// range: DB_PASSWORD=a b.
func (x *scan) words(lo, hi, how, depth int, st scanState, whole bool) {
	b := x.b
	if how == byZero {
		first := true
		for i := lo; i <= hi; {
			j, seen := i, uint8(0)
			for j < hi && b[j] != 0 {
				seen |= class[b[j]]
				j++
			}
			if first { // the first argument is the program's name, whatever it looks like
				x.r.name(&st, b[i:j], true)
				if seen&cSpace != 0 { // a process that wrote its title over its arguments has them all in here
					x.words(i, j, bySpace, depth+1, scanState{}, false)
				} else if seen&cHot != 0 {
					x.leaf(i, j, j, fPlain, depth, &st)
				}
				first = false
			} else {
				x.arg(i, j, j, seen, fPlain, how, depth, &st)
			}
			i = j + 1
		}
		return
	}
	first := true
	var q quotes
	for i := lo; i < hi; {
		c := b[i]
		switch {
		case class[c]&cSpace != 0 && (c != '\n' || how != byShell), depth >= maxDepth && class[c]&cQuote != 0:
			i++
			continue
		case how == byShell && class[c]&cEnd != 0:
			if c != '<' && c != '>' {
				st = scanState{}
			}
			i++
			continue
		case (c == '(' || c == '[' || c == '{' || c == '`') && i+1 < hi && st.next == wNothing:
			i++
			continue
		}
		j, seen := i, uint8(0)
		form, from, to := fPlain, i, 0 // from and to: the first quoted text, when the word begins with one
		for j < hi {
			k := class[b[j]]
			if k&(cSpace|cQuote|cEnd) == 0 {
				seen |= k
				j++
				continue
			}
			if k&cSpace != 0 || how == byShell && k&cEnd != 0 || depth >= maxDepth && k&cQuote != 0 {
				break
			}
			if k&cQuote == 0 { // ; | & and the like in a text that is not a script
				j++
				continue
			}
			open, end := x.closing(j, hi, &q)
			if end < 0 {
				j += open // not a quote: an apostrophe, an escaped byte
				continue
			}
			if form = fMixed; j == i {
				from, to = min(j+open, hi), end
			}
			for _, c := range b[min(j+open, end):end] {
				seen |= class[c]
			}
			if j = min(end+open, hi); from > i && to == end {
				if j == hi || class[b[j]]&cSpace != 0 || how == byShell && class[b[j]]&cEnd != 0 {
					form = fQuoted
				}
			}
		}
		j = min(j, hi)
		a, e := i, j
		if form == fQuoted {
			a, e = from, to
		}
		ends := false // the word is followed by the end of a command, in a text that may be a script
		if how == bySpace && form != fQuoted {
			for e > i && (b[e-1] == ';' || b[e-1] == '|' || b[e-1] == '&') {
				e, ends = e-1, true // which stays when the word is a secret
			}
		}
		rest := e
		if first && whole && form != fQuoted {
			rest = hi
		}
		first = false
		x.arg(a, e, rest, seen, form, how, depth, &st)
		if ends {
			st = scanState{}
		}
		i = max(j, x.last)
	}
}

// quotes remembers, for one range, which kinds of quote have no partner any more, so that the
// search for one is made to the end of the range once and not at every quote.
type quotes struct{ single, double, escaped bool }

// closing finds the end of the quoted text that begins at b[i]: open is the length of the quote
// itself, end where its partner is. end is -1 when there is none, and then open is how many
// bytes to go on. \" counts as a quote of its own: it is one, one level further in. In an
// argument that was cut off the partner may be in the part that is missing, so there the quoted
// text goes to the end.
func (x *scan) closing(i, hi int, q *quotes) (open, end int) {
	b := x.b
	switch b[i] {
	case '\'':
		if !q.single {
			if n := bytes.IndexByte(b[i+1:hi], '\''); n >= 0 {
				return 1, i + 1 + n
			}
			if q.single = true; x.lost(i, hi) {
				return 1, hi
			}
		}
	case '"':
		if !q.double {
			for j := i + 1; j < hi; j++ {
				if b[j] == '"' {
					return 1, j
				} else if b[j] == '\\' {
					j++
				}
			}
			if q.double = true; x.lost(i, hi) {
				return 1, hi
			}
		}
	default:
		if i+1 < hi && b[i+1] == '"' && !q.escaped {
			if n := bytes.Index(b[i+2:hi], []byte(`\"`)); n >= 0 {
				return 2, i + 2 + n
			}
			if q.escaped = true; x.lost(i, hi) {
				return 2, hi
			}
		}
		return min(2, hi-i), -1
	}
	return 1, -1
}

// lost reports whether b[i:hi] is the end of an argument that was not captured to its end.
func (x *scan) lost(i, hi int) bool {
	return i >= x.tail && hi == len(x.b)
}

// arg looks at one word, b[lo:hi]. rest is where a value ends that begins in this word: at its
// end, or further on (words). seen has the classes of all bytes of the word.
func (x *scan) arg(lo, hi, rest int, seen uint8, form, how, depth int, st *scanState) {
	b := x.b
	next, naming, code := st.next, st.naming, st.code
	st.next, st.naming, st.code = wNothing, false, false
	if lo >= hi {
		return // an empty value
	}
	switch next {
	case wSkip:
		return
	case wHeader:
		if x.r.scheme(b[lo:hi]) {
			st.next = wValue
			return
		}
		x.cut(lo, hi, redacted)
		return
	case wJSON:
		if form == fQuoted {
			x.cut(lo, hi, redacted)
			return
		} else if form == fMixed && class[b[lo]]&cQuote != 0 { // "a b"} or "a",
			var q quotes
			if open, end := x.closing(lo, hi, &q); end >= 0 {
				x.cut(lo+open, end, redacted)
				return
			}
		}
	case wSecret:
		if !x.r.isFlag(b[lo:hi]) {
			x.cut(lo, hi, redacted)
			return
		}
	case wNothing, wAttached:
	default:
		x.value(next, lo, hi, form)
		return
	}
	switch {
	case b[lo] == '-' && hi-lo > 1:
		if x.flag(lo, hi, st) {
			return
		}
	case seen&cSpace == 0:
		st.programs &^= x.r.front
		for p := st.waiting; p != 0; p &= p - 1 {
			if i := bits.TrailingZeros16(p); string(b[lo:hi]) == x.r.rules.Programs[i].After {
				st.programs |= 1 << i
			}
		}
		if !naming {
			x.r.name(st, b[lo:hi], false)
		}
	}
	if seen&cSpace == 0 || form == fMixed {
		if seen&cHot != 0 || form == fMixed && seen&cSpace != 0 {
			x.leaf(lo, hi, rest, form, depth, st)
		}
		return
	}
	// An argument with white space in it. Without a "-" and without a sign leaf() looks for there is
	// nothing to find: a sentence.
	if seen&(cHot|cDash) == 0 {
		return
	}
	inner := bySpace
	for p := st.programs; p != 0; p &= p - 1 {
		pr := &x.r.rules.Programs[bits.TrailingZeros16(p)]
		if pr.Code == "*" || code && pr.Code != "" {
			code = true
			if pr.Shell {
				inner = byShell
			}
		}
	}
	x.words(lo, hi, inner, depth+1, scanState{}, !code)
}

// value treats b[lo:hi] as the value of a flag of a known program.
func (x *scan) value(kind want, lo, hi, form int) {
	b := x.b
	if form == fMixed && hi-lo > 2 && b[lo] == b[hi-1] && class[b[lo]]&cQuote != 0 && kind != wValue {
		lo, hi = lo+1, hi-1
	}
	switch kind {
	case wSecret, wValue:
		x.cut(lo, hi, redacted)
	case wAttached:
		if !isPortMap(b[lo:hi]) {
			x.cut(lo, hi, redacted)
		}
	case wUser:
		if i := bytes.IndexByte(b[lo:hi], ':'); i >= 0 && lo+i+1 < hi {
			x.cut(lo+i+1, hi, redacted)
		} else if i > 0 && tokenLike(b[lo:lo+i]) {
			x.cut(lo, lo+i, redacted) // curl -u KEY: is how a key without a user is given
		}
	case wPercent:
		if i := bytes.IndexByte(b[lo:hi], '%'); i >= 0 {
			x.cut(lo+i+1, hi, redacted)
		}
	case wSource:
		v := b[lo:hi]
		switch {
		case bytes.HasPrefix(v, []byte("pass:")):
			x.cut(lo+5, hi, redacted)
		case bytes.HasPrefix(v, []byte("file:")), bytes.HasPrefix(v, []byte("env:")), bytes.HasPrefix(v, []byte("fd:")), string(v) == "stdin":
		default:
			x.cut(lo, hi, redacted)
		}
	}
}

// flag looks at a word that begins with a dash, and reports whether it is done with. The flags
// of the programs named before come first: mysql -psecret is not a flag called psecret.
func (x *scan) flag(lo, hi int, st *scanState) bool {
	b := x.b
	n := lo + 1
	double := b[n] == '-'
	if double {
		n++
	}
	e := n
	for e < hi && class[b[e]]&(cName|cDash) != 0 {
		e++
	}
	name := b[n:e]
	for p := st.programs; p != 0; p &= p - 1 {
		pr := &x.r.rules.Programs[bits.TrailingZeros16(p)]
		if len(pr.Flags) == 0 {
			if code := pr.Code; e == hi && len(name) > 0 && (double && (string(name) == "command" || string(name) == "eval") ||
				!double && strings.IndexByte(code, name[len(name)-1]) >= 0) {
				st.code = true
			}
			continue
		}
		if len(pr.long) != 0 {
			full := name
			if !double {
				full = b[lo:e] // the flags with one dash are listed with it
			}
			if w := pr.flag(full); w != wNothing && e == hi {
				st.next = w
				return true
			} else if w != wNothing && b[e] == '=' {
				x.value(w, e+1, hi, fMixed)
				return true
			}
		}
		if double {
			continue
		}
		k := n
		for k < hi && pr.short[b[k]] == wSwitch {
			k++
		}
		if k == hi || pr.short[b[k]] == wNothing {
			continue
		}
		if w := pr.short[b[k]]; k+1 < hi {
			x.value(w, k+1, hi, fMixed)
		} else {
			st.next = w
		}
		return true
	}
	if x.r.secretFlag(name, double) {
		if e < hi && b[e] == '=' {
			x.cut(e+1, hi, redacted)
			return true
		}
		if e == hi && !x.r.isSwitch(name) {
			st.next = wSecret
			return true
		}
	}
	if x.r.naming[b[lo+1]] {
		for _, w := range x.r.rules.Naming {
			st.naming = st.naming || w == string(b[lo:hi])
		}
	}
	return false
}

// leaf looks inside a word for what can stand anywhere in it.
func (x *scan) leaf(lo, hi, rest, form, depth int, st *scanState) {
	b := x.b
	look := uint8(cHot)
	if form == fMixed {
		look |= cQuote
	}
	var q quotes
	quoted := lo // up to here the quotes have been looked at
	for i := lo; i < hi; i++ {
		c := b[i]
		if class[c]&look == 0 {
			continue
		}
		switch c {
		case '=':
			x.assignment(lo, i, hi, rest)
		case ':':
			if i+2 < hi && b[i+1] == '/' && b[i+2] == '/' {
				x.address(lo, i, hi)
			} else {
				x.colon(lo, i, hi, rest, st)
			}
		case 'J':
			x.jwt(lo, i-2, hi)
		case 'I':
			x.awsKey(lo, i-2, hi)
		default: // a quoted text inside the word: --exec="mysql -psecret"
			if i < quoted {
				continue
			}
			open, end := x.closing(i, hi, &q)
			if end < 0 {
				i += open - 1
				continue
			}
			quoted = end + open
			if hasSpace(b[min(i+open, end):end]) {
				x.words(i+open, end, bySpace, depth+1, scanState{}, true)
				i = quoted - 1
			}
		}
		if x.last > i {
			i = x.last - 1
		}
	}
}

// hasSpace reports whether there is white space in s.
func hasSpace(s []byte) bool {
	for _, c := range s {
		if class[c]&cSpace != 0 {
			return true
		}
	}
	return false
}

// valueEnd is where a value ends whose name begins at b[s], in the word that begins at lo: at
// the partner of a quote in front of the name ("password=x","y"), at the end of the word, or at
// the end of the argument the word is the first of, if the name begins that argument or follows
// what separates names in one (user=x,password=a b; -Ddb.password=a b).
func (x *scan) valueEnd(lo, s, v, hi, rest int) int {
	if s > lo {
		p := x.b[s-1]
		if p == '\'' || p == '"' {
			if n := bytes.IndexByte(x.b[v:hi], p); n >= 0 {
				return v + n
			}
		}
		if x.b[lo] != '-' && strings.IndexByte(",.;-", p) < 0 {
			return hi
		}
	}
	return rest
}

// assignment looks at the "=" at b[i].
func (x *scan) assignment(lo, i, hi, rest int) {
	b, v := x.b, i+1
	s := i
	for s > lo && class[b[s-1]]&cName != 0 {
		s--
	}
	name := b[s:i]
	if len(name) == 0 || v >= rest {
		return
	}
	if !x.r.secretName(name) && !(len(name) == 3 && s-lo > 3 && b[s-1] == '-' && x.r.secretFlag(b[backTo(b, lo, s):i], false)) { // x-api-key=
		return
	}
	switch c := b[v]; {
	case c == '=' && v+1 < hi && b[v+1] >= '0' && b[v+1] <= '9':
		return // a version: tokenizers==0.15
	case len(name) == 3 && equalFold(name, "pwd") && strings.IndexByte("/$~.`", c) >= 0:
		return // the working directory
	}
	x.cut(v, x.valueEnd(lo, s, v, hi, rest), redacted)
}

// backTo goes back from b[i] over letters, digits, _ and -.
func backTo(b []byte, lo, i int) int {
	for i > lo && class[b[i-1]]&(cName|cDash) != 0 {
		i--
	}
	return i
}

// colon looks at the ":" at b[i]: behind the key of a JSON object, or behind the name of a header.
func (x *scan) colon(lo, i, hi, rest int, st *scanState) {
	b := x.b
	k := i
	for k > 0 && class[b[k-1]]&cSpace != 0 { // "key" : "value"
		k--
	}
	if k > 0 && (b[k-1] == '"' || b[k-1] == '\'') {
		x.key(k-1, i+1, hi, st)
		return
	}
	s := backTo(b, lo, i)
	name := b[s:i]
	if len(name) >= len(auth) && equalFold(name[len(name)-len(auth):], auth) {
		x.header(lo, i-len(auth), i+1, hi, rest, st)
		return
	}
	if len(name) < 7 {
		return // X-Token and api-key are the shortest
	}
	ours := name[0]|0x20 == 'x' && name[1] == '-' && (x.r.secretFlag(name[1:], false) || equalFold(name[len(name)-4:], "-key"))
	if ours || equalFold(name, "private-token") || equalFold(name[len(name)-7:], "api-key") {
		x.header(lo, s, i+1, hi, rest, st)
	}
}

const auth = "authorization"

// key looks at the key of a JSON object that ends with the quote at b[k]. What follows its colon
// begins at b[v]. The value of a key that means a secret is replaced if it is a text; it can be
// the next word.
func (x *scan) key(k, v, hi int, st *scanState) {
	b := x.b
	e := k
	if e > 0 && b[e-1] == '\\' { // {\"key\":\"value\"}, in a text with quotes around it
		e--
	}
	s := backTo(b, 0, e)
	if s == e || s == 0 || b[s-1] != b[k] || !x.r.secretName(b[s:e]) && !x.r.secretFlag(b[s:e], false) && !equalFold(b[s:e], auth) {
		return
	}
	if v == hi {
		st.next = wJSON
		return
	}
	var q quotes
	if b[v] == '"' || b[v] == '\'' || b[v] == '\\' {
		open, end := x.closing(v, hi, &q)
		if end < 0 {
			end = hi
		}
		x.cut(v+open, end, redacted)
	}
}

// header treats what follows the name of a header, from b[v]. Its value goes to the end of the
// argument, or is the next word where the arguments are not known.
func (x *scan) header(lo, s, v, hi, rest int, st *scanState) {
	b := x.b
	end := x.valueEnd(lo, s, v, hi, rest)
	for v < end && class[b[v]]&cSpace != 0 {
		v++
	}
	if v == end {
		st.next = wHeader
		return
	}
	e := v
	for e < end && class[b[e]]&cSpace == 0 {
		e++
	}
	if x.r.scheme(b[v:e]) {
		for e < end && class[b[e]]&cSpace != 0 {
			e++
		}
		if v = e; v == end {
			st.next = wValue
			return
		}
	}
	x.cut(v, end, redacted)
}

// address looks at the "://" at b[i]. The user and the password stand behind it, in front of the
// last @ before the next slash. A password with a slash in it should be written %2F and often is
// not: if there is no @ in front of the first slash and what follows the colon is not a port,
// the password goes to the first @ after it. In a line that was cut off the @ may be missing.
func (x *scan) address(lo, i, hi int) {
	b, a := x.b, i+3
	s := i
	for s > lo && (class[b[s-1]]&(cName|cDash) != 0 || b[s-1] == '+' || b[s-1] == '.') {
		s--
	}
	if s == i || a == hi || b[a] == '/' {
		return
	}
	if s > lo && (b[s-1] == '\'' || b[s-1] == '"') {
		if n := bytes.IndexByte(b[a:hi], b[s-1]); n >= 0 {
			hi = a + n
		}
	}
	colon, at, end := -1, -1, a
	for ; end < hi; end++ {
		c := b[end]
		if c == '/' || c == '?' || c == '#' || class[c]&cSpace != 0 {
			break
		} else if c == '@' {
			at = end
		} else if c == ':' && colon < 0 && at < 0 {
			colon = end
		}
	}
	web := i-s >= 4 && equalFold(b[i-4:i], "http") || i-s >= 5 && equalFold(b[i-5:i], "https")
	if at >= 0 {
		user := at
		if colon >= 0 {
			user = colon
		}
		if pw := b[min(user+1, at):at]; web && (len(pw) == 0 || string(pw) == "x-oauth-basic") && tokenLike(b[a:user]) {
			x.cut(a, at, redacted)
		} else if colon >= 0 && portEnd(b[colon+1:at]) != ';' { // sqlserver://host:1433;user=a@b
			x.cut(colon+1, at, redacted)
		}
		return
	}
	lost := x.lost(a, hi)
	if colon < 0 {
		if lost && web && end == hi && tokenLike(b[a:end]) && bytes.IndexByte(b[a:end], '.') < 0 {
			x.cut(a, end, redacted)
		}
		return
	}
	if b[a] == '[' || colon+1 >= hi || !lost && strings.IndexByte("${<%*", b[colon+1]) >= 0 {
		return // [::1]:80, host:$PORT
	}
	if portEnd(b[colon+1:hi]) != 0 {
		if lost && end == hi {
			x.cut(colon+1, hi, redacted) // the first digits of a password, or a port: there is no telling
		}
		return
	}
	p := colon + 1
	if p >= x.noAt[0] && p < x.noAt[1] {
		p = min(x.noAt[1], hi)
	}
	for p < hi && b[p] != '@' && class[b[p]]&cSpace == 0 {
		p++
	}
	if p < hi && b[p] == '@' {
		x.cut(colon+1, p, redacted)
		return
	}
	if colon+1 > x.noAt[1] {
		x.noAt[0] = colon + 1
	}
	x.noAt[1] = max(x.noAt[1], p) // not shorter than it was: the next address may end further on
	if lost && p == hi {
		x.cut(colon+1, hi, redacted)
	}
}

// portEnd returns the byte that follows a port at the start of s, ' ' for none, and 0 if s does
// not begin with a port.
func portEnd(s []byte) byte {
	n := 0
	for n < len(s) && s[n] >= '0' && s[n] <= '9' {
		n++
	}
	switch {
	case n == 0 || n > 5:
		return 0
	case n == len(s):
		return ' '
	case strings.IndexByte("/?#,;'\")]}", s[n]) >= 0 || class[s[n]]&cSpace != 0:
		return s[n]
	}
	return 0
}

// jwt replaces the JSON Web Token that begins at b[i], if one does: three parts of at least
// eight characters each with a dot between them, the first beginning with eyJ.
func (x *scan) jwt(lo, i, hi int) {
	b := x.b
	if i < lo || i < x.noJWT || b[i] != 'e' || b[i+1] != 'y' || i > lo && class[b[i-1]]&cName != 0 {
		return
	}
	p, first := i+3, 0
	for part := 0; ; part++ {
		s := p
		for p < hi && class[b[p]]&(cName|cDash) != 0 {
			p++
		}
		if part == 0 {
			first = p
		}
		if p-s < 8 || part < 2 && (p == hi || b[p] != '.') {
			x.noJWT = first // whatever begins before the first dot fails for the same reason
			return
		}
		if part == 2 {
			x.cut(i, p, redactedJWT)
			return
		}
		p++
	}
}

// awsKey replaces the AWS access key id that begins at b[i]: AKIA or ASIA and 16 more.
func (x *scan) awsKey(lo, i, hi int) {
	b := x.b
	if i < lo || i+20 > hi || b[i] != 'A' || b[i+1] != 'K' && b[i+1] != 'S' || b[i+3] != 'A' || i > lo && class[b[i-1]]&cName != 0 ||
		i+20 < hi && class[b[i+20]]&cName != 0 {
		return
	}
	for _, c := range b[i+4 : i+20] {
		if (c < '0' || c > '9') && (c < 'A' || c > 'Z') {
			return
		}
	}
	x.cut(i, i+20, redactedAWS)
}

// equalFold compares s with w, which is in lower case. "-" in w stands for "_" too.
func equalFold(s []byte, w string) bool {
	if len(s) != len(w) {
		return false
	}
	for i, c := range s {
		if c >= 'A' && c <= 'Z' {
			c |= 0x20
		} else if c == '_' && w[i] == '-' {
			c = '-'
		}
		if c != w[i] {
			return false
		}
	}
	return true
}

// secretName reports whether a name in front of "=" or a JSON key means a secret.
func (r *redactor) secretName(name []byte) bool {
	for i, c := range name {
		for _, w := range r.words[c|0x20] {
			if len(name)-i >= len(w) && equalFold(name[i:i+len(w)], w) {
				return true
			}
		}
	}
	for _, w := range r.rules.Endings {
		if n := len(name) - len(w); n >= 0 && equalFold(name[n:], w) && (n == 0 || name[n-1] == '_') {
			return true
		}
	}
	return false
}

// secretFlag reports whether the flag called name takes a secret: its last part is one of the
// words in Flags. After two dashes a word of five letters or more needs no dash in front of it
// (--dbpassword); a short one does (--bypass), and so does each after one dash (-xpassword).
func (r *redactor) secretFlag(name []byte, double bool) bool {
	if len(name) < 3 {
		return false
	}
	for _, w := range r.flags[name[len(name)-1]|0x20] {
		n := len(name) - len(w)
		if n >= 0 && equalFold(name[n:], w) && (n == 0 || class[name[n-1]]&cDash != 0 || name[n-1] == '_' || double && len(w) > 4) {
			return true
		}
	}
	return false
}

// isSwitch reports whether the first part of a flag's name says that it takes no value.
func (r *redactor) isSwitch(name []byte) bool {
	n := bytes.IndexAny(name, "-_")
	if n < 0 || n > 8 {
		return false
	}
	return r.switches[string(bytes.ToLower(name[:n]))]
}

// isFlag reports whether the word after a flag that takes a secret is a flag itself and not the
// secret: -h, --verbose, --log-level=3, a lone - or --, and another flag that takes a secret. A
// password that begins with a dash looks different (-hunter2, --S3cret, --hunter2).
func (r *redactor) isFlag(s []byte) bool {
	if s[0] != '-' {
		return false
	}
	if len(s) == 1 {
		return true
	}
	if s[1] != '-' {
		return len(s) == 2 && class[s[1]]&cName != 0 || r.secretFlag(s[1:], false)
	}
	for i, c := range s[2:] {
		if c == '=' && i > 0 {
			return true
		}
		if (c < 'a' || c > 'z') && (i == 0 || c != '-') {
			return r.secretFlag(s[2:], true)
		}
	}
	return true
}

// scheme reports whether s is the word between "Authorization:" and the credential.
func (r *redactor) scheme(s []byte) bool {
	for _, w := range r.rules.Schemes {
		if equalFold(s, w) {
			return true
		}
	}
	return false
}

// name takes note of a word that can be the name of a program.
func (r *redactor) name(st *scanState, s []byte, started bool) {
	if bit := r.program(s, started); bit&r.after != 0 {
		st.waiting |= bit
	} else {
		st.programs |= bit
	}
}

// program returns the bit of the program that the word s names, or 0. The name is what follows
// the last slash, or what follows the last sign of a script ($(mysql, X=1;mysql), without a
// version at its end; a backslash in front keeps the shell from using an alias. started is true for the program that runs and for its first argument;
// elsewhere a name with a dot in it is a file (mysql.tar), and so is one below /var or /etc.
func (r *redactor) program(s []byte, started bool) uint16 {
	if len(s) > 2 && s[0] == '$' && s[1] != '(' { // $MYSQL, ${MYSQL}: a script that keeps its programs in variables
		s, started = bytes.ToLower(bytes.Trim(s[1:], "{}")), true
	}
	if len(s) > 2 && s[len(s)-1] == ':' { // mysql: what a program has made of its own title
		s = s[:len(s)-1]
	}
	n := len(s)
	for n > 0 && class[s[n-1]]&(cName|cDash) != 0 || started && n > 0 && s[n-1] == '.' || n > 0 && s[n-1] == '.' && n < len(s) && s[n] >= '0' && s[n] <= '9' {
		n--
	}
	name := s[n:]
	if len(name) < 2 || !r.initial[name[0]] {
		return 0
	}
	if !started && n > 0 {
		if strings.IndexByte("/;|&(`{=\\", s[n-1]) < 0 || bytes.HasPrefix(s, []byte("/var/")) || bytes.HasPrefix(s, []byte("/etc/")) || bytes.Contains(s[:n], []byte("://")) {
			return 0
		}
	}
	for len(name) > 0 && (name[len(name)-1] >= '0' && name[len(name)-1] <= '9' || name[len(name)-1] == '.') {
		name = name[:len(name)-1]
	}
	if bit := r.byName[string(name)]; bit != 0 {
		return bit
	}
	for _, p := range r.prefixes[s[n]] {
		if len(name) > len(p.name) && string(name[:len(p.name)]) == p.name {
			return p.bit
		}
	}
	return 0
}

// tokenLike reports whether the user in https://user@host is a token rather than somebody's
// name: longer than 20 bytes, a capital letter in it, or a digit that is not at the end.
func tokenLike(s []byte) bool {
	digit := false
	for _, c := range s {
		isDigit := c >= '0' && c <= '9'
		if c >= 'A' && c <= 'Z' || digit && !isDigit {
			return true
		}
		digit = isDigit
	}
	return len(s) > 20
}

// isPortMap reports whether s is a port that a container's port is mapped to: docker run
// --name mysql -p3306:3306, which looks like mysql -psecret.
func isPortMap(s []byte) bool {
	i := bytes.LastIndexByte(s, ':')
	if i < 1 || portEnd(s[i+1:]) == 0 {
		return false
	}
	for _, c := range s[:i] {
		if (c < '0' || c > '9') && strings.IndexByte(".:-[]", c) < 0 {
			return false
		}
	}
	return true
}

// selftest runs the shared corpus: every secret must be gone, from the arguments and from the
// line, and every look-alike untouched.
func (r *redactor) selftest() (pos, neg, bad int, msgs []string) {
	args := func(c redactCase) (in, out string) {
		area := []byte(strings.Join(c.Args, "\x00") + "\x00")
		in = strings.Join(c.Args, " ")
		return in, r.command(in, area, "", false)
	}
	gone := func(c redactCase, in, out string) {
		if strings.Contains(out, c.Secret) || !strings.Contains(out, "[REDACTED") {
			bad++
			msgs = append(msgs, fmt.Sprintf("positive: %q -> %q", in, out))
		}
	}
	for _, c := range r.rules.Positive {
		gone(c, c.Line, r.apply(c.Line))
	}
	for _, l := range [][]redactCase{r.rules.Positive, r.rules.PositiveArgs} {
		for _, c := range l {
			in, out := args(c)
			gone(c, in, out)
		}
	}
	for _, c := range r.rules.Negative {
		in, out := args(c)
		if line := r.apply(c.Line); out != in || line != c.Line {
			bad++
			msgs = append(msgs, fmt.Sprintf("negative: %q -> %q and %q", c.Line, out, line))
		}
	}
	return len(r.rules.Positive) + len(r.rules.PositiveArgs), len(r.rules.Negative), bad, msgs
}
