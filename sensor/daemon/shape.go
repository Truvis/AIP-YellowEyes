// shape.go: what an event looks like when it leaves the sensor. The event itself is always the
// same list of columns; a shape says which of them an output writes, under which names, and in
// which layout.
//
// Without a shape an event is written as the columns of the Sentinel table (sentinel/table.json),
// which the KQL functions and queries of this kit expect. Everything here is for a destination
// that expects something else.
package main

import (
	"fmt"
	"sort"
	"strings"
)

type shape struct {
	only    map[string]bool   // the event types this output gets; nil: all. The sensor's reports on itself always go
	names   map[string]string // the name a column is written under; "" leaves it out. A column not in it keeps its name
	keep    map[string]bool   // the columns that are written; nil: all
	less    map[string]bool   // the members of AdditionalFields that are left out
	add     []field           // constant columns at the end
	objects bool              // AdditionalFields as a JSON object instead of a string
	ecs     bool              // Elastic Common Schema: nested objects, see ecs.go
	held    int64             // events of the types this output does not get
}

// wants reports whether this output gets an event of a type. What it does not get leaves a hole in
// the numbers there (ReportId), so it is counted, and the heartbeat has the count.
func (sh *shape) wants(action string) bool {
	if sh == nil || sh.only == nil || sh.only[action] || neverFiltered(action) {
		return true
	}
	sh.held++
	return false
}

// name is what a column is called, "" when it is not written.
func (sh *shape) name(k string) string {
	if sh.keep != nil && !sh.keep[k] {
		return ""
	}
	if n, ok := sh.names[k]; ok {
		return n
	}
	return k
}

// The columns without which nothing can be done with an event, or no loss be seen (SensorBootId and
// ReportId number the events): they can be renamed, not left out.
var mustHave = []string{"TimeGenerated", "ActionType", "DeviceName", "SensorBootId", "ReportId"}

// shapeConf is a shape as the configuration file has it.
type shapeConf struct {
	Format           string            `json:"format"`
	Events           []string          `json:"events"`
	Columns          []string          `json:"columns"`
	Drop             []string          `json:"drop"`
	Rename           map[string]string `json:"rename"`
	Add              map[string]any    `json:"add"`
	AdditionalFields string            `json:"additional_fields"`
}

// build checks the entry and makes the shape. nil means: nothing to change.
func (c *shapeConf) build() (*shape, error) {
	if c == nil {
		return nil, nil
	}
	sh := &shape{names: map[string]string{}}
	switch c.Format {
	case "", "defender":
	case "ecs":
		sh.ecs = true
		if len(c.Rename)+len(c.Columns)+len(c.Drop) > 0 || c.AdditionalFields != "" {
			return nil, fmt.Errorf("format ecs has its own names: columns, drop, rename and additional_fields do not go with it")
		}
	default:
		return nil, fmt.Errorf("unknown format %q (defender or ecs)", c.Format)
	}
	switch c.AdditionalFields {
	case "", "string":
	case "object":
		sh.objects = true
	default:
		return nil, fmt.Errorf("additional_fields must be string or object")
	}
	if c.Events != nil {
		sh.only = map[string]bool{}
		for _, n := range c.Events {
			ok := neverFiltered(n)
			for i := range actionTable {
				ok = ok || actionTable[i].written() == n
			}
			if !ok {
				return nil, fmt.Errorf("events: unknown event type %q", n)
			}
			sh.only[n] = true
		}
	}
	check := func(what string, cols ...string) error {
		for _, k := range cols {
			if !knownColumn[k] {
				return fmt.Errorf("%s: unknown column %q", what, k)
			}
		}
		return nil
	}
	if c.Columns != nil {
		if err := check("columns", c.Columns...); err != nil {
			return nil, err
		}
		sh.keep = map[string]bool{}
		for _, k := range append(append([]string{}, mustHave...), c.Columns...) {
			sh.keep[k] = true
		}
	}
	for _, k := range c.Drop {
		if m, ok := strings.CutPrefix(k, "AdditionalFields."); ok {
			if !knownMember[m] && !lateMember[m] {
				return nil, fmt.Errorf("drop: unknown member %q of AdditionalFields (upper and lower case count)", m)
			}
			if sh.less == nil {
				sh.less = map[string]bool{}
			}
			sh.less[m] = true
			continue
		}
		if err := check("drop", k); err != nil {
			return nil, err
		}
		for _, m := range mustHave {
			if k == m {
				return nil, fmt.Errorf("drop: %s has to stay: an event without it is of no use (rename it if the name is in the way)", k)
			}
		}
		sh.names[k] = ""
	}
	for k, n := range c.Rename {
		if err := check("rename", k); err != nil {
			return nil, err
		}
		if !plainName(n) {
			return nil, fmt.Errorf("rename: %q is not a usable name for %s (letters, digits, _ . @ and -)", n, k)
		}
		if v, ok := sh.names[k]; ok && v == "" {
			return nil, fmt.Errorf("%s is both dropped and renamed", k)
		}
		sh.names[k] = n
	}
	adds := make([]string, 0, len(c.Add))
	for k := range c.Add {
		adds = append(adds, k)
	}
	sort.Strings(adds)
	for _, k := range adds {
		if !plainName(k) {
			return nil, fmt.Errorf("add: %q is not a usable name (letters, digits, _ . @ and -)", k)
		}
		f := field{k: k}
		switch v := c.Add[k].(type) {
		case string:
			f.s = v
		case bool:
			f.t, f.n = fBool, b2i(v)
		case float64:
			if v != float64(int64(v)) {
				return nil, fmt.Errorf("add: %s is neither text, a whole number, true nor false", k)
			}
			f.t, f.n = fInt, int64(v)
		default:
			return nil, fmt.Errorf("add: %s is neither text, a whole number, true nor false", k)
		}
		sh.add = append(sh.add, f)
	}
	if sh.ecs {
		// The same rule for nested names: an object that is written already cannot be opened again.
		value := map[string]bool{}
		for _, f := range sh.add {
			value[f.k] = true
		}
		for _, f := range sh.add {
			head, _, _ := strings.Cut(f.k, ".")
			if ecsUsed[head] {
				return nil, fmt.Errorf("add: with format ecs a name cannot begin with %q, which the event writes itself (labels.%s would do)", head, f.k)
			}
			if strings.HasPrefix(f.k, ".") || strings.HasSuffix(f.k, ".") || strings.Contains(f.k, "..") {
				return nil, fmt.Errorf("add: %q has an empty part between its dots", f.k)
			}
			for i := range f.k {
				if f.k[i] == '.' && value[f.k[:i]] {
					return nil, fmt.Errorf("add: %s is a value and cannot hold %s as well", f.k[:i], f.k)
				}
			}
		}
		sortNested(sh.add)
	}
	// Two columns under one name would make a JSON object that readers understand differently.
	if !sh.ecs {
		by := map[string]string{}
		for _, k := range columnNames {
			if n := sh.name(k); n != "" {
				if o, dup := by[n]; dup {
					return nil, fmt.Errorf("%s and %s would both be written as %q", o, k, n)
				}
				by[n] = k
			}
		}
		for _, f := range sh.add {
			if o, dup := by[f.k]; dup {
				return nil, fmt.Errorf("add: %s is already the name of the column %s", f.k, o)
			}
		}
	}
	return sh, nil
}

// sortNested puts names with dots in an order in which the fields of one object stand together:
// part by part, not byte by byte ("a-b" is between "a" and "a.b" otherwise).
func sortNested(f []field) {
	sort.Slice(f, func(i, j int) bool {
		return strings.ReplaceAll(f[i].k, ".", "\x00") < strings.ReplaceAll(f[j].k, ".", "\x00")
	})
}

// The members that are added behind the filters: they can be left out, not filtered by.
var lateMember = map[string]bool{"Tags": true, "RepeatCount": true, "RepeatFirstSeen": true, "RepeatOfReportId": true}

// maxName is how long a name in the configuration, or a tag, can be.
const maxName = 128

// plainName reports whether a name can stand in a JSON object without escapes.
func plainName(s string) bool {
	if s == "" || len(s) > maxName {
		return false
	}
	return strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.@-") == ""
}

// renderAs writes an event in a shape. A nil shape is the plain form.
func renderAs(dst []byte, e *Event, ascii bool, sh *shape) []byte {
	switch {
	case sh == nil:
		return render(dst, e, ascii)
	case sh.ecs:
		return renderECS(dst, e, ascii, sh)
	}
	dst = append(dst, '{')
	first := true
	put := func(k string, f *field) {
		if !first {
			dst = append(dst, ',')
		}
		first = false
		dst = append(dst, '"')
		dst = append(dst, k...)
		dst = append(dst, '"', ':')
		if sh.objects && f.k == "AdditionalFields" {
			dst = appendRaw(dst, f.s, ascii)
			return
		}
		dst = appendValue(dst, f, ascii)
	}
	for i := range e.f {
		k := sh.name(e.f[i].k)
		if k == "" {
			continue
		}
		if sh.less != nil && e.f[i].k == "AdditionalFields" {
			f := e.f[i]
			if f.s = without(f.s, sh.less); f.s != "" {
				put(k, &f)
			}
			continue
		}
		put(k, &e.f[i])
	}
	for i := range sh.add {
		put(sh.add[i].k, &sh.add[i])
	}
	return append(dst, '}')
}

// appendRaw copies text that is JSON already. In ASCII mode the characters that mode does not
// allow are escaped; they can only stand inside strings, where an escape means the same.
func appendRaw(dst []byte, s string, ascii bool) []byte {
	if !ascii {
		return append(dst, s...)
	}
	for _, r := range s {
		switch {
		case r == ';':
			dst = append(dst, '\\', 'u', '0', '0', '3', 'b')
		case r < 0x80:
			dst = append(dst, byte(r))
		case r >= 0x10000:
			r -= 0x10000
			dst = appendU(dst, 0xd800+(r>>10)&0x3ff)
			dst = appendU(dst, 0xdc00+r&0x3ff)
		default:
			dst = appendU(dst, r)
		}
	}
	return dst
}
