// redact.go: remove secrets from command lines before they are stored or leave the host.
// The rules and their test corpus come from sentinel/tools/redaction.py (the same list
// compiles into the DCR transform), embedded at build time as redact_rules.json.
package main

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

//go:embed redact_rules.json
var redactJSON []byte

// redactRule is one rule as redact_rules.json has it. Pattern is a regular expression in the
// RE2 dialect, which Go and the KQL of the DCR transform share. Rewrite is the replacement,
// with backslash-digit for a group. Guard and Needles are cheap tests in front of the
// expression, both against the lower-cased line: Guard is one substring that has to be there,
// Needles a list of which at least one has to be there. They only save time and must never
// keep a line from a rule that would change it; the tests run the corpus with and without them
// (fuzz_test.go, sensor_test.go).
type redactRule struct {
	Name    string   `json:"name"`
	Guard   string   `json:"guard"`
	Pattern string   `json:"pattern"`
	Rewrite string   `json:"rewrite"`
	Needles []string `json:"needles"`
	re      *regexp.Regexp
}

// redactFile is the whole file: the rules, and the corpus the rules are tested with. A
// positive case is a pair: a command line and the secret in it that must be gone afterwards.
// A negative case is a line that looks alike and must come back unchanged.
type redactFile struct {
	Rules    []redactRule `json:"rules"`
	Positive [][2]string  `json:"positive"`
	Negative []string     `json:"negative"`
}

// redactor applies the rules. on is false with --redact=false: the rules are still loaded and
// compiled, and apply returns its input. prefilter is always true outside tests and
// benchmarks, which switch it off to compare.
type redactor struct {
	on        bool
	prefilter bool
	rules     []redactRule
	corpus    redactFile
}

// Finds backslash-digit in a rewrite text, for the conversion in newRedactor.
var backref = regexp.MustCompile(`\\(\d)`)

// newRedactor parses the embedded file and compiles every rule. A rule that does not compile
// is an error at start, not a rule that is quietly skipped: a sensor that says it redacts and
// does not would be worse than one that does not start.
func newRedactor(on bool) (*redactor, error) {
	r := &redactor{on: on, prefilter: true}
	if err := json.Unmarshal(redactJSON, &r.corpus); err != nil {
		return nil, fmt.Errorf("redact_rules.json: %v", err)
	}
	for _, rule := range r.corpus.Rules {
		re, err := regexp.Compile(rule.Pattern)
		if err != nil {
			return nil, fmt.Errorf("redaction rule %s: %v", rule.Name, err)
		}
		rule.re = re
		rule.Rewrite = backref.ReplaceAllString(rule.Rewrite, `$${$1}`) // \1 (RE2, KQL) is ${1} in Go
		r.rules = append(r.rules, rule)
	}
	return r, nil
}

// apply returns s with every secret the rules know replaced. The rules are tried in the order
// of the file, each on the result of the ones before it. The lower-cased copy that Guard and
// Needles are tested against is made again after every change, so that a later rule sees what
// the earlier one produced. A nil redactor or one that is off returns s as it is.
func (r *redactor) apply(s string) string {
	if r == nil || !r.on || s == "" {
		return s
	}
	lower := strings.ToLower(s)
	for i := range r.rules {
		rule := &r.rules[i]
		if rule.Guard != "" && !strings.Contains(lower, rule.Guard) {
			continue
		}
		if r.prefilter && !hasAny(lower, rule.Needles) {
			continue
		}
		if out := rule.re.ReplaceAllString(s, rule.Rewrite); out != s {
			s = out
			lower = strings.ToLower(s)
		}
	}
	return s
}

// hasAny reports whether s contains at least one of the needles. A rule without needles has
// no cheap test, and every line goes to its expression.
func hasAny(s string, needles []string) bool {
	if len(needles) == 0 {
		return true
	}
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

// selftest runs the shared corpus: every secret must be gone, every look-alike untouched.
func (r *redactor) selftest() (pos, neg, bad int, msgs []string) {
	for _, c := range r.corpus.Positive {
		out := r.apply(c[0])
		if strings.Contains(out, c[1]) || !strings.Contains(out, "[REDACTED") {
			bad++
			msgs = append(msgs, fmt.Sprintf("positive: %q -> %q", c[0], out))
		}
	}
	for _, c := range r.corpus.Negative {
		if out := r.apply(c); out != c {
			bad++
			msgs = append(msgs, fmt.Sprintf("negative: %q -> %q", c, out))
		}
	}
	return len(r.corpus.Positive), len(r.corpus.Negative), bad, msgs
}
