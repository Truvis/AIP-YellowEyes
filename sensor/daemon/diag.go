// diag.go: what the sensor knows about its own start and state, for a person who has to find
// out why it does not do what it should.
//
//   - ye-kern's own words: its stderr is read here and passed to the log, so the loader never
//     waits for a slow journal, and its reason for giving up arrives as a FATAL frame.
//   - Modules that could not be loaded on this kernel: the sensor runs without them (unless
//     --strict) and says so in every heartbeat.
//   - SIGUSR1 prints the state, SIGUSR2 switches debug logging on and off, both without a
//     restart, because a restart destroys the state one wants to look at.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
)

// kernHello is the part of ye-kern's hello message the daemon acts on.
type kernHello struct {
	Kern     string            `json:"kern"`
	Preempt  bool              `json:"preempt_guard"`
	ABI      int               `json:"abi"`
	Release  string            `json:"release"`
	Active   string            `json:"active"`
	Missing  map[string]string `json:"missing"`
	Skipped  map[string]string `json:"skipped"`
	Snapshot string            `json:"snapshot"`
	Programs []string          `json:"programs"`
	Rung     string            `json:"rung"`  // "proc": the fallback without BPF
	Kinds    uint64            `json:"kinds"` // the record kinds the programs were loaded with, one bit each
	Audit    string            `json:"audit"` // where the messages of PAM and sshd come from: "program" (ye_audit), "messages" (the kernel's copies), "none"
}

// kernFatal is ye-kern's last word when it cannot start.
type kernFatal struct {
	Code   int    `json:"code"`
	Reason string `json:"reason"`
	Hint   string `json:"hint"`
}

// What ye-kern's exit codes mean, for the case that it could not say so itself.
var kernExit = map[int]string{
	10: "not enough privilege to load BPF programs (needs CAP_BPF and CAP_PERFMON, or root)",
	11: "the kernel has no BTF (/sys/kernel/btf/vmlinux)",
	12: "the kernel lacks a feature the sensor needs",
	13: "the kernel's verifier rejected the programs",
}

// The modules, in the order every list of them is written in.
var moduleOrder = []string{"process", "file", "network", "kernel", "logon"}

// actionsMissing lists the event types that were asked for and cannot arrive: their kernel
// program is not running, or (the fallback without BPF) their record kind is not made at all.
// sw is nil for: everything is asked for. gone is tested per program name, so it takes the
// loader's "missing" list and nothing else: a program left out because the host cannot do the
// thing at all (no module support, no IPv6) is not in it, and its event type is not missing.
// kinds is 0 when the loader did not say.
func actionsMissing(asked string, sw *switches, kinds uint64, gone func(prog string) bool) string {
	want := moduleSet(asked)
	var out []string
	for i := range actionTable {
		a := &actionTable[i]
		if a.prog == "" || !want[a.module] || (sw != nil && !sw.on[a.name]) {
			continue
		}
		miss := gone(a.prog) || a.name == "FileCreated" && (gone("ye_create") || gone("ye_create_n")) // before Linux 4.19 the two do it together
		if kinds != 0 && len(a.kinds) > 0 && kinds&(1<<a.kinds[0]) == 0 {
			miss = true
		}
		if miss {
			out = append(out, a.name)
		}
	}
	return strings.Join(out, ",")
}

// normModules returns the known modules in s, in the canonical order, always with process.
func normModules(s string) string {
	have := map[string]bool{"process": true}
	for _, m := range strings.Split(s, ",") {
		have[strings.TrimSpace(m)] = true
	}
	var out []string
	for _, m := range moduleOrder {
		if have[m] {
			out = append(out, m)
		}
	}
	return strings.Join(out, ",")
}

// missingModules lists what was asked for and is not active.
func missingModules(asked, active string) string {
	act := map[string]bool{}
	for _, m := range strings.Split(active, ",") {
		act[m] = true
	}
	var out []string
	for _, m := range strings.Split(normModules(asked), ",") {
		if !act[m] {
			out = append(out, m)
		}
	}
	return strings.Join(out, ",")
}

// onHello records what ye-kern attached. A loader from before the "active" field means
// everything asked for is running.
func (s *Sensor) onHello(data []byte) {
	// The message becomes part of every heartbeat as it is (Kern), so it has to be JSON and of a
	// sane size.
	if !json.Valid(data) || len(data) >= 8192 {
		lg.Warnf("ye-kern sent a hello message that is not valid JSON (%d bytes); ignored", len(data))
		return
	}
	s.hello = string(data)
	var h kernHello
	if json.Unmarshal(data, &h) != nil {
		return
	}
	if h.Active != "" {
		s.modules = normModules(h.Active)
		s.missing = missingModules(s.asked, s.modules)
	}
	// The programs asked for and not running, sorted, and the event types lost with them.
	progs := make([]string, 0, len(h.Missing))
	for prog := range h.Missing {
		progs = append(progs, prog)
	}
	sort.Strings(progs)
	s.missingProgs = strings.Join(progs, ",")
	s.missingActions = actionsMissing(s.asked, s.sw, h.Kinds, func(prog string) bool { _, gone := h.Missing[prog]; return gone })
	// Without ye_audit the messages about logons and accounts come only while the host's auditing is
	// on, which this process has no right to ask the kernel about.
	s.needAuditing = ""
	if h.Audit == "messages" {
		s.needAuditing = actionsMissing(s.asked, s.sw, 0, func(prog string) bool { return prog == "audit" })
	}
	s.snapshot = h.Snapshot
	s.missAtMost = h.Preempt
	lg.Debugf("loader: %s", s.hello)
	outs := make([]string, 0, len(s.sinks))
	for _, k := range s.sinks {
		outs = append(outs, k.Name())
	}
	// One line that says what is running, for whoever reads the journal first.
	lg.Infof("started: yelloweyed %s, ye-kern %s, Linux %s, modules %s, snapshot %s, output to %s", sensorVersion, h.Kern, h.Release, s.modules, s.snapshot,
		strings.Join(outs, " and "))
	if h.Rung == "proc" {
		lg.Warnf("DEGRADED: this kernel cannot run the BPF programs. Process events come from the kernel's proc connector and are read from /proc a moment later: a program that ends at once can have no command line, and there are no file, network or kernel events")
	}
	if s.needAuditing != "" {
		lg.Warnf("the kernel passes on what PAM, sshd and the account tools report only while auditing is switched on ('auditctl -e 1', or the kernel parameter audit=1). Until then these event types cannot arrive: %s. Every heartbeat says so (ActionsNeedAuditing)", s.needAuditing)
	}
	if s.snapshot == "unavailable" {
		lg.Warnf("DEGRADED: no startup snapshot on this kernel: processes older than the sensor stay unknown until they exec or fork (UnknownActors counts their events). Every heartbeat says so (Snapshot); --strict makes this fatal")
	}
	if s.missing != "" || s.missingProgs != "" {
		var why []string
		for prog, reason := range h.Missing {
			why = append(why, prog+": "+reason)
		}
		sort.Strings(why)
		mods, acts := s.missing, s.missingActions
		if mods == "" {
			mods = "none entirely"
		}
		if acts == "" {
			acts = "none"
		}
		lg.Warnf("DEGRADED: programs not running: %s. Modules without any events: %s. Event types that cannot arrive: %s. Every heartbeat says so (ProgramsMissing, ModulesMissing, ActionsMissing); --strict makes this fatal",
			strings.Join(why, "; "), mods, acts)
	}
}

// onFatal records why ye-kern gave up.
func (s *Sensor) onFatal(data []byte) {
	// Only a message of a sane size with a reason is kept. It ends up in the last heartbeat
	// (KernError) and in the log.
	var f kernFatal
	if len(data) < 4096 && json.Unmarshal(data, &f) == nil && f.Reason != "" {
		s.kernErr = &f
	}
}

// relayStderr passes ye-kern's stderr to the log, line by line. It reads until the pipe
// closes, whatever the log does with the lines, so ye-kern can never block on its stderr.
func relayStderr(r io.Reader, done chan<- struct{}) {
	defer close(done)
	br := bufio.NewReaderSize(r, 4096)
	for {
		line, err := br.ReadSlice('\n')
		if len(line) > 0 {
			text := strings.TrimRight(string(line), "\r\n")
			if err == bufio.ErrBufferFull { // an overlong line: pass on the start, skip the rest
				for err == bufio.ErrBufferFull {
					_, err = br.ReadSlice('\n')
				}
				text += " ..."
			}
			level := lvDebug // libbpf's commentary, asked for with --debug
			if strings.HasPrefix(text, "ye-kern: ") {
				level = lvWarn // ye-kern only speaks when something is not as asked
			}
			lg.line(level, text)
		}
		if err != nil {
			return
		}
	}
}

// stater is a sink that can describe itself for the state dump.
type stater interface{ State() string }

// dumpState prints what the sensor is doing, in the event loop's own goroutine (the state has
// no locks). Nothing from an event is printed.
func (s *Sensor) dumpState(now time.Time) {
	var sub, drop, rate uint64
	for k := 0; k < YE_K_MAX && s.prev != nil; k++ {
		sub += s.prev[YE_ST_SUBMIT+k]
		drop += s.prev[YE_ST_DROP+k]
		rate += s.prev[YE_ST_RATE+k]
	}
	missing := s.missing
	if missing == "" {
		missing = "none"
	}
	lg.Infof("state: version %s, up %ds, log level %s, modules %s, missing %s", sensorVersion, int(now.Sub(s.started).Seconds()),
		levelNames[lg.level.Load()], s.modules, missing)
	if s.missingProgs != "" {
		lg.Infof("state: programs not running: %s; event types that cannot arrive: %s", s.missingProgs, s.missingActions)
	}
	lg.Infof("state: events written %d, decode errors %d, unknown actors %d, own test events consumed %d, handler panics %d",
		s.cnt.written, s.cnt.decodeErr, s.cnt.unknownActor, s.cnt.suppressed, s.cnt.panics)
	lg.Infof("state: kernel submitted %d, dropped %d, rate limited %d, unaccounted %d, ring high water %d of %d bytes",
		sub, drop, rate, s.prevUnacct, s.ringHigh, s.ringSize)
	lg.Infof("state: process cache %d entries, %d evictions; self-check %s, passed %d, failed %d",
		s.cache.size(), s.cache.evictions, s.canary.state(now), s.canary.passed, s.canary.failed)
	for _, k := range s.sinks {
		extra := ""
		if st, ok := k.(stater); ok {
			extra = "; " + st.State()
		}
		lg.Infof("state: output %s: %d event(s) lost, last error: %v%s", k.Name(), k.Lost(), k.LastErr(), extra)
	}
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	lg.Infof("state: heap %d KiB, from the system %d KiB, goroutines %d, log lines dropped so far %d", m.HeapAlloc>>10, m.Sys>>10,
		runtime.NumGoroutine(), lg.lost.Load())
	where := "nowhere"
	if s.cache.proc.on() {
		where = "in " + s.cache.proc.root
	}
	lg.Infof("state: PID namespace %s: this process is %d here and %d for the kernel (0: no event of its own yet); process ids are looked up %s", s.pidNs, os.Getpid(), s.kpid, where)
	if s.hello != "" {
		lg.Infof("state: loader %s", s.hello)
	}
}

// watchSignals handles the two diagnostic signals. SIGUSR2 takes effect at once. SIGUSR1 is
// answered by the event loop at its next statistics frame; if none comes within three
// seconds, that silence is the finding and is reported from here.
func (s *Sensor) watchSignals() {
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, syscall.SIGUSR1, syscall.SIGUSR2)
	go func() {
		for sig := range ch {
			if sig == syscall.SIGUSR2 {
				next := lvDebug
				if lg.level.Load() == lvDebug {
					next = lvInfo
				}
				lg.level.Store(next)
				lg.Infof("log level is now %s (SIGUSR2 switches between info and debug)", levelNames[next])
				continue
			}
			s.requestDump(3 * time.Second)
		}
	}()
}

// requestDump asks the event loop to print the state, and reports the silence if the loop
// has not done so after wait. Each request has a number, and the watcher only speaks for its
// own: a second request inside the wait is not what the first one's watcher was waiting for.
// (Before, the watcher of an answered request took the next request for an unanswered one,
// reported a silent loader that was not silent, and the second dump never came.)
func (s *Sensor) requestDump(wait time.Duration) {
	req := s.dumpSeq.Add(1)
	s.dumpReq.Store(req)
	go func() {
		time.Sleep(wait)
		if !s.dumpReq.CompareAndSwap(req, 0) {
			return // answered, or a later request has taken its place and has a watcher of its own
		}
		last := s.lastFrame.Load()
		ago := "never"
		if last != 0 {
			ago = fmt.Sprintf("%.1f s ago", time.Since(time.Unix(0, last)).Seconds())
		}
		lg.Warnf("state: the event loop has not handled a statistics frame for %v (last frame from ye-kern: %s): ye-kern is silent or the loop is stuck in an output", wait, ago)
	}()
}
