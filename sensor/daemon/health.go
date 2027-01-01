// health.go: the sensor reporting on itself. Loss is never silent: every place a record can
// be lost has a counter, and a change in any counter becomes a SensorDropped event.
//
//	ring_full   kernel programs could not put a record in the ring buffer
//	rate_limit  the per-process file-event limit suppressed records
//	recursion   a program was skipped because it was already running on that CPU
//	no_owner    a TCP outcome had no recorded connector
//	io_uring    a file operation of a ring could not be reported (count = operations)
//	decode      a record failed to parse (or made a handler panic)
//	output      a sink could not deliver events (count = events)
//	audit       the kernel could not deliver audit messages to the logon module (count = times)
//	logon_table_full   more sessions or attempts were open at a time than the logon module follows
//	unaccounted the kernel programs submitted records that never came out of the ring buffer:
//	            something else read the ring. This must stay 0; it is not a load problem.
//	selfcheck_failed   the sensor's own test file event did not come back
//
// Events that name a process (they carry InitiatingProcess columns):
//
//	rate_limit_started the process that ran into the file-event rate limit
//	syscall_skipped    a syscall reported success without having run (--verify-entry)
//	object_mismatch    the descriptor a syscall returned held something else when looked at, or an
//	                   argument was gone
//	proc_read_blocked  fallback without BPF: reading about this process in /proc did not come back
package main

import (
	"os"
	"path/filepath"
	"sort"
	"time"
)

// onStats handles a statistics frame from ye-kern (struct ye_stats_frame in ye_abi.h, read by
// offset). It is the daemon's clock: loss is reported from it, and the self-check, the cache
// clean-up and the heartbeat are driven by it.
// The kernel's counters only grow, so each report is the difference to the previous frame
// (s.prev). A frame that is too short is counted as a decode error and changes nothing.
func (s *Sensor) onStats(b []byte, now time.Time) {
	if len(b) < (4+YE_ST_MAX)*8 {
		s.cnt.decodeErr++
		return
	}
	// Tables of one slot per counter: a frame from a loader with more of them is read as far as known.
	ringAvail, ringSize, misses, unacct := le.Uint64(b[0:8]), le.Uint64(b[8:16]), le.Uint64(b[16:24]), le.Uint64(b[24:32])
	st := make([]uint64, YE_ST_MAX)
	for i := range st {
		st[i] = le.Uint64(b[32+i*8:])
	}
	// ye-kern reports the largest backlog of each of its periods (one second). The heartbeat shows
	// the largest since the one before it.
	s.ringPeak = max(s.ringPeak, ringAvail)
	if ringAvail > s.ringHigh {
		s.ringHigh = ringAvail
	}
	s.ringSize = ringSize
	if s.prev == nil {
		s.prev = make([]uint64, YE_ST_MAX)
	}
	// By record kind: lost because the ring was full, and suppressed by the rate limit.
	s.reportDrops("ring_full", st, YE_ST_DROP, now)
	s.reportDrops("rate_limit", st, YE_ST_RATE, now)
	if d := st[YE_ST_NOOWNER] - s.prev[YE_ST_NOOWNER]; d > 0 {
		s.dropped("no_owner", int64(d), "", now)
	}
	if d := st[YE_ST_URING] - s.prev[YE_ST_URING]; d > 0 {
		s.dropped("io_uring", int64(d), "", now)
	}
	// All ones: ye-kern could not ask the kernel (emit_stats in ye-kern.c).
	if misses == ^uint64(0) {
		s.missUnknown = true
	} else if misses > s.prevMiss {
		// Where a program can be preempted the kernel counts every system call that passed it by,
		// nearly all of them of no interest here, and the second copy saw most of the others. That
		// is no loss anybody could name, so it goes into the heartbeat and not into an event.
		if !s.missAtMost {
			s.dropped("recursion", int64(misses-s.prevMiss), "", now)
		}
		s.prevMiss = misses
	}
	if unacct > s.prevUnacct {
		s.dropped("unaccounted", int64(unacct-s.prevUnacct), "", now)
		s.prevUnacct = unacct
	}
	// The daemon's own counters are treated the same way.
	if d := s.cnt.decodeErr - s.prevCnt.decodeErr; d > 0 {
		s.dropped("decode", d, "", now)
	}
	// An output that is down loses the report about its losses as well. So the first one is written at once
	// and after that one a minute, with everything since the last.
	if lost := s.outputLost(); lost > s.prevLost && !recent(now, s.lastLost, time.Minute) {
		d := lost - s.prevLost
		s.prevLost, s.lastLost = lost, now
		s.dropped("output", d, "", now)
		// Also say it where an operator looks first (the journal), but not once per second.
		if now.Sub(s.lastOutLog) >= time.Minute {
			s.lastOutLog = now
			for _, k := range s.sinks {
				if k.Lost() > 0 && k.LastErr() != nil {
					lg.Warnf("output to %s is failing (%d events lost so far): %v", k.Name(), k.Lost(), k.LastErr())
				}
			}
		}
	}
	if d := st[YE_ST_AUDITLOST] - s.prev[YE_ST_AUDITLOST]; d > 0 {
		s.dropped("audit", int64(d), "", now) // the kernel could not hand over messages of the logon module; it does not say how many
	}
	copy(s.prev, st)
	s.prevCnt = s.cnt
	if s.live {
		s.clock.sync() // a step of the wall clock shows within a second
	}
	s.logonTick(now, false)
	s.writeRepeats(now, false)

	// The periodic work: a self-check that is overdue; the process cache (once a minute a sweep
	// against /proc, otherwise only the exited entries whose time is up); and the heartbeat when
	// it is due, followed by the next self-check.
	s.checkCanary(now)
	if now.Sub(s.lastSweep) >= time.Minute {
		s.lastSweep = now
		s.cache.sweep(uint64(boottimeNow()))
	} else {
		s.cache.reap(uint64(boottimeNow()))
	}
	if now.Sub(s.lastBeat) >= s.beatEvery-beatSlack {
		s.heartbeat("interval", now)
		s.startCanary()
	}
}

// recent reports whether t is less than d ago. A time that lies ahead is not: the clock was set back.
func recent(now, t time.Time, d time.Duration) bool {
	age := now.Sub(t)
	return age > -2*time.Second && age < d
}

// The heartbeat is decided when ye-kern's statistics frame arrives, about once a second. A
// frame that arrives a few milliseconds before the interval is over must count as due, or
// the heartbeat slips by a whole frame (seen as a 2 s pause at --heartbeat 1s).
const beatSlack = 250 * time.Millisecond

// reportDrops writes one SensorDropped event for a group of per-kind counters (base is
// YE_ST_DROP or YE_ST_RATE) if any of them grew since the previous frame: the total, and
// under ByKind how many of each kind, in the order of the kind numbers.
func (s *Sensor) reportDrops(reason string, st []uint64, base int, now time.Time) {
	var total int64
	var a af
	kinds := make([]int, 0, 8)
	for k := range kindName {
		kinds = append(kinds, int(k))
	}
	sort.Ints(kinds)
	for _, k := range kinds {
		if d := st[base+k] - s.prev[base+k]; d > 0 {
			total += int64(d)
			a.I(kindName[uint8(k)], int64(d))
		}
	}
	if total > 0 {
		s.dropped(reason, total, a.String(), now)
	}
}

// withheld counts the events that outputs were configured not to get, in all and by output.
func (s *Sensor) withheld() (n int64, by string) {
	var a af
	for _, k := range s.sinks {
		name, sh := "", (*shape)(nil)
		switch v := k.(type) {
		case *fileSink:
			name, sh = "files", v.shape
		case *syslogSink:
			name, sh = "syslog", v.shape
		case *stdoutSink:
			name, sh = "stdout", v.shape
		}
		if sh != nil && sh.held > 0 {
			n += sh.held
			a.I(name, sh.held)
		}
	}
	return n, a.String()
}

// dropped writes a SensorDropped event: the reason (one of the list at the top of this file),
// the count and, where there is one, the count by record kind as JSON. It names no process;
// the notices in sensor.go are the events that do.
func (s *Sensor) dropped(reason string, count int64, byKind string, now time.Time) {
	e := s.begin("SensorDropped", now)
	var a af
	a.S("Reason", reason)
	a.I("Count", count)
	if byKind != "" {
		a.Raw("ByKind", byKind)
	}
	e.AF(&a)
	s.emit(e, now)
}

// heartbeat writes a SensorHeartbeat event: what the sensor runs with and every total since
// it started. reason is start, interval, stop or kern_exit. The clock offset is read again
// first, so a step of the wall clock shows from here on. A reader of the table can tell from
// this one event type whether a host is covered: which modules run, which event types cannot
// arrive, whether anything was lost, and whether the self-check still passes.
func (s *Sensor) heartbeat(reason string, now time.Time) {
	if s.live {
		s.clock.sync()
	}
	s.lastBeat = now
	// The totals over all record kinds, from the last statistics frame.
	var sub, drop, rate uint64
	for k := 0; k < YE_K_MAX && s.prev != nil; k++ {
		sub += s.prev[YE_ST_SUBMIT+k]
		drop += s.prev[YE_ST_DROP+k]
		rate += s.prev[YE_ST_RATE+k]
	}
	e := s.begin("SensorHeartbeat", now)
	var a af
	a.S("Reason", reason)
	a.I("UptimeSec", int64(now.Sub(s.started).Seconds()))
	a.S("Modules", s.modules)
	a.S("ModulesMissing", s.missing)        // asked for, and none of its programs runs on this kernel: no events of it at all
	a.S("ProgramsMissing", s.missingProgs)  // the kernel programs asked for that are not running
	a.S("ActionsMissing", s.missingActions) // the event types that cannot arrive because of it; all three are empty when all is as asked
	if s.needAuditing != "" {
		a.S("ActionsNeedAuditing", s.needAuditing) // these arrive only while the host's auditing is on; the sensor cannot tell whether it is
	}
	if s.sw != nil {
		a.S("Profile", s.sw.profile)
		a.S("ActionsOff", s.sw.off(s.modules)) // switched off on purpose, by the profile or the configuration
		if s.raw {
			a.S("Detail", "full")
		} else {
			a.S("Detail", "basic")
		}
	}
	a.S("Config", s.config)     // where the settings come from: builtin, missing (the file given is not there), or the start of the file's SHA-256
	a.S("Snapshot", s.snapshot) // how processes older than the sensor were learned: full, lite (command lines from /proc), none (not asked for), unavailable (asked for, cannot run here)
	if reason == "kern_exit" {
		a.I("KernExitCode", int64(s.kernCode))
		if s.kernErr != nil {
			r := s.kernErr.Reason // plain ASCII from ye-kern
			if len(r) > 300 {
				r = r[:300]
			}
			a.S("KernError", r)
		} else if kernExit[s.kernCode] != "" {
			a.S("KernError", kernExit[s.kernCode])
		}
	}
	a.I("Written", s.cnt.written)
	if len(s.written) > 0 {
		a.Raw("WrittenByAction", countsJSON(s.writtenBy()))
	}
	if n := s.filt.dropped(); n > 0 {
		a.I("Filtered", n)
		a.Raw("FilteredByRule", s.filt.json(false))
	}
	if v := s.filt.json(true); v != "" {
		a.Raw("TaggedByRule", v)
	}
	if s.reps != nil {
		a.I("RepeatsCounted", s.reps.total)
	}
	if n, by := s.withheld(); n > 0 {
		a.Raw("WithheldByOutput", by) // events an output is not to get: the holes in its ReportId
	}
	if s.cnt.unwatched > 0 {
		a.I("OpensNotWatched", s.cnt.unwatched) // the name was on the watch list and the path was not
	}
	a.I("KernelSubmitted", int64(sub))
	a.I("KernelDropped", int64(drop))
	a.I("RateLimited", int64(rate))
	if s.missUnknown {
		a.I("RecursionMisses", -1) // this kernel does not let an unprivileged process ask
	} else if s.missAtMost {
		a.I("RecursionMissesAtMost", int64(s.prevMiss))
	} else {
		a.I("RecursionMisses", int64(s.prevMiss))
	}
	a.I("Unaccounted", int64(s.prevUnacct))
	a.I("DecodeErrors", s.cnt.decodeErr)
	a.I("OutputErrors", s.outputLost())
	for _, k := range s.sinks {
		if fs, ok := k.(*fileSink); ok && fs.early > 0 {
			a.I("FilesRemovedEarly", fs.early) // to stay within --max-mb or --min-free-mb: a slow reader has missed them
		}
	}
	a.I("UnknownActors", s.cnt.unknownActor)
	if s.prev != nil {
		a.I("NoOwner", int64(s.prev[YE_ST_NOOWNER]))
		a.I("IoUringLost", int64(s.prev[YE_ST_URING]))
		a.I("IoUringMissesAtMost", int64(s.prev[YE_ST_URINGMISS]))
		a.I("SyscallsSkipped", int64(s.prev[YE_ST_SKIPPED]))
		a.I("ObjectMismatches", int64(s.prev[YE_ST_MISMATCH]))
		a.I("KernelRepeats", int64(s.prev[YE_ST_SEEN])+s.cnt.ownFlows) // the same process and file or peer again within the window (--seen)
		a.I("UdpReplies", int64(s.prev[YE_ST_REPLY]))                  // datagrams of UDP servers to their clients beyond the sample that is reported
	}
	if s.logon != nil && s.logon.on {
		// 0 on a host where somebody has logged on means that auditing is switched off there
		// ("auditctl -s"): LogonSuccess then comes from session numbers and LogonFailed not at all.
		a.I("AuditMessages", s.logon.messages)
	}
	a.I("CacheSize", int64(s.cache.size()))
	a.I("CacheEvictions", s.cache.evictions)
	a.I("RingBytes", int64(s.ringSize))
	a.I("RingHighWater", int64(s.ringPeak)) // the highest since the last heartbeat
	s.ringPeak = 0
	a.S("PidNamespace", s.pidNs)
	a.S("ProcLookups", s.procLookups())
	// The sensor's own log, for whoever reads only the events: lines that did not get out since
	// the start, and whether the last one did. A journal that was stopped and started again
	// leaves a service with a dead stderr until the service is restarted.
	a.I("LogLinesDropped", lg.lost.Load())
	a.I("LogBroken", b2i(lg.broken.Load()))
	a.S("SelfCheck", s.canary.state(now))
	a.I("SelfChecksPassed", s.canary.passed)
	a.I("SelfChecksFailed", s.canary.failed)
	a.I("Uid", int64(os.Geteuid()))
	for _, k := range s.sinks {
		if sl, ok := k.(*syslogSink); ok {
			a.I("SyslogShortened", sl.Shortened)
			a.I("SyslogReconnects", sl.Reconnects())
		}
	}
	if s.hasher != nil && s.hasher.on {
		a.I("HashSkipped", s.hasher.Skipped)
	}
	if s.hello != "" {
		a.Raw("Kern", s.hello)
	}
	e.AF(&a)
	s.emit(e, now)
	lg.Debugf("heartbeat (%s): written %d, kernel submitted %d, dropped %d, rate limited %d, unaccounted %d, cache %d, ring high water %d, self-check %s",
		reason, s.cnt.written, sub, drop, rate, s.prevUnacct, s.cache.size(), s.ringHigh, s.canary.state(now))
}

// countsJSON writes counts by name, sorted.
func countsJSON(m map[string]int64) string {
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	var a af
	for _, k := range names {
		a.I(k, m[k])
	}
	return a.String()
}

// The self-check: the daemon creates and deletes one file and expects to see its own two
// events come back through the kernel. That exercises the syscall table, the FMODE_CREATED
// constant (not in BTF, so it cannot be relocated), the path walk, the ring buffer and the
// pipe. It runs at start and again after every heartbeat, so a sensor that has stopped
// seeing file events says so within one interval instead of looking healthy. The two events
// are consumed here and never written out. Where one of the two event types is switched off in the
// kernel the other one is waited for alone, and with both off there is no check.
type canary struct {
	dir     string    // where the test file is made; "": the temporary directory
	enabled bool      // set once the file module runs with a live kernel side
	want    int       // what has to be seen: the bits of seen (0: both)
	name    string    // file name of the round in flight ("" if none)
	at      time.Time // when the round in flight started
	seen    int       // bit 0: create seen, bit 1: delete seen
	other   uint32    // a process other than this daemon that produced the round's name, if any
	last    string    // result of the last round: file:ok, file:FAILED or file:cannot_run
	passed  int64     // rounds that came back, since start
	failed  int64     // rounds that did not
}

// canaryWants says which of the two events the check can wait for.
func (s *Sensor) canaryWants() int {
	want := 0
	if s.sw == nil || s.sw.on["FileCreated"] {
		want |= 1
	}
	if s.sw == nil || s.sw.on["FileDeleted"] {
		want |= 2
	}
	return want
}

// How long a round may take before it counts as failed: far longer than the way through the
// kernel, the ring and the pipe takes.
const canaryWait = 5 * time.Second

// startCanary begins a round unless one is in flight: it creates a file with a random name and
// removes it at once. The two events this causes are what isCanary waits for. If the file
// cannot be made the check says so (file:cannot_run) and the round does not count as failed.
func (s *Sensor) startCanary() {
	c := &s.canary
	if !c.enabled || c.name != "" {
		return
	}
	dir := c.dir
	if dir == "" {
		dir = os.TempDir()
	}
	// A random name: in a shared directory nobody can pre-create it to keep the check from running.
	f, err := os.CreateTemp(dir, ".yelloweye-selfcheck-*")
	if err != nil {
		c.last = "file:cannot_run"
		return
	}
	c.name, c.at, c.seen, c.other = filepath.Base(f.Name()), time.Now(), 0, 0
	f.Close()
	os.Remove(f.Name())
}

// isCanary reports whether a file event is one of the self-check's own, and consumes it if
// so. name is the file name in the event; bit is 1 for the create and 2 for the delete. An
// event with the round's name from another process is not ours: the process is noted (other)
// and the event is written like any other.
func (s *Sensor) isCanary(pid uint32, name string, bit int) bool {
	c := &s.canary
	if c.name == "" || name != c.name {
		return false
	}
	if s.kpid == 0 || (pid != s.kpid && s.kpidFrom != "event") {
		// The name is random and a moment old, so whoever produced it first is this daemon, and
		// the event says what the kernel calls it. That settles it: at once, not when the
		// round times out, because until then a wrong assumption has lookups going to a /proc
		// that numbers other processes.
		s.learnPid(pid)
	}
	if pid != s.kpid {
		c.other = pid
		return false
	}
	s.kpidFrom = "event" // the assumption held
	c.seen |= bit
	s.cnt.suppressed++
	if want := c.want; (want == 0 && c.seen == 3) || (want != 0 && c.seen&want == want) {
		c.name, c.last = "", "file:ok"
		c.passed++
	}
	return true
}

// state is the SelfCheck value of the heartbeat: not_run, file:pending while the first round
// is in flight, and after that the result of the last round that ended.
func (c *canary) state(now time.Time) string {
	switch {
	case c.name != "" && c.last == "":
		return "file:pending"
	case c.last == "":
		return "not_run"
	}
	return c.last
}

// checkCanary raises SensorDropped when a round did not come back in time.
func (s *Sensor) checkCanary(now time.Time) {
	c := &s.canary
	if c.name == "" || now.Sub(c.at) < canaryWait {
		return
	}
	c.name, c.last = "", "file:FAILED"
	c.failed++
	s.dropped("selfcheck_failed", 1, "", now)
}

// learnPid takes the daemon's process id as the kernel numbers it from its own first event.
// If that is the id it has here, this is the host's PID namespace whatever the link said.
//
// What the daemon assumed until then (from the namespace link, or from --procfs) is dropped
// when the event says otherwise, and with it the view the assumption opened.
func (s *Sensor) learnPid(pid uint32) {
	was, from := s.kpid, s.kpidFrom
	s.kpid, s.kpidFrom = pid, "event"
	switch {
	case from == "procfs" && pid != was:
		lg.Warnf("--procfs %s does not show the kernel's process ids (this process is %d for the kernel, %d there): lookups are off", s.cache.proc.root, pid, was)
		s.cache.proc = procView{}
	case from == "here" && pid != was:
		lg.Warnf("the self-check's file came back under process id %d, not %d: this is not the host's PID namespace after all, lookups in /proc are off", pid, was)
		s.cache.proc = procView{}
	}
	if pid == uint32(os.Getpid()) {
		if s.pidNs != "host" || !s.cache.proc.on() {
			lg.Infof("the kernel numbers this process as /proc does (%d): this is the host's PID namespace, lookups in /proc are on", pid)
			s.pidNs, s.cache.proc = "host", procView{root: "/proc"}
		}
		return
	}
	s.pidNs = "own"
	lg.Debugf("this process is %d here and %d for the kernel", os.Getpid(), pid)
}

// procLookups says for the heartbeat whether process ids are looked up anywhere.
func (s *Sensor) procLookups() string {
	if s.cache.proc.on() {
		return "on"
	}
	return "off"
}

// b2i is 1 for true: AdditionalFields carries numbers and markers, and no false.
func b2i(b bool) int64 {
	if b {
		return 1
	}
	return 0
}
