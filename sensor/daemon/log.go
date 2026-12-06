// log.go: what the sensor says about itself, on stderr.
//
// Three rules, each with a test:
//
//  1. Logging never holds up the event loop. Lines go through a bounded queue to one writer;
//     if stderr is not being read (a stalled journal, a full pipe) lines are dropped and
//     counted, and the count is printed once stderr moves again.
//  2. A reader that went away does not end the sensor. SIGPIPE is ignored in main, a failed
//     write is remembered, and the sensor carries on without its log.
//  3. Nothing from an event is ever logged: no command line, no path, no user name. Debug
//     output describes what the sensor is doing, not what it saw. The journal has other
//     readers than the events files.
//
// Under systemd each line carries the "<N>" priority prefix that journald understands, so
// "journalctl -u yelloweyed -p warning" works. Elsewhere the lines are plain.
package main

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Log levels, in the order of how much is said. A line is written when its level is at or
// below the level that is set.
const (
	lvError int32 = iota
	lvWarn
	lvInfo
	lvDebug
)

// The names --log-level takes, by level number.
var levelNames = []string{"error", "warn", "info", "debug"}

// syslog priorities for the journal prefix: err, warning, info, debug
var journalPrio = []string{"<3>", "<4>", "<6>", "<7>"}

const (
	logQueue     = 512 // lines that may wait for stderr
	logPerSecond = 400 // more than this in one second is noise, whatever the level
)

// logger is the one log of the process. emit() may be called from any goroutine and only puts
// a finished line into the queue; run() is the one goroutine that writes. The members without
// a note: level is the level in force (SIGUSR2 changes it), journal says whether lines get the
// priority prefix, w is stderr, q the queue, stop and done end the writer, sec and inSec count
// the lines of the current second for the rate cap, and once makes close() safe to call twice.
type logger struct {
	level   atomic.Int32
	journal bool
	w       io.Writer
	q       chan string
	stop    chan struct{}
	done    chan struct{}
	dropped atomic.Int64 // lines dropped since the last one written (queue full, rate cap): announced with the next line
	lost    atomic.Int64 // every line that did not get out since the start: dropped, or the write failed
	broken  atomic.Bool  // the last write failed
	sec     atomic.Int64
	inSec   atomic.Int64
	once    sync.Once
}

// newLogger starts the writer. The level is info until main() has read the options.
func newLogger(w io.Writer, journal bool) *logger {
	l := &logger{w: w, journal: journal, q: make(chan string, logQueue), stop: make(chan struct{}), done: make(chan struct{})}
	l.level.Store(lvInfo)
	go l.run()
	return l
}

// stderrIsJournal reports whether stderr goes straight to journald. systemd says so in
// $JOURNAL_STREAM as "device:inode" of the stream it connected.
func stderrIsJournal() bool {
	dev, ino, ok := strings.Cut(os.Getenv("JOURNAL_STREAM"), ":")
	if !ok {
		return false
	}
	var st syscall.Stat_t
	if syscall.Fstat(2, &st) != nil {
		return false
	}
	d, e1 := strconv.ParseUint(dev, 10, 64)
	i, e2 := strconv.ParseUint(ino, 10, 64)
	return e1 == nil && e2 == nil && d == uint64(st.Dev) && i == st.Ino
}

// lg is the log everything in the daemon writes to. It exists before main() runs, so that
// even a mistake in the options is reported the same way as everything else.
var lg = newLogger(os.Stderr, stderrIsJournal())

// parseLevel turns a name into a level.
func parseLevel(s string) (int32, error) {
	for i, n := range levelNames {
		if s == n {
			return int32(i), nil
		}
	}
	return lvInfo, fmt.Errorf("--log-level must be one of %s", strings.Join(levelNames, ", "))
}

// run writes queued lines until close() is called, and then what is in the queue at that moment.
func (l *logger) run() {
	defer close(l.done)
	for {
		select {
		case line := <-l.q:
			l.out(line)
		case <-l.stop: // write what is queued, then end; later lines stay in the queue unread
			for {
				select {
				case line := <-l.q:
					l.out(line)
				default:
					return
				}
			}
		}
	}
}

// out writes one line, with a note in front of it if lines were dropped since the last one
// that got out.
func (l *logger) out(line string) {
	if n := l.dropped.Swap(0); n > 0 {
		l.write(lvWarn, fmt.Sprintf("yelloweyed: %d log line(s) were dropped: stderr was not being read, or there were too many", n))
	}
	l.writeRaw(line)
}

// write formats a message and writes it at once, past the queue. Only the writer uses it.
func (l *logger) write(level int32, msg string) { l.writeRaw(l.format(level, msg)) }

// writeRaw is the one place that writes to stderr. A failure is remembered (LogBroken in the
// heartbeat) and counted (LogLinesDropped); the next write that succeeds clears the first.
func (l *logger) writeRaw(line string) {
	if _, err := io.WriteString(l.w, line); err != nil {
		l.broken.Store(true) // stderr is gone (EPIPE) or failing: the sensor goes on without it
		l.lost.Add(1)
		return
	}
	l.broken.Store(false)
}

// format makes one line of a message, with the journal's priority prefix when stderr is the
// journal.
func (l *logger) format(level int32, msg string) string {
	// One message, one line: a line break inside it would start a line without a prefix.
	msg = strings.NewReplacer("\n", " ", "\r", " ").Replace(msg)
	if l.journal {
		return journalPrio[level] + msg + "\n"
	}
	return msg + "\n"
}

// enabled reports whether lines of this level are written at the moment.
func (l *logger) enabled(level int32) bool { return level <= l.level.Load() }

// emit queues a line or drops it, and never waits. There are two limits: beyond logPerSecond
// lines in one second everything is dropped, whatever its level, and a line that finds the
// queue full is dropped. Either way the line is counted twice: in dropped, which is announced
// with the next line that gets out, and in lost, the total the heartbeat shows.
func (l *logger) emit(level int32, msg string) {
	if !l.enabled(level) {
		return
	}
	now := time.Now().Unix()
	if l.sec.Swap(now) != now {
		l.inSec.Store(0)
	}
	if l.inSec.Add(1) > logPerSecond {
		l.dropped.Add(1)
		l.lost.Add(1)
		return
	}
	select {
	case l.q <- l.format(level, msg):
	default:
		l.dropped.Add(1)
		l.lost.Add(1)
	}
}

// The four levels. Every line of the daemon's own begins with its name, which tells it from
// the lines of ye-kern that pass through the same log.
func (l *logger) Errorf(format string, a ...any) {
	l.emit(lvError, "yelloweyed: "+fmt.Sprintf(format, a...))
}
func (l *logger) Warnf(format string, a ...any) {
	l.emit(lvWarn, "yelloweyed: "+fmt.Sprintf(format, a...))
}
func (l *logger) Infof(format string, a ...any) {
	l.emit(lvInfo, "yelloweyed: "+fmt.Sprintf(format, a...))
}
func (l *logger) Debugf(format string, a ...any) {
	if l.enabled(lvDebug) { // the arguments of a debug call may be costly to format
		l.emit(lvDebug, "yelloweyed: debug: "+fmt.Sprintf(format, a...))
	}
}

// line passes on a line someone else wrote (ye-kern, libbpf) at the given level.
func (l *logger) line(level int32, text string) { l.emit(level, text) }

// close gives the writer a moment to finish and returns. It never waits long: at exit a
// stderr that nobody reads must not keep the sensor from ending.
func (l *logger) close(wait time.Duration) {
	l.once.Do(func() { close(l.stop) })
	select {
	case <-l.done:
	case <-time.After(wait):
	}
}
