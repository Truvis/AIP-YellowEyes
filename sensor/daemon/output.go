// output.go: where events go. A sink gets the structured event and renders it itself, so
// the file sink can write UTF-8 and the syslog sink 7-bit ASCII from the same event.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
)

// Sink is one output. Write gets an event and its time (UTC) and must not wait for anything
// slow: it is called from the loop that reads the kernel's records. The error it returns is
// for tests. The caller goes on whatever happens, and the sink itself counts what it could
// not deliver (Lost) and keeps the last reason (LastErr). Flush is called whenever the loop
// has caught up with the kernel, Close once at the end.
type Sink interface {
	Write(e *Event, t time.Time) error
	Flush() error
	Close() error
	Lost() int64  // events this sink accepted or was given and could not deliver, so far
	Name() string // for the operator: which output
	LastErr() error
}

// ---- JSON Lines files for Azure Monitor Agent ------------------------------------------

// fileSink appends to events-YYYYMMDDHH.json in one directory. Files are never renamed
// (AMA would re-read them). The directory is opened once and every file is created
// relative to that descriptor with O_NOFOLLOW, so a symlink planted in the directory or a
// later swap of the path cannot redirect the output.
type fileSink struct {
	dirPath string                     // the directory as it was given, for messages
	dir     *os.File                   // the directory, opened once
	hour    string                     // YYYYMMDDHH of the file being written
	hourNum int64                      // hours since the epoch of the file being written
	f       *os.File                   // the file being written; nil before the first event and after a failed rotate
	buf     []byte                     // whole lines that have not been written yet
	pending int64                      // events in buf
	keep    time.Duration              // --keep-hours; 0: files are never removed because of their age
	lastGC  time.Time                  // when old files were last looked for
	lost    int64                      // events that did not reach a file
	resync  bool                       // the file ends in half a line: start the next write on a new line
	max     int64                      // --max-mb in bytes: what all files together may take; 0: no limit
	minFree int64                      // --min-free-mb in bytes: what has to stay free on the file system; 0: nothing
	space   func() (free, floor int64) // room, replaceable in tests
	size    int64                      // what the files take, as of the last look and with what was written since
	slack   int64                      // how much more than that was free at the last look
	looked  time.Time                  // when that was, and the free space looked at
	since   int64                      // bytes written since
	full    error                      // why nothing is written at the moment; nil: it is
	early   int64                      // files removed before their time to make room (FilesRemovedEarly in the heartbeat)
	err     error                      // the last error
	shape   *shape                     // what the events look like in it; nil: as they are
}

// Lines are collected up to this size before a write. The loop also flushes every time it
// has caught up with the kernel (main.go), so on a quiet host an event is in the file at once
// and on a busy one a write carries many.
const fileBufSize = 256 << 10

// prepareDir creates the output directory if needed and refuses one that someone else
// could write to. With gid >= 0 (root runs) the directory is made setgid so files inherit
// the reader group without the daemon needing CAP_CHOWN later.
func prepareDir(path string, gid int) error {
	if err := os.Mkdir(path, 0o750); err != nil && !os.IsExist(err) {
		return err
	}
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		return fmt.Errorf("%s is not a real directory", path)
	}
	sys := st.Sys().(*syscall.Stat_t)
	if sys.Uid != uint32(os.Geteuid()) && sys.Uid != 0 {
		return fmt.Errorf("%s is owned by uid %d", path, sys.Uid)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s is writable by group or others: anyone who can write there can replace the log", path)
	}
	if gid >= 0 {
		if err := os.Chown(path, -1, gid); err != nil {
			return err
		}
		if err := os.Chmod(path, 0o750|os.ModeSetgid); err != nil {
			return err
		}
	}
	return nil
}

// newFileSink opens the directory and nothing else: the first event creates the first file.
// keep is --keep-hours as a duration.
func newFileSink(path string, keep time.Duration) (*fileSink, error) {
	d, err := os.OpenFile(path, syscall.O_DIRECTORY|syscall.O_NOFOLLOW|os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	s := &fileSink{dirPath: path, dir: d, keep: keep}
	s.space = s.room
	s.slack = math.MaxInt64
	return s, nil
}

// rotate switches to the file of another hour. What is buffered goes to the old file first.
// The new file is opened by name relative to the directory descriptor and appended to if it
// exists, so a restart within the hour continues the same file. It is accepted only if it is
// a regular file that belongs to this user. If it ends in half a line, because the sensor before
// this one was stopped in the middle of one, the next event starts on a line of its own.
func (s *fileSink) rotate(hour string) error {
	if s.f != nil {
		s.flushBuf() // what belongs to the old hour goes to the old file
		s.f.Close()
		s.f = nil
	}
	// O_NONBLOCK only matters if something that is not a regular file sits at the name (a FIFO
	// would otherwise block the sensor for good); it is cleared again once the file is checked.
	fd, err := syscall.Openat(int(s.dir.Fd()), "events-"+hour+".json",
		syscall.O_RDWR|syscall.O_APPEND|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0o640)
	if err != nil {
		return err
	}
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || int(st.Uid) != os.Geteuid() {
		syscall.Close(fd)
		return fmt.Errorf("events-%s.json is not a regular file owned by this sensor", hour)
	}
	syscall.SetNonblock(fd, false)
	s.f = os.NewFile(uintptr(fd), "events-"+hour+".json")
	s.hour = hour
	lg.Debugf("output: writing events to %s/events-%s.json", s.dirPath, hour)
	last := []byte{'\n'}
	if st.Size > 0 {
		s.f.ReadAt(last, st.Size-1)
	}
	s.resync = last[0] != '\n'
	return nil
}

// Write renders the event as one line of JSON in UTF-8 and adds it to the buffer. The file is
// chosen by the hour of the event's own time. An event of an hour that is over goes into the file of
// this one: a reader may have finished with the old file. Only when the clock itself was set back does
// the sensor go back to an earlier file.
func (s *fileSink) Write(e *Event, t time.Time) error {
	if s.shape != nil && !s.shape.wants(e.f[e.rid-1].s) {
		return nil
	}
	// One file per UTC hour. The hour is compared as a number; the name is only formatted
	// when it changes.
	if h := t.Unix() / 3600; s.f == nil || h > s.hourNum || (h < s.hourNum && time.Now().Unix()/3600 < s.hourNum) {
		s.hourNum = h
		if err := s.rotate(t.UTC().Format("2006010215")); err != nil {
			s.lost++
			s.err = err
			return err
		}
	}
	s.buf = append(renderAs(s.buf, e, false, s.shape), '\n')
	s.pending++
	if len(s.buf) >= fileBufSize {
		return s.flushBuf()
	}
	return nil
}

// flushBuf writes the buffered lines. When the write fails (a full disk, a quota) it works
// out from the number of bytes the kernel did take how many whole events reached the file:
// only the others are counted as lost. The sink then carries on by itself: the next write
// is attempted as usual, on a fresh line if this one left half an event behind.
func (s *fileSink) flushBuf() error {
	if len(s.buf) == 0 || s.f == nil {
		return nil
	}
	if s.makeRoom(int64(len(s.buf))); s.full != nil {
		s.lost += s.pending
		s.buf, s.pending, s.err = s.buf[:0], 0, s.full
		return s.full
	}
	b, lead := s.buf, 0
	if s.resync {
		b = append([]byte{'\n'}, s.buf...)
		lead = 1
	}
	n, err := s.f.Write(b)
	s.size += int64(n)
	s.since += int64(n)
	if err == nil {
		s.buf, s.pending, s.resync = s.buf[:0], 0, false
		return nil
	}
	delivered := int64(0)
	if n > lead {
		delivered = int64(bytes.Count(b[lead:n], []byte{'\n'}))
		s.resync = b[n-1] != '\n'
	} else if n == lead && lead == 1 {
		s.resync = false // only the separating newline made it
	}
	s.lost += s.pending - delivered
	s.buf, s.pending, s.err = s.buf[:0], 0, err
	return err
}

// Flush writes what is buffered and, every ten minutes, removes files older than --keep-hours.
func (s *fileSink) Flush() error {
	err := s.flushBuf()
	if s.keep > 0 && time.Since(s.lastGC) > 10*time.Minute {
		s.lastGC = time.Now()
		s.gc(s.lastGC)
	}
	return err
}

func (s *fileSink) Lost() int64    { return s.lost }
func (s *fileSink) Name() string   { return "files in " + s.dirPath }
func (s *fileSink) LastErr() error { return s.err }

// files lists the sensor's own files, oldest first. Only names of exactly its pattern with ten digits count.
func (s *fileSink) files() []string {
	names, err := s.dir.Readdirnames(-1)
	s.dir.Seek(0, io.SeekStart)
	if err != nil {
		return nil
	}
	own := names[:0]
	for _, n := range names {
		if len(n) == len("events-2006010215.json") && strings.HasPrefix(n, "events-") && strings.HasSuffix(n, ".json") && strings.Trim(n[7:17], "0123456789") == "" {
			own = append(own, n)
		}
	}
	sort.Strings(own)
	return own
}

// gc removes the sensor's own files once they are older than --keep-hours. Microsoft's
// guidance for AMA is to keep processed files at least two days.
// The file being written is never touched, and unlinkat removes a name, so a symlink planted under
// such a name loses the link, not its target.
func (s *fileSink) gc(now time.Time) {
	cut := now.UTC().Add(-s.keep).Format("2006010215")
	for _, n := range s.files() {
		if n[7:17] < cut && n[7:17] != s.hour && syscall.Unlinkat(int(s.dir.Fd()), n) == nil {
			lg.Debugf("output: removed %s (older than --keep-hours)", n)
			s.looked = time.Time{} // count again
		}
	}
}

// evidenceAge is how old a file has to be before it goes to make room for others.
const evidenceAge = 24 * time.Hour

// How often the files are measured: after so many bytes or so much time, and earlier where the space left
// would not last that long.
const (
	lookEvery = 16 << 20
	lookAfter = 30 * time.Second
)

// makeRoom sees to it that the files stay within --max-mb and leave --min-free-mb of the disk to others.
// The oldest files go first, whether somebody has read them or not: a sensor that fills the disk of
// a server has done more harm than an attacker needs to. When all of them are gone and there is still no
// room, nothing is written until there is; those events are counted as lost. For the free space only files
// older than a day go: anybody who may write to that disk can fill it, and what they did just before is not
// to disappear by that. n: bytes about to be written.
func (s *fileSink) makeRoom(n int64) {
	if s.max == 0 && s.minFree == 0 {
		return
	}
	now := time.Now()
	wait := lookAfter
	if s.full != nil {
		wait = 5 * time.Second
	}
	over := s.max > 0 && s.size+n > s.max
	soon := s.full == nil && s.since+n > s.slack/2
	if age := now.Sub(s.looked); age >= 0 && age < wait && s.since < lookEvery && !soon && (!over || s.full != nil) {
		return
	}
	s.looked, s.since, s.size = now, 0, 0
	own := s.files()
	sizes := make([]int64, len(own))
	for i, name := range own {
		if st, err := os.Lstat(filepath.Join(s.dirPath, name)); err == nil {
			sizes[i] = st.Sys().(*syscall.Stat_t).Blocks * 512
			s.size += sizes[i]
		}
	}
	was := s.full
	for i := 0; ; i++ {
		s.full = nil
		byAge := false
		free, floor := s.space()
		if s.slack = math.MaxInt64; free >= 0 {
			s.slack = free - floor
		}
		if s.max > 0 && s.size+n > s.max {
			s.full = fmt.Errorf("the files in %s have reached --max-mb", s.dirPath)
		} else if s.slack < n {
			byAge = true
			s.full = fmt.Errorf("only %d MB are free on the file system of %s, and --min-free-mb leaves %d MB to others", free>>20, s.dirPath, floor>>20)
		}
		for i < len(own) && own[i][7:17] == s.hour {
			i++
		}
		if s.full == nil || i >= len(own) || byAge && own[i][7:17] > now.UTC().Add(-evidenceAge).Format("2006010215") {
			break
		}
		if syscall.Unlinkat(int(s.dir.Fd()), own[i]) == nil {
			s.size -= sizes[i]
			s.early++
			lg.Warnf("output: %v: removed %s", s.full, own[i])
		}
	}
	if s.full != nil && was == nil {
		lg.Warnf("output: %v, and there is no file left that may go: events are lost until there is room", s.full)
	} else if s.full == nil && was != nil {
		lg.Infof("output: there is room again in %s", s.dirPath)
	}
}

// room is what is free on the file system and what has to stay free: --min-free-mb, but not more than
// a twentieth of a small one. -1 when it cannot be told.
func (s *fileSink) room() (free, floor int64) {
	var st syscall.Statfs_t
	if s.minFree == 0 || syscall.Fstatfs(int(s.dir.Fd()), &st) != nil || st.Bsize <= 0 {
		return -1, 0
	}
	unit := int64(st.Bsize)
	return int64(st.Bavail) * unit, min(s.minFree, int64(st.Blocks)*unit/20)
}

// State describes the sink for the state dump (SIGUSR1).
func (s *fileSink) State() string {
	return fmt.Sprintf("writing events-%s.json, %d event(s) not yet on disk, %d MB in all files, %d file(s) removed early", s.hour, s.pending, s.size>>20, s.early)
}

func (s *fileSink) Close() error {
	if s.f == nil {
		return nil
	}
	s.flushBuf()
	return s.f.Close()
}

// ---- stdout (debugging and tests) -------------------------------------------------------

// stdoutSink writes each event as a line to standard output, through a buffer that Flush
// empties. It serves --stdout: debugging, tests and the replay of recordings.
type stdoutSink struct {
	w     *bufio.Writer
	line  []byte
	lost  int64
	err   error
	shape *shape
}

func (s *stdoutSink) Write(e *Event, _ time.Time) error {
	if s.shape != nil && !s.shape.wants(e.f[e.rid-1].s) {
		return nil
	}
	s.line = append(renderAs(s.line[:0], e, false, s.shape), '\n')
	_, err := s.w.Write(s.line)
	if err != nil {
		s.lost++
		s.err = err
	}
	return err
}
func (s *stdoutSink) Flush() error   { return s.w.Flush() }
func (s *stdoutSink) Close() error   { return s.w.Flush() }
func (s *stdoutSink) Lost() int64    { return s.lost }
func (s *stdoutSink) Name() string   { return "stdout" }
func (s *stdoutSink) LastErr() error { return s.err }

// ---- syslog -----------------------------------------------------------------------------

// syslogSink sends each event as one syslog message whose text is the same JSON object,
// in 7-bit ASCII. The header is the traditional one (RFC 3164: "<pri>Mmm dd hh:mm:ss
// [host] yelloweye[pid]: "), on a unix socket without the host name, as local programs write
// it. Every receiver tried takes that apart correctly as it is installed. RFC 5424 can be asked
// for on udp and tcp targets (--syslog-format rfc5424): rsyslog reads it without being told,
// a syslog-ng network() source only with flags(syslog-protocol), and without that flag it
// files every message under the program name "1". A message never exceeds max bytes: long
// strings are cut first, and as a last resort the event shrinks to its identifying columns,
// so the receiver always gets valid JSON.
type syslogSink struct {
	network, addr string
	max           int
	pri           int
	host          string
	rfc5424       bool // udp and tcp only
	pid           int
	buf           []byte // render scratch, pipeline goroutine only
	Shortened     int64  // pipeline goroutine only
	scratch       Event
	shape         *shape // what the events look like in it; nil: as they are

	// Delivery is decoupled from the pipeline: Write hands the rendered message to a bounded
	// queue and never waits. A writer goroutine owns the connection. A receiver that stalls,
	// restarts or does not exist yet therefore costs syslog messages, counted in lost, and
	// never delays the file output or the reading of kernel records.
	q       chan []byte
	done    chan struct{}
	pool    sync.Pool
	lost    atomic.Int64
	sent    atomic.Int64
	breaks  atomic.Int64 // times a connection that was open failed on a write and was replaced
	errMu   sync.Mutex
	err     error
	backoff time.Duration // first wait after a failed connect; doubles up to 30 s
	dialTO  time.Duration
	writeTO time.Duration
	grace   time.Duration // how long Close lets a healthy receiver take what is queued

	closing atomic.Bool // Close gave up waiting: fail what is left without trying
	ctx     context.Context
	cancel  context.CancelFunc
	curMu   sync.Mutex
	cur     net.Conn // the writer's connection, so Close can interrupt a write in progress
}

// The reason a message that found the queue full is counted under.
var errSyslogQueueFull = fmt.Errorf("syslog queue full: the receiver is not keeping up or not answering")

// newSyslogSink checks the target and the limits and builds the sink. Nothing is connected
// here: the writer connects when the first message arrives.
func newSyslogSink(target string, max int, host string, queue int) (*syslogSink, error) {
	network, addr, ok := strings.Cut(target, ":")
	if !ok || (network != "unixgram" && network != "udp" && network != "tcp") {
		return nil, fmt.Errorf("syslog target must be unixgram:/path, udp:host:port or tcp:host:port")
	}
	if network == "unixgram" {
		if !strings.HasPrefix(addr, "/") {
			return nil, fmt.Errorf("syslog target %s: the path of the socket has to begin with /", target)
		}
	} else if _, port, err := net.SplitHostPort(addr); err != nil || port == "" {
		return nil, fmt.Errorf("syslog target %s: it has to end in the port, as in %s:192.0.2.1:514", target, network)
	} else if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return nil, fmt.Errorf("syslog target %s: the port has to be a number from 1 to 65535", target)
	}
	if max < 480 {
		return nil, fmt.Errorf("--syslog-max must be at least 480 bytes")
	}
	// The queue holds rendered messages, so its length bounds memory: queue times max bytes.
	if queue < 16 || queue > 1<<16 {
		return nil, fmt.Errorf("--syslog-queue must be between 16 and 65536 messages")
	}
	// The host name goes into the header unquoted: keep it to printable, space-free ASCII,
	// and without a semicolon (Log Analytics removes semicolons from syslog messages).
	h := []byte(host)
	for i, c := range h {
		if c <= ' ' || c > '~' || c == ';' {
			h[i] = '-'
		}
	}
	if len(h) == 0 {
		h = []byte("-")
	}
	if len(h) > 255 {
		h = h[:255]
	}
	s := &syslogSink{network: network, addr: addr, max: max, pri: 16*8 + 6, host: string(h), pid: os.Getpid(), // local0.info
		q: make(chan []byte, queue), done: make(chan struct{}),
		backoff: time.Second, dialTO: 3 * time.Second, writeTO: 5 * time.Second, grace: 3 * time.Second}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	return s, nil
}

// setFormat chooses the header: "bsd" (the traditional one, the default) or "rfc5424".
func (s *syslogSink) setFormat(name string) error {
	switch name {
	case "bsd":
		s.rfc5424 = false
	case "rfc5424":
		if s.network == "unixgram" {
			return fmt.Errorf("--syslog-format rfc5424 is for udp: and tcp: targets; what listens on a unix socket (journald, rsyslog, syslog-ng) expects the traditional format")
		}
		s.rfc5424 = true
	default:
		return fmt.Errorf("--syslog-format must be bsd or rfc5424")
	}
	return nil
}

// bsdHost is the host name as the traditional header can carry it: receivers take a token
// with any other character for the program name.
func bsdHost(h string) string {
	b := []byte(h)
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			b[i] = '-'
		}
	}
	return string(b)
}

// start launches the writer. Separate from the constructor so tests can shorten the timers.
func (s *syslogSink) start() { go s.run() }

// fail counts one lost message and keeps the reason. It is called from the pipeline (queue
// full) and from the writer, hence the atomic counter and the lock.
func (s *syslogSink) fail(err error) {
	s.lost.Add(1)
	s.errMu.Lock()
	s.err = err
	s.errMu.Unlock()
}

// run is the only goroutine that touches the connection. While a write is in progress
// (a slow receiver) messages wait in the queue; while there is no connection they are
// counted as lost at once, so the loss figure is current and nothing stale is sent later.
//
// What the count cannot contain: a message the kernel accepted and the receiver never read
// (it died with messages in its socket buffer, a TCP connection broke with data in flight,
// a UDP datagram went nowhere). Every broken connection is counted in breaks so that an
// operator can tell "nothing lost" from "nothing known to be lost".
func (s *syslogSink) run() {
	defer close(s.done)
	var conn net.Conn
	var onConn int // messages written on the connection in hand
	var nextDial time.Time
	wait := s.backoff
	setConn := func(c net.Conn) {
		s.curMu.Lock()
		conn, s.cur = c, c
		s.curMu.Unlock()
	}
	for m := range s.q {
		for attempt := 0; ; attempt++ {
			if s.closing.Load() {
				s.fail(fmt.Errorf("sensor stopping: receiver did not take the message in time"))
				break
			}
			if conn == nil {
				if time.Now().Before(nextDial) {
					s.fail(fmt.Errorf("syslog target unavailable"))
					break
				}
				ctx, cancel := context.WithTimeout(s.ctx, s.dialTO)
				c, err := (&net.Dialer{}).DialContext(ctx, s.network, s.addr)
				cancel()
				if err != nil {
					nextDial = time.Now().Add(wait)
					if wait *= 2; wait > 30*time.Second {
						wait = 30 * time.Second
					}
					s.fail(err)
					break
				}
				setConn(c)
				wait = s.backoff
				lg.Debugf("syslog: connected to %s:%s", s.network, s.addr)
			}
			conn.SetWriteDeadline(time.Now().Add(s.writeTO))
			if _, err := conn.Write(m); err != nil {
				conn.Close()
				setConn(nil)
				s.breaks.Add(1)
				lg.Debugf("syslog: the connection to %s:%s failed (%v); %d message(s) lost so far", s.network, s.addr, err, s.lost.Load())
				// UDP reports a refused datagram on the next send over the same socket (udp(7)):
				// this error is about a message already counted as sent, and the message in
				// hand has not gone out. Move the earlier one to lost; never guess beyond that.
				if s.network == "udp" && onConn > 0 && errors.Is(err, syscall.ECONNREFUSED) {
					s.sent.Add(-1)
					s.fail(err)
				}
				onConn = 0
				if attempt == 0 {
					continue // a restarted receiver: connect again and send this message once more
				}
				s.fail(err)
				break
			}
			s.sent.Add(1)
			onConn++
			break
		}
		s.pool.Put(m[:0]) // reused by Write: one buffer per queued message, not one per event
	}
	if conn != nil {
		conn.Close()
		setConn(nil)
	}
}

// header starts a message in s.buf: the priority, then one of the two formats.
// Traditional: local time without a year (Jan  2 15:04:05), the host name unless the target
// is a unix socket, and "yelloweye[pid]: ". RFC 5424: version 1, UTC time with milliseconds,
// host name, program name, process id, and "-" for message id and for structured data. The
// JSON text follows directly.
func (s *syslogSink) header(t time.Time) []byte {
	b := s.buf[:0]
	b = append(b, '<')
	b = strconv.AppendInt(b, int64(s.pri), 10)
	b = append(b, '>')
	if !s.rfc5424 || s.network == "unixgram" {
		b = t.Local().AppendFormat(b, time.Stamp)
		if s.network != "unixgram" {
			b = append(b, ' ')
			b = append(b, bsdHost(s.host)...)
		}
		b = append(b, " yelloweye["...)
		b = strconv.AppendInt(b, int64(s.pid), 10)
		b = append(b, "]: "...)
	} else {
		b = append(b, "1 "...)
		b = t.UTC().AppendFormat(b, "2006-01-02T15:04:05.000Z")
		b = append(b, ' ')
		b = append(b, s.host...)
		b = append(b, " yelloweye "...)
		b = strconv.AppendInt(b, int64(s.pid), 10)
		b = append(b, " - - "...)
	}
	return b
}

// The columns fit() may shorten, in this order: the ones that can hold a long string. What a
// reader needs to find the full event in the files (time, device, action, ReportId) is never
// touched.
var longColumns = []string{"ProcessCommandLine", "InitiatingProcessCommandLine", "FolderPath", "PreviousFolderPath",
	"InitiatingProcessFolderPath", "ExecPath", "ProcessCurrentDirectory", "AdditionalFields"}

// cutString shortens v to at most limit bytes without splitting a UTF-8 sequence.
func cutString(v string, limit int) string {
	for limit > 0 && limit < len(v) && !utf8.RuneStart(v[limit]) {
		limit--
	}
	return v[:limit] + "...[truncated]"
}

// fit renders e after the header already in b so that the whole message is at most max
// bytes. The event itself is never changed (the other sinks still need it): shortening
// works on a copy.
func (s *syslogSink) fit(b []byte, e *Event) []byte {
	hdr := len(b)
	if b = renderAs(b, e, true, s.shape); len(b) <= s.max {
		return b
	}
	s.Shortened++
	m := &s.scratch
	m.f = append(m.f[:0], e.f...)
	// Three rounds, each with a smaller limit. Every long column above the limit is cut to it.
	// AdditionalFields cannot be cut without breaking its JSON and is replaced by a marker.
	for _, limit := range []int{1024, 256, 64} {
		for _, k := range longColumns {
			if v, ok := m.Get(k); ok && len(v) > limit {
				if k == "AdditionalFields" {
					m.Set(k, `{"Truncated":true}`)
				} else {
					m.Set(k, cutString(v, limit))
				}
			}
		}
		if b = renderAs(b[:hdr], m, true, s.shape); len(b) <= s.max {
			return b
		}
	}
	// Still too long (a huge value in a column not listed above, or a tiny limit): send the
	// identifying columns only, with the device name cut if it must be.
	m.f = append(m.f[:0], e.f[:e.rid+1]...)
	m.S("AdditionalFields", `{"Truncated":true}`)
	if b = renderAs(b[:hdr], m, true, s.shape); len(b) > s.max {
		if v, ok := m.Get("DeviceName"); ok && len(v) > 64 {
			m.Set("DeviceName", cutString(v, 64))
		}
		if v, ok := m.Get("DeviceId"); ok && len(v) > 64 {
			m.Set("DeviceId", cutString(v, 64))
		}
		b = renderAs(b[:hdr], m, true, s.shape)
	}
	return b
}

// Write renders the message (header, JSON in ASCII and, for tcp, a newline as the end of the
// frame) and hands a copy to the queue. It never waits: with the queue full the message is
// counted as lost. The copy comes from a pool to which the writer returns its buffers.
func (s *syslogSink) Write(e *Event, t time.Time) error {
	if s.shape != nil && !s.shape.wants(e.f[e.rid-1].s) {
		return nil
	}
	b := s.fit(s.header(t), e)
	if s.network == "tcp" {
		b = append(b, '\n')
	}
	s.buf = b
	var m []byte
	if v := s.pool.Get(); v != nil {
		m = v.([]byte)
	}
	m = append(m[:0], b...)
	select {
	case s.q <- m:
		return nil
	default:
		s.fail(errSyslogQueueFull)
		return errSyslogQueueFull
	}
}

func (s *syslogSink) Lost() int64 { return s.lost.Load() }

// Reconnects is how often an open connection failed and was replaced. Messages in flight at
// such a moment can be missing at the receiver without being in Lost.
func (s *syslogSink) Reconnects() int64 { return s.breaks.Load() }
func (s *syslogSink) Name() string      { return "syslog " + s.network + ":" + s.addr }
func (s *syslogSink) LastErr() error {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.err
}

// Nothing to flush: the writer sends as fast as the receiver takes.
func (s *syslogSink) Flush() error { return nil }

// State describes the sink for the state dump (SIGUSR1).
func (s *syslogSink) State() string {
	return fmt.Sprintf("sent %d, waiting %d of %d, connection broke %d time(s)", s.sent.Load(), len(s.q), cap(s.q), s.breaks.Load())
}

// Close gives a healthy receiver the grace period to take what is queued. After that it
// interrupts a write or connect in progress and the writer counts everything left as lost,
// so sent plus lost equals the number of events once Close returns.
func (s *syslogSink) Close() error {
	close(s.q)
	select {
	case <-s.done:
		return nil
	case <-time.After(s.grace):
	}
	s.closing.Store(true)
	s.cancel()
	s.curMu.Lock()
	if s.cur != nil {
		s.cur.SetWriteDeadline(time.Now())
	}
	s.curMu.Unlock()
	<-s.done
	return nil
}

// ---- SHA-256 of executed files ------------------------------------------------------------

// hasher computes the SHA256 column for process images. It runs with the daemon's (no)
// privileges, so it can only hash files that are world readable. It opens by path and then
// checks that device and inode are the ones the kernel executed; a file swapped after exec
// is skipped rather than hashed wrong. Results are cached by device, inode, size and the times of the last
// change.
type hasher struct {
	on      bool               // --hash
	max     int64              // largest file that is hashed: 64 MiB
	cache   map[hashKey]string // results, see hashKey
	slow    map[hashKey]int64  // files that took too long, and in which second: they are tried again after a minute
	spent   time.Duration      // how long hashing has taken in the current second, and
	most    time.Duration      // how long it may
	budget  int64              // bytes that may still be hashed in the current second
	window  int64              // the second the budget belongs to
	now     func() int64       // seconds; replaceable in tests
	limit   time.Duration      // the longest one file may take
	Skipped int64              // files not hashed because the budget of the second or the time for one file was used up (HashSkipped in the heartbeat)
}

// Hashing happens on the event path, so it is bounded: at most hashPerSec bytes per second, hashTime for one
// file and hashShare of every second for all of them, which a slow disk can make long. An exec storm of
// large or many never-seen binaries gets events without SHA256 instead of a stalled sensor.
const (
	hashPerSec = 128 << 20
	hashTime   = 150 * time.Millisecond
	hashShare  = 250 * time.Millisecond
	hashAgain  = 60 // seconds
)

// Filesystems whose reads can block for as long as a server likes: never read from them
// on the event path. (NFS, CIFS, SMB2, FUSE, 9p, Ceph, AFS, Coda)
var remoteFS = map[uint32]bool{0x6969: true, 0xff534d42: true, 0xfe534d42: true, 0x65735546: true, 0x01021997: true,
	0x00c36400: true, 0x5346414f: true, 0x73757245: true}

// hashKey identifies the content of a file well enough for a cache: the same inode with the
// same size and times is taken to hold the same bytes. The modification time can be set to anything by
// whoever owns the file; the change time cannot.
type hashKey struct {
	dev          uint32
	ino          uint64
	size         int64
	mtime, ctime int64
}

// newHasher returns a hasher. With on false every sum is empty and no file is opened.
func newHasher(on bool) *hasher {
	return &hasher{on: on, max: 64 << 20, limit: hashTime, most: hashShare, cache: map[hashKey]string{}, slow: map[hashKey]int64{}, now: func() int64 { return time.Now().Unix() }}
}

// sum returns the SHA-256 of an executed file in hex, or "" when it is not computed. That is
// the case when hashing is off; when the file is deleted, lies on a network or FUSE file
// system, cannot be opened by this user, is not the inode the kernel executed, is larger than
// max or has another size than at the exec; and when the budget of this second or the time for
// one file is used up, the two cases that are counted in Skipped.
// O_NONBLOCK keeps the open of something that is not a regular file from waiting; the check
// that follows turns such a thing down anyway.
func (h *hasher) sum(path string, ino inoInfo) string {
	if h == nil || !h.on || path == "" || ino.Nlink == 0 || remoteFS[ino.Magic] {
		return ""
	}
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st syscall.Stat_t
	// Same inode the kernel executed, and still the size it had at exec: a file that was
	// replaced or rewritten since is skipped rather than hashed as something it was not.
	if syscall.Fstat(fd, &st) != nil || st.Ino != ino.Ino || kernelDev(st.Dev) != ino.Dev || st.Mode&syscall.S_IFMT != syscall.S_IFREG ||
		st.Size > h.max || uint64(st.Size) != ino.Size {
		return ""
	}
	k := hashKey{ino.Dev, ino.Ino, st.Size, st.Mtim.Nano(), st.Ctim.Nano()}
	if v, ok := h.cache[k]; ok {
		return v
	}
	begin, second := time.Now(), h.now()
	if second != h.window {
		h.window, h.budget, h.spent = second, hashPerSec, 0
	}
	if t, ok := h.slow[k]; ok && second-t < hashAgain && second >= t {
		return ""
	}
	if h.budget < st.Size || h.spent >= h.most {
		h.Skipped++
		return ""
	}
	h.budget -= st.Size
	defer func() { h.spent += time.Since(begin) }()
	if len(h.cache)+len(h.slow) > 8192 { // bounded: drop everything rather than track ages
		h.cache, h.slow = map[hashKey]string{}, map[hashKey]int64{}
	}
	d, end := sha256.New(), begin.Add(h.limit)
	for {
		_, err := io.CopyN(d, f, 1<<20)
		if err == io.EOF {
			break
		}
		if err != nil {
			return ""
		}
		if time.Now().After(end) {
			h.Skipped++
			h.slow[k] = second // the next one would not be faster
			return ""
		}
	}
	v := hex.EncodeToString(d.Sum(nil))
	h.cache[k] = v
	return v
}
