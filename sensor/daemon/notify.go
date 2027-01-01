// notify.go: tell systemd the sensor is up, and keep its watchdog fed. Or somebody else's.
//
// With Type=notify and WatchdogSec= in the unit, systemd restarts the sensor when the
// messages stop. They are sent when a statistics frame arrives from ye-kern (once a second),
// so they stop if either half of the sensor hangs or is stopped with SIGSTOP: a stalled
// sensor is replaced instead of silently filling its ring buffer.
//
// Where there is no systemd, as in a Kubernetes pod, --alive-file does the same through a file, and
// "yelloweyed --is-alive FILE" is the other end of it: the command of a probe, from the same binary, so
// that the image needs no shell.
package main

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// notifier holds the datagram socket systemd named in NOTIFY_SOCKET. A nil notifier (the
// daemon was not started by systemd, or the socket cannot be reached) makes send do nothing,
// so the callers need no test of their own.
type notifier struct{ c *net.UnixConn }

// aliveFor is how old the time in the file of --alive-file may be: as long as WatchdogSec= in the unit.
const aliveFor = 30 * time.Second

// aliveFile is that file, open from the start on. The time in it is written over the one before, without
// opening the file again: this happens once a second, and every opening would be an event. A nil one does nothing.
type aliveFile struct{ f *os.File }

func openAlive(path string) (*aliveFile, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o644)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return &aliveFile{f}, nil
}

// beat writes the time since the host was started, which no change of the clock moves and which is the
// same in all containers of the host. Always as many characters, so that a reader never sees half of two.
func (a *aliveFile) beat() {
	if a != nil {
		a.f.WriteAt([]byte(fmt.Sprintf("%020d\n", boottimeNow())), 0)
	}
}

// alive says why the sensor that writes this file does not count as working, or nil. A time still to come is
// one from before the host was started again.
func alive(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("the sensor has not noted down that it works: %v", err)
	}
	at, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return fmt.Errorf("%s does not have a time in it: no --alive-file of a sensor", path)
	}
	switch ago := time.Duration(boottimeNow() - at); {
	case ago < 0:
		return fmt.Errorf("the time in %s is from before the host was started", path)
	case ago > aliveFor:
		return fmt.Errorf("the sensor last noted down that it works %s ago", ago.Round(time.Second))
	}
	return nil
}

// newNotifier connects to the socket named in the environment. A name that begins with @ is in
// the abstract namespace, which the kernel wants with a zero byte in that place.
func newNotifier() *notifier {
	p := os.Getenv("NOTIFY_SOCKET")
	if p == "" {
		return nil
	}
	if p[0] == '@' { // abstract socket
		p = "\x00" + p[1:]
	}
	c, err := net.DialUnix("unixgram", nil, &net.UnixAddr{Name: p, Net: "unixgram"})
	if err != nil {
		return nil
	}
	return &notifier{c}
}

// send writes one state line: READY=1 once the startup snapshot is in, WATCHDOG=1 with every
// statistics frame, STOPPING=1 at the end. A failure is ignored: the watchdog is there to
// notice when these stop.
func (n *notifier) send(state string) {
	if n != nil {
		n.c.Write([]byte(state))
	}
}
