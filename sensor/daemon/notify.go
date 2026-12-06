// notify.go: tell systemd the sensor is up, and keep its watchdog fed.
//
// With Type=notify and WatchdogSec= in the unit, systemd restarts the sensor when the
// messages stop. They are sent when a statistics frame arrives from ye-kern (once a second),
// so they stop if either half of the sensor hangs or is stopped with SIGSTOP: a stalled
// sensor is replaced instead of silently filling its ring buffer.
package main

import (
	"net"
	"os"
)

// notifier holds the datagram socket systemd named in NOTIFY_SOCKET. A nil notifier (the
// daemon was not started by systemd, or the socket cannot be reached) makes send do nothing,
// so the callers need no test of their own.
type notifier struct{ c *net.UnixConn }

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
