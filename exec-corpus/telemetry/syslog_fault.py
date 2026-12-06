#!/usr/bin/env python3
"""syslog_fault.py: a syslog receiver that misbehaves on purpose. Test helper for outage.sh.

  syslog_fault.py unixgram <socket> <log> <go-file> <mode> <a> <b>
  syslog_fault.py tcp <port-file> <log> <go-file> <mode> <a> <b>
  syslog_fault.py udp <port-file> <log> <go-file> <mode> <a> <b>

Times are seconds after <go-file> appears. Modes:
  ok       receive everything
  stall    stop reading from a to a+b (the socket stays; the sender's queue fills)
  restart  close the socket at a, come back at a+b
  late     do not exist until a (the sender starts without a receiver)
  deaf     (tcp) listen with a full backlog and never accept: connects hang until they time out
Every datagram, or every byte of a TCP stream, goes to <log>; datagrams get a newline.
SIGTERM: read what is still queued, then exit.
"""
import contextlib
import os
import select
import signal
import socket
import sys
import time

# where is the socket path (unixgram) or the port file (tcp, udp). The log is opened without
# buffering, so that what was received is in the file even if this process is killed.
kind, where, log, go, mode = sys.argv[1:6]
a, b = float(sys.argv[6]), float(sys.argv[7])
out = open(log, "ab", buffering=0)  # noqa: SIM115 (lives as long as the process)
# SIGTERM only sets a flag (the list becomes non-empty). The main loop then ends, and what is
# still queued is read at the bottom of the file.
stop = []
signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
t0 = None


# elapsed is the number of seconds since the go file appeared, and -1.0 before that. outage.sh
# creates the file one second after the sensor's start heartbeat, so the fault times are
# counted from a sensor that is up.
def elapsed():
    global t0
    if t0 is None and os.path.exists(go):
        t0 = time.monotonic()
    return -1.0 if t0 is None else time.monotonic() - t0


# bind creates the receiving socket. Unix datagram: at the path, in place of whatever is
# there, open to every account as /dev/log is. UDP or TCP: on loopback, on the port in the
# port file if there is one (a receiver that comes back has to be found at the same address),
# otherwise on a free port, whose number is written to the file through a rename, so that a
# reader never sees it half written.
def bind():
    if kind == "unixgram":
        with contextlib.suppress(FileNotFoundError):
            os.unlink(where)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        s.bind(where)
        os.chmod(where, 0o666)
        return s
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM if kind == "udp" else socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    port = 0
    if os.path.exists(where):                   # come back on the same port after a restart
        with open(where) as fh:
            port = int(fh.read())
    s.bind(("127.0.0.1", port))
    if kind == "tcp":
        s.listen(8)
    with open(where + ".tmp", "w") as fh:
        fh.write(str(s.getsockname()[1]))
    os.replace(where + ".tmp", where)
    return s


# close ends every connection and the socket. For a Unix socket the path is removed as well,
# so that a sender gets the error it would get from a receiver that is gone.
def close(sock, conns):
    for c in conns:
        c.close()
    conns.clear()
    if sock is not None:
        sock.close()
        if kind == "unixgram":
            with contextlib.suppress(FileNotFoundError):
                os.unlink(where)


# A datagram becomes one line of the log. For TCP a new connection is accepted and its bytes
# are written as they come; a connection the sender closed is dropped.
def pump(sock, conns, timeout):
    """Read whatever is there. Returns False when nothing was."""
    ready, _, _ = select.select([sock, *conns], [], [], timeout)
    for r in ready:
        if r is sock and kind == "tcp":
            conns.append(sock.accept()[0])
        elif r is sock:
            out.write(sock.recv(65536) + b"\n")
        else:
            data = r.recv(65536)
            if data:
                out.write(data)
            else:
                r.close()
                conns.remove(r)
    return bool(ready)


sock, conns = None, []
if mode != "late":
    sock = bind()
# deaf never reaches the main loop: it waits for SIGTERM and exits.
if mode == "deaf":
    # Fill the accept queue and never accept: the kernel drops further SYNs, so a client's
    # connect neither succeeds nor is refused.
    sock.listen(0)
    fillers = []
    for _ in range(4):
        c = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        c.setblocking(False)
        with contextlib.suppress(BlockingIOError):
            c.connect(sock.getsockname())
        fillers.append(c)
    while not stop:
        time.sleep(0.05)
    sys.exit(0)
# The main loop, in steps of at most 50 ms. Absent: the socket is closed, and opened again when
# the time is over. Stalled: the socket stays open and nobody reads, so the sender's queue
# fills. Otherwise: receive.
while not stop:
    e = elapsed()
    absent = (mode == "late" and e < a) or (mode == "restart" and a <= e < a + b)
    if absent:
        if sock is not None:
            close(sock, conns)
            sock = None
        time.sleep(0.02)
        continue
    if sock is None:
        sock = bind()
    if mode == "stall" and a <= e < a + b:
        time.sleep(0.02)
        continue
    pump(sock, conns, 0.05)
# After SIGTERM: go on reading for up to 3 s, as long as something arrives within 0.3 s, so
# that what the sensor sent while it was stopping is in the log.
if sock is not None:
    end = time.monotonic() + 3
    while time.monotonic() < end and pump(sock, conns, 0.3):
        pass
