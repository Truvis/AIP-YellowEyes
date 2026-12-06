#!/usr/bin/env python3
"""recv_lines.py <port-file> <out-file>: a TCP listener on loopback that writes what it receives
to a file, line by line. receivers.sh puts it where Azure Monitor Agent listens for the syslog
daemon's forwarded messages, to record what that hop looks like. The port it got is written to
<port-file>. Stops on SIGTERM."""
import selectors
import signal
import socket
import sys

# Port 0: the kernel picks a free port. Its number goes into the port file, where receivers.sh
# reads it to put it into the receiver's configuration.
port_file, out = sys.argv[1], sys.argv[2]
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
srv.listen(16)
srv.setblocking(False)
with open(port_file, "w") as f:
    f.write(str(srv.getsockname()[1]))
# SIGTERM ends the process through sys.exit, so the with block below closes the output file.
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
# One selector for the listening socket and every connection; nothing blocks.
sel = selectors.DefaultSelector()
sel.register(srv, selectors.EVENT_READ)
part = {}                                   # connection -> bytes of a line not finished yet
with open(out, "wb", buffering=0) as fh:
    while True:
        for key, _ in sel.select():
            if key.fileobj is srv:
                c, _addr = srv.accept()
                c.setblocking(False)
                sel.register(c, selectors.EVENT_READ)
                part[c] = b""
                continue
            c = key.fileobj
            try:
                data = c.recv(1 << 20)
            except BlockingIOError:
                continue
            except OSError:
                data = b""
            if data:
                # A sender may use several connections at once (rsyslog does, one per worker):
                # only whole lines are written, so that lines of two connections never mix.
                buf = part[c] + data
                cut = buf.rfind(b"\n") + 1
                if cut:
                    fh.write(buf[:cut])
                part[c] = buf[cut:]
            else:
                if part[c]:
                    fh.write(part[c] + b"\n")       # an unfinished last line, kept visible
                del part[c]
                sel.unregister(c)
                c.close()
