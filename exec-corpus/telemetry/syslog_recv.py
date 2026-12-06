#!/usr/bin/env python3
"""syslog_recv.py <socket-path> <out-file>: a stand-in for /dev/log. Binds a Unix datagram
socket and writes every message it receives as one line. Used by run.sh to check the
sensor's syslog output byte for byte. Stops on SIGTERM."""
import os
import signal
import socket
import sys

path, out = sys.argv[1], sys.argv[2]
# A socket left over from an earlier run is removed: bind fails on a path that exists.
if os.path.lexists(path):
    os.unlink(path)
s = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
# Asks for a large receive buffer. unix(7) says that SO_RCVBUF has no effect on a Unix domain
# socket, so this line changes nothing here. It is harmless.
s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
# The socket is created private. run.sh opens it up when the sensor runs as another account.
old = os.umask(0o077)
s.bind(path)
os.umask(old)
# SIGTERM ends the process through sys.exit, which closes the output file.
signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
# One datagram is one message and becomes one line. Without buffering every message is in the
# file as soon as it was received.
with open(out, "wb", buffering=0) as fh:
    while True:
        fh.write(s.recv(65535) + b"\n")
