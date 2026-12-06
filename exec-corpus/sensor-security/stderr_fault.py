#!/usr/bin/env python3
"""stderr_fault.py <closed|stalled> <seconds> -- command...: test helper for sensor-diagnostics.sh.

Runs the command with a stderr nobody reads. "closed": the reading end is gone, so a write fails
with EPIPE (and raises SIGPIPE in a program that has not dealt with it). "stalled": the pipe is
the smallest there is (4 KiB) and is never read, so it is full after a few lines and a blocking
write waits for ever. SIGUSR1 is sent four times a second to make the sensor talk (each state
dump is about a dozen lines). After <seconds> the command gets SIGTERM.
Prints: alive_before_stop=<True|False> exit=<code>
"""
import fcntl
import os
import signal
import subprocess
import sys
import time

# The command begins after the "--", which is the third argument.
mode, secs = sys.argv[1], float(sys.argv[2])
cmd = sys.argv[4:]
# The pipe that becomes the command's stderr. 1031 is F_SETPIPE_SZ: the pipe is made as small
# as the kernel allows, one page, so that a few lines fill it.
r, w = os.pipe()
fcntl.fcntl(w, 1031, 4096)          # F_SETPIPE_SZ
# closed: no reader at all. stalled: this process keeps the reading end open and never reads.
if mode == "closed":
    os.close(r)
p = subprocess.Popen(cmd, stderr=w, stdout=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
# The writing end is closed here, so that the command holds the only one.
os.close(w)
# Time for the sensor to start. Then it is made to write to stderr: SIGUSR1 asks it for its
# state.
time.sleep(1.5)
for _ in range(int(secs * 4)):
    if p.poll() is not None:
        break
    os.kill(p.pid, signal.SIGUSR1)
    time.sleep(0.25)
# alive: the sensor lived through all of it. It is then stopped in the orderly way and given
# 15 s. A sensor that hangs, for instance in a blocking write to the full pipe, is killed and
# reported with the exit code -99.
alive = p.poll() is None
if alive:
    p.send_signal(signal.SIGTERM)
try:
    rc = p.wait(15)
except subprocess.TimeoutExpired:
    p.kill()
    rc = -99
print(f"alive_before_stop={alive} exit={rc}")
