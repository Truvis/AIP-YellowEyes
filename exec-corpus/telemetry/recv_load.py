#!/usr/bin/env python3
"""recv_load.py <workdir> <burst>: the marked workload of receivers.sh. Programs with arguments
that are awkward for a syslog pipeline, one with a very long argument, one whose event is
larger than a syslog message may be, then <burst> new files
as fast as one process creates them. Harmless: it runs /bin/true and writes empty files under
<workdir>."""
import os
import subprocess
import sys

# Every part of the workload carries a marker (ye-recv-steady, ye-recv-odd, ye-recv-big,
# ye-recv-wide, the burst directory, ye-recv-done) by which receivers_score.py finds it again.
work, burst = sys.argv[1], int(sys.argv[2])
true = "/bin/true" if os.path.exists("/bin/true") else "/usr/bin/true"
# 200 ordinary programs, one after the other.
for i in range(200):
    subprocess.run([true, "ye-recv-steady", str(i)], check=False)
# Eleven arguments that are awkward for a syslog pipeline, one program each. The scorer wants
# every one of them to arrive exactly as the sensor's file has it.
ODD = [
    "semi;colon;and;more",                      # Log Analytics drops semicolons from syslog text
    'quote"and\\backslash',
    "tab\there",
    "line\nbreak",                               # a receiver that frames on line feeds must not see this one
    "control\x01\x1b[31mchars",
    "café 日本語 \U0001f600",   # UTF-8 beyond ASCII
    b"\xff\xfe not utf-8",                       # bytes that are no text at all
    "<13>Jan  1 00:00:00 fake tag: looks like a syslog header",
    "#011 literal rsyslog escape",
    "   leading and trailing   ",
    "percent %msg% $MSG ${HOST} template words",
]
for a in ODD:
    subprocess.run([true, "ye-recv-odd", a], check=False)
# An argument of 100,000 bytes, and one after it. The sensor records the first 4,095 bytes of
# a command line and says how long it really was.
subprocess.run([true, "ye-recv-big", "A" * 100000, "tail-marker"], check=False)   # one argument: at most 128 KiB
# An event larger than a syslog message may be: a program with a long command line started by
# one with a long command line carries both.
subprocess.run(["/bin/sh", "-c", '"$0" ye-recv-wide "$1"; :', true, "B" * 6000, "C" * 6000], check=False)   # "; :" keeps the shell from becoming the program
# The burst: empty files, made as fast as one process can make them. O_EXCL: every one is a
# creation, none an open of a file that was already there.
d = os.path.join(work, "burst")
os.makedirs(d, exist_ok=True)
for i in range(burst):
    os.close(os.open(os.path.join(d, "f%06d" % i), os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600))
# The end marker: receivers.sh waits for this program's event in the sensor's file before it
# stops the sensor.
subprocess.run([true, "ye-recv-done"], check=False)
