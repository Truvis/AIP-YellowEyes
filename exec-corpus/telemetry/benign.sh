#!/usr/bin/env bash
# telemetry/benign.sh <work-dir>: ordinary administrator, developer and backup activity, the
# kind a sensor sees all day. It is the "must not alert" half of the health test: nothing
# here may show up in the integrity or loss queries. Harmless, offline, and everything it
# writes stays under <work-dir>. Tools that are not installed are skipped.
# No -e, and run() below swallows output and failure alike. A tool that is not installed or
# that fails must not end the script: what counts is that ordinary programs ran, not what they
# answered. Called by health.sh twice: for the "benign" situation and for the "degraded" one.
set -u
W=${1:?usage: benign.sh <work-dir>}
mkdir -p "$W" && cd "$W" || exit 1
run() { "$@" >/dev/null 2>&1 || true; }

# looking around: read-only commands an administrator types. Of dpkg, rpm and pacman the one
# this distribution has runs; the others are not found, and run() hides that.
run ls -la /etc; run cat /etc/os-release; run id; run ps aux; run df -h; run uname -a
run ss -ltn; run ip addr; run find /usr/share/doc -maxdepth 2 -name copyright
run dpkg -l; run rpm -qa; run pacman -Q; run systemctl list-units --no-pager

sleep 0.4   # the pauses spread the activity over a few seconds, as real work is

# a pipeline, with a semicolon and a quote in a command line. health_score.py needs such an
# event in this run: its syslog checks show that a semicolon survives the way through syslog
# and the parser (Log Analytics removes semicolons from syslog text; the sensor escapes them).
sh -c 'echo alpha; echo "beta gamma"' | sort | uniq -c >/dev/null

sleep 0.4

# files: a tree, a copy, renames, modes, links, removal. Every kind of file event, in numbers
# far below the sensor's rate limit (a burst of 2000 per process, then 500 a second), so the
# loss and rate-limit queries have nothing to report.
mkdir -p tree/a/b
for i in $(seq 1 40); do echo "$i" > "tree/a/f$i.txt"; done
cp -r tree tree2
mv tree2/a/f1.txt tree2/a/renamed.txt
chmod 0640 tree2/a/f2.txt
ln -s f3.txt tree2/a/link
ln tree2/a/f4.txt tree2/a/hard
rm -r tree2

sleep 0.4

# backup and restore: tar writes an archive of the tree, lists it and unpacks it into
# restore/. The unpacking is one process creating 40 files in one go, the way a restore does.
tar czf backup.tgz tree && tar tzf backup.tgz >/dev/null && mkdir -p restore && tar xzf backup.tgz -C restore

sleep 0.4

# build and run a program: the compiler driver starts its passes as child processes and they
# write temporary files and an executable, which is then run. Skipped without gcc.
if command -v gcc >/dev/null; then
  printf '#include <stdio.h>\nint main(void){puts("hello");return 0;}\n' > hello.c
  gcc -O2 -o hello hello.c 2>/dev/null && run ./hello
fi

sleep 0.4

# a script that writes temporary files, runs children, serves and fetches on loopback: 20
# temporary files created and removed, a shell child, an HTTP server on a loopback port the
# kernel chose, three fetches from it by child processes, and one connection to port 1 that is
# refused. That is the network side of ordinary work: a listening socket, accepted and
# successful connections and a failed one. (The script text itself is a here document and has
# no comments: they would be part of the program handed to python3.)
if command -v python3 >/dev/null; then
  python3 -I - "$W" <<'PY' >/dev/null 2>&1
import http.server, os, subprocess, sys, tempfile, threading, time
os.chdir(sys.argv[1])
for i in range(20):
    with tempfile.NamedTemporaryFile(dir=".", prefix="job-", suffix=".tmp") as fh:
        fh.write(b"x" * 1000)
    time.sleep(0.05)
subprocess.run(["sh", "-c", "date > stamp.txt; wc -c stamp.txt"], check=False)
srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), http.server.SimpleHTTPRequestHandler)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
for _ in range(3):
    subprocess.run([sys.executable, "-I", "-c",
                    f"import urllib.request; urllib.request.urlopen('http://127.0.0.1:{port}/stamp.txt', timeout=5).read()"], check=False)
subprocess.run([sys.executable, "-I", "-c",
                "import socket\ntry:\n socket.create_connection(('127.0.0.1', 1), timeout=2)\nexcept OSError:\n pass"], check=False)
srv.shutdown()
PY
fi
# Always 0: the caller runs this for its side effects.
exit 0
