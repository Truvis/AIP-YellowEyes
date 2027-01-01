#!/usr/bin/env python3
"""mutation_check.py: do the daemon's tests notice when the code is wrong?

Copies sensor/daemon to a temporary directory, plants one deliberate bug at a time and runs
`go test`. Every bug must make a test fail (a bug that only breaks the build does not count);
a bug that survives means the tests do not cover what they claim to.

  python3 -I sensor/tools/mutation_check.py [--jobs=N] [words]

words: only the cases whose description contains one of them. --jobs: how many copies are tested at
a time (default: one less than there are processors).
"""
import concurrent.futures
import os
import pathlib
import queue
import shutil
import subprocess
import sys
import tempfile

# DAEMON is the directory that is copied. ENV has the settings build.sh uses for the go
# command (no vendor directory, no toolchain download, no C runtime), so the tests run here
# against the same kind of build.
DAEMON = pathlib.Path(__file__).resolve().parent.parent / "daemon"
ENV = dict(os.environ, GOFLAGS="-mod=mod", GOTOOLCHAIN="local", CGO_ENABLED="0")

# The planted bugs. An entry says what would go wrong, in words a reader of the result
# understands, then the file, the exact text to find and what to put in its place. The text
# has to occur exactly once in the file. An entry that no longer applies after a change to
# the daemon is reported as a failure of this check, so the list cannot rot quietly. It also
# means that a comment or a reformatting inside one of these texts breaks its entry.
MUTATIONS = [  # (what goes wrong, file, text to find, replacement)
    # the configuration file
    ("config: a file others can write is read", "config.go", "x.st.Mode().Perm()&0o022 != 0 && x.st.Mode()&os.ModeSticky == 0", "x.st.Mode().Perm()&0o002 != 0 && false"),
    ("config: a file of another account is read", "config.go", "if sys.Uid != 0 && sys.Uid != uint32(os.Geteuid()) {", "if false {"),
    ("config: a symbolic link is followed", "config.go", "os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK", "os.O_RDONLY|syscall.O_NONBLOCK"),
    ("config: a name given twice, once in capitals, is taken", "config.go", "low := strings.ToLower(k); st[n-1].seen[low]", "low := k; st[n-1].seen[low]"),
    ("config: null passes for the default", "config.go", "} else if t == nil {", "} else if false {"),
    ("config: the heartbeat can be filtered", "config.go", "\tif neverFiltered(n) {\n\t\treturn fmt.Errorf(\"%s cannot be left out", "\tif false {\n\t\treturn fmt.Errorf(\"%s cannot be left out"),
    ("config: a filter about everything is taken", "config.go", "if r.actions == nil && len(r.when) == 0 {", "if false {"),
    # filters and repeats
    ("filter: unless is ignored", "filter.go", "\t\tif r.unless[i].match(e) {\n\t\t\treturn false\n\t\t}\n", "\t\t_ = i\n"),
    ("filter: one condition of several is enough", "filter.go", "\t\tif !r.when[i].match(e) {\n\t\t\treturn false\n\t\t}\n", "\t\tif r.when[i].match(e) {\n\t\t\treturn true\n\t\t}\n"),
    ("filter: keep does not end the search", "filter.go", "\t\t\tr.hits++\n\t\t\treturn !r.keep\n", "\t\t\tr.hits++\n\t\t\tif !r.keep {\n\t\t\t\treturn true\n\t\t\t}\n"),
    ('filter: what a rule drops is not counted', 'filter.go', '\t\t\tr.hits++\n\t\t\treturn !r.keep', '\t\t\treturn !r.keep'),
    ("filter: a rule by path hides a process in its own user namespace", "filter.go", "\tif r.bypath && e.ns {\n\t\treturn false\n\t}\n", ""),
    ('filter: a column that is not there matches a star', 'filter.go', '\treturn "", false\n}\n\n// jsonMember', '\treturn "", true\n}\n\n// jsonMember'),
    ("filter: a network with host bits is taken as it is", "filter.go", "if !ip.Equal(n.IP) {", "if false && !ip.Equal(n.IP) {"),
    ("filter: an unknown member of AdditionalFields is taken", "filter.go", "if dotted && !knownMember[member] {", "if false {"),
    ("repeats: the same event type is enough to be a repeat", "filter.go", "\t\t\tb = append(b, f.s...)\n", ""),
    ("repeats: a read from another session counts as the same", "filter.go", '!(f.k == "LoginSessionId" && action == "SensitiveFileRead")', "true"),
    ("repeats: with a full table events are lost instead of written", "filter.go", "\t\treturn false, nil // full:", "\t\treturn true, nil // full:"),
    ('repeats: the window never ends', 'filter.go', 'x != nil && boot < x.until', 'x != nil'),
    ("repeats: what was counted is not written", "filter.go", "if q[i].n > 0 {", "if q[i].n > 1<<40 {"),
    # the shape of the output
    ("shape: a column that is needed to see losses can be dropped", "shape.go", 'var mustHave = []string{"TimeGenerated", "ActionType", "DeviceName", "SensorBootId", "ReportId"}', 'var mustHave = []string{"TimeGenerated", "ActionType"}'),
    ("shape: AdditionalFields as an object is written as text", "shape.go", 'if sh.objects && f.k == "AdditionalFields" {', "if false {"),
    ("shape: added fields are left out", "shape.go", "\t\tput(sh.add[i].k, &sh.add[i])\n", "\t\t_ = i\n"),
    # logons
    ("logon: a login id a process gave itself is a logon", "logon.go", '\t\tif w.self {\n\t\t\taction = "LoginUidSet"\n\t\t}\n', ""),
    ("logon: a session is reported twice, by PAM and by its number", "logon.go", "\t\t\tdelete(l.waiting, ses)\n\t\t\tl.remember(ses)\n", ""),
    ('logon: a refusal by PAM is reported by sshd again', 'logon.go', '\tif t, ok := l.pamSaid[pid]; ok && recent(m.t, t, failGrace) {\n\t\treturn\n\t}\n', ''),
    ('logon: any program can vouch for a session', 'logon.go', 'if systemProgram(q.FolderPath) && !q.odd {', 'if !q.odd {'),
    ("logon: the program a message names is not compared with the sender", "logon.go", "samePlace(exe) != samePlace(p.FolderPath)", "false"),
    ("logon: connections beyond the table are not counted", "logon.go", "\t\t\tl.noRoom++\n", ""),
    ("logon: a command sudo refused is not reported", "logon.go", '\t\t\ts.logonEvent("LogonFailed", m, p, uid, ses, "command_not_allowed")\n', ""),
    # rare system calls, DNS, containers
    ("mount: high bits of the flags hide a mount", "ops.go", "fl := uint64(uint32(arg[3]))", "fl := arg[3]"),
    ("mount: the password in a mount source is written", "ops.go", 'a.S("MountSource", s.red.apply(src))', 'a.S("MountSource", src)'),
    ('DNS: a name keeps its capitals', 'ops.go', "\t\t\tb[i] = c + 'a' - 'A'\n", '\t\t\tb[i] = c\n'),
    ("DNS: a dot inside a label looks like two labels", "ops.go", "\t\t\t\tsb.WriteByte('\\\\')\n", ""),
    ("container: the unit that started a container stands for what runs in it", "container.go", "\t\t\tif !users {\n\t\t\t\tunit = \"\"\n", "\t\t\tif !users && false {\n\t\t\t\tunit = \"\"\n"),
    ("container: any 64 characters are an id", "container.go", "isHex(name[n-64:]) && ", ""),
    ("doctor: UDP programs are missed though UDP events are switched off", "doctor.go", "\tif d.o.sw != nil { // what is switched off", "\tif false { // what is switched off"),
    # an upper bound is not a loss
    ("health: recursion misses are a loss where they are only a bound", "health.go", "\t\tif !s.missAtMost {\n", "\t\tif true {\n"),
    ("DEL (0x7f) written raw into JSON", "jsonenc.go", "case c < 0x20 || c == 0x7f || (ascii && c == ';'):", "case c < 0x20 || (ascii && c == ';'):"),
    ("semicolons left in syslog payloads", "jsonenc.go", "(ascii && c == ';')", "(ascii && c == '\\x00')"),
    ("invalid UTF-8 bytes dropped instead of shown", "jsonenc.go", "dst = append(dst, '\\\\', '\\\\', 'x', hexdig[c>>4], hexdig[c&15])", "dst = append(dst, '?')"),
    ("U+2028 line separator written raw", "jsonenc.go", "if ascii || r == 0x2028 || r == 0x2029", "if ascii || r == 0x2029"),
    ("the fast path copies a quote unescaped", "jsonenc.go", "t[c] = c != '\"' && c != '\\\\' && c != ';'", "t[c] = c != '\\\\' && c != ';'"),
    ("the fast path copies a semicolon into syslog", "jsonenc.go", "t[c] = c != '\"' && c != '\\\\' && c != ';'", "t[c] = c != '\"' && c != '\\\\'"),
    ("a semicolon kept in the syslog header host", "output.go", "if c <= ' ' || c > '~' || c == ';' {", "if c <= ' ' || c > '~' {"),
    ("syslog: the caller waits for the receiver", "output.go", "\tselect {\n\tcase s.q <- m:\n\t\treturn nil\n\tdefault:\n\t\ts.fail(errSyslogQueueFull)\n\t\treturn errSyslogQueueFull\n\t}", "\ts.q <- m\n\treturn nil"),
    ("syslog: a message dropped at a full queue is not counted", "output.go", "\t\ts.fail(errSyslogQueueFull)\n\t\treturn errSyslogQueueFull", "\t\treturn errSyslogQueueFull"),
    ("syslog: never connects again after a failure", "output.go", "\t\t\t\t\tnextDial = time.Now().Add(wait)", "\t\t\t\t\tnextDial = time.Now().Add(24 * time.Hour)"),
    ("syslog: a failed write is not counted", "output.go", "\t\t\t\ts.fail(err)\n\t\t\t\tbreak\n\t\t\t}\n\t\t\ts.sent.Add(1)", "\t\t\t\tbreak\n\t\t\t}\n\t\t\ts.sent.Add(1)"),
    ("syslog: Close does not let the receiver take the queue", "output.go", "\tcase <-time.After(s.grace):\n\t}\n\ts.closing.Store(true)", "\tcase <-time.After(0):\n\t}\n\ts.closing.Store(true)"),
    ("syslog: a datagram the host refused stays counted as sent", "output.go", "\t\t\t\t\ts.sent.Add(-1)\n\t\t\t\t\ts.fail(err)\n", ""),
    ("syslog: the UDP refusal rule applied to other transports", "output.go", 's.network == "udp" && onConn > 0 &&', "onConn > 0 &&"),
    ("syslog: a broken connection is not counted", "output.go", "\t\t\t\ts.breaks.Add(1)\n", ""),
    ("syslog: a queue of any length is accepted", "output.go", "queue > 1<<16", "queue > 1<<30"),
    ("heartbeat slips by a frame when the statistics frame is a moment early", "health.go", "s.beatEvery-beatSlack", "s.beatEvery"),
    ("a heartbeat with every statistics frame", "health.go", "now.Sub(s.lastBeat) >= s.beatEvery-beatSlack", "now.Sub(s.lastBeat) >= 0"),
    ('files: one file per day instead of per hour', 'output.go', 'if h := t.Unix() / 3600; s.f == nil', 'if h := t.Unix() / 86400; s.f == nil'),
    ('cleanup: the file being written can be removed', 'output.go', 'n[7:17] < cut && n[7:17] != s.hour &&', 'n[7:17] < cut &&'),
    ('cleanup: names that are not ten digits are removed', 'output.go', ' && strings.Trim(n[7:17], "0123456789") == ""', ''),
    ('cleanup: younger files are removed', 'output.go', 'n[7:17] < cut && n[7:17] != s.hour &&', 'n[7:17] >= cut && n[7:17] != s.hour &&'),
    ("timestamps one month off", "host.go", "\tput(5, 2, int(mo))\n", "\tput(5, 2, int(mo)-1)\n"),
    ("record field length not checked", "frames.go", "\t\tif n > len(data)-off {\n\t\t\treturn errField\n\t\t}\n", ""),
    ("record length not compared with the frame", "frames.go", "if int(le.Uint16(data[0:2])) != len(data) {", "if false {"),
    ("path segment length not checked", "frames.go", "\t\tif n > len(b)-i-1 {\n\t\t\treturn Path{}, errPath\n\t\t}\n", ""),
    ("second occurrence of a field overrides the first", "frames.go", "if id != 0 && id < maxFields && r.has&(1<<id) == 0 {", "if id != 0 && id < maxFields {"),
    ("syslog size guard edits the shared event", "output.go", "\tm := &s.scratch\n\tm.f = append(m.f[:0], e.f...)\n", "\tm := e\n"),
    ("syslog size guard skips the last resort", "output.go", "\tm.f = append(m.f[:0], e.f[:e.rid+1]...)\n\tm.S(\"AdditionalFields\", `{\"Truncated\":true}`)\n", ""),
    ("events lost in the buffer are not counted", "output.go", "\ts.lost += s.pending - delivered\n", "\t_ = delivered\n"),
    ("events that did reach the file counted as lost", "output.go", "bytes.Count(b[lead:n], []byte{'\\n'})", "bytes.Count(b[lead:lead], []byte{'\\n'})"),
    ("no fresh line after a torn one", "output.go", "\t\ts.resync = b[n-1] != '\\n'\n", ""),
    ("the buffer is kept after a failed write and written again", "output.go", "\ts.buf, s.pending, s.err = s.buf[:0], 0, err\n", "\ts.err = err\n"),
    ("a group-writable output directory is accepted", "output.go", "st.Mode().Perm()&0o022 != 0", "st.Mode().Perm()&0o002 != 0"),
    ("a FIFO is accepted as the events file", "output.go", "st.Mode&syscall.S_IFMT != syscall.S_IFREG || int(st.Uid) != os.Geteuid()", "false"),
    ("files on network filesystems are hashed", "output.go", "ino.Nlink == 0 || remoteFS[ino.Magic]", "ino.Nlink == 0"),
    ("a file that changed size since exec is hashed", "output.go", " || uint64(st.Size) != ino.Size", ""),
    ("a handler panic kills the sensor", "sensor.go", "\t\tif recover() != nil {\n\t\t\ts.cnt.panics++\n\t\t\ts.cnt.decodeErr++\n\t\t}\n\t}()\n\ts.dispatch(r)", "\t}()\n\ts.dispatch(r)"),
    ("ptrace target taken from the number the caller passed", "sensor.go", "a.I(\"TargetPid\", int64(tgid))", "a.I(\"TargetPid\", int64(arg))"),
    ("a mismatched memfd is not flagged", "sensor.go", "\t\tif r.Flags&YE_FL_OBJ_MISMATCH != 0 {\n\t\t\t// memfd_create", "\t\tif false {\n\t\t\t// memfd_create"),
    ("empty command line left empty", "sensor.go", "\tif argvMissing { // exec with an empty argv", "\tif false { // exec with an empty argv"),
    ("argv truncation not measured", "sensor.go", "\t\t\ta.I(\"ArgvBytes\", int64(n))", "\t\t\t_ = n"),
    ("command lines not redacted", "sensor.go", "p.CmdLine = s.red.command(line, b, exe.Name, truncated)\n\t} else if", "p.CmdLine = line\n\t} else if"),
    ('chroot root not applied to absolute names', 'files.go', 'return cleanPath(root.Full + cleanPath(up)), true, root.odd()', 'return cleanPath(up), true, root.odd()'),
    ("IPv4 addresses read from the wrong bytes", "sensor.go", "\t\treturn net.IP(b[:4]).String()\n", "\t\treturn net.IP(b[12:16]).String()\n"),
    ('a symlink target resolved as if it were a path', 'files.go', '\t\ta.S("SymlinkTarget", target)', '\t\ta.S("SymlinkTarget", path.Clean("/" + target))'),
    ('an O_TMPFILE create not marked', 'files.go', '\t\tif r.Flags&YE_FL_UNNAMED != 0 {', '\t\tif false {'),
    ("a result from a filtered process not marked", "sensor.go", "\tif r.Flags&YE_FL_FILTERED != 0 {\n\t\t// The process runs", "\tif false {\n\t\t// The process runs"),
    ('process cache grows without bound', 'proc.go', '(c.max > 0 && len(c.byKey) >= c.max) || ', ''),
    ("unaccounted records not reported", "health.go", "\tif unacct > s.prevUnacct {", "\tif false {"),
    ("an unavailable counter reported as a huge loss", "health.go", "\tif misses == ^uint64(0) {\n\t\ts.missUnknown = true\n\t} else if misses > s.prevMiss {", "\tif misses > s.prevMiss {"),
    # secrets on command lines
    ("redaction: a value in the next argument stays", "redact.go", "\t\tif !x.r.isFlag(b[lo:hi]) {", "\t\tif false {"),
    ("redaction: the end of a command goes with the secret in front of it", "redact.go", "\t\t\t\te, ends = e-1, true // which", "\t\t\t\tends = true; break // which"),
    ("redaction: a flag without its value takes the next flag", "redact.go", "\t\tif !x.r.isFlag(b[lo:hi]) {", "\t\tif true {"),
    ("redaction: the file that runs does not say which program it is", "redact.go", "\tr.name(&st, []byte(exe), true)\n", ""),
    ("redaction: sshpass keeps its flags for the program it runs", "redact.go", "\t\tst.programs &^= x.r.front\n", ""),
    ("redaction: an address that lost its end is left as it is", "redact.go", "\t\tx.tail = bytes.LastIndexByte(b, 0) + 1\n", "\t\tx.tail = len(b)\n"),
    ("redaction: a script that begins with a secret is hidden to its end", "redact.go", "\tx.words(lo, hi, inner, depth+1, scanState{}, !code)\n", "\tx.words(lo, hi, inner, depth+1, scanState{}, true)\n"),
    ("redaction: a value with a space in it ends at the space", "redact.go", "\tx.words(lo, hi, inner, depth+1, scanState{}, !code)\n", "\tx.words(lo, hi, inner, depth+1, scanState{}, false)\n"),
    ("redaction: the next command of a script goes with the secret", "redact.go", "\t\t\t\tinner = byShell\n", "\t\t\t\tinner = bySpace\n"),
    ("redaction: every address is searched to the end again", "redact.go", "\tx.noAt[1] = max(x.noAt[1], p)", "\tx.noAt[1] = p"),
    ("redaction: every eyJ is searched to the end again", "redact.go", "\t\t\tx.noJWT = first", "\t\t\t_ = first"),
    # the log channel (log.go): rules of diag_test.go
    ("log: the caller waits for stderr", "log.go", "\tselect {\n\tcase l.q <- l.format(level, msg):\n\tdefault:\n\t\tl.dropped.Add(1)\n\t\tl.lost.Add(1)\n\t}", "\tl.q <- l.format(level, msg)"),
    ("log: no limit on lines per second", "log.go", "\tif l.inSec.Add(1) > logPerSecond {", "\tif l.inSec.Add(1) < 0 {"),
    ("log: the level is ignored", "log.go", "func (l *logger) enabled(level int32) bool { return level <= l.level.Load() }", "func (l *logger) enabled(level int32) bool { return level <= lvDebug }"),
    ("log: no priority prefix for the journal", "log.go", '\t\treturn journalPrio[level] + msg + "\\n"', '\t\treturn msg + "\\n"'),
    ("log: dropped lines are never mentioned", "log.go", "\tif n := l.dropped.Swap(0); n > 0 {", "\tif n := l.dropped.Swap(0); n < 0 {"),
    ("log: a failing stderr is not noticed", "log.go", "\t\tl.broken.Store(true) // stderr is gone", "\t\tl.broken.Store(false) // stderr is gone"),
    # what runs and what is missing (diag.go, health.go)
    ("modules: running ones reported as missing", "diag.go", "\t\tif !act[m] {\n\t\t\tout = append(out, m)", "\t\tif act[m] {\n\t\t\tout = append(out, m)"),
    ("event types of modules not asked for reported as missing", "diag.go", "if a.prog == \"\" || !want[a.module] || (sw != nil", "if a.prog == \"\" || (false && !want[a.module]) || (sw != nil"),
    ("accepted connections attributed to the socket program", "actions.go", '{"InboundConnectionAccepted", "network", "ye_sys_exit",', '{"InboundConnectionAccepted", "network", "ye_tcp_state",'),
    ("an event type left out of the table of what programs produce", "actions.go", '\t{"KernelModuleLoaded", "kernel", "ye_kmod", profMinimal, []uint8{YE_K_KMOD}, nil},\n', ""),
    ("a hello of any size is taken in", "diag.go", "\tif !json.Valid(data) || len(data) >= 8192 {", "\tif !json.Valid(data) {"),
    ("ye-kern's own lines are only shown at debug level", "diag.go", "\t\t\t\tlevel = lvWarn // ye-kern only speaks when something is not as asked", "\t\t\t\tlevel = lvDebug"),
    ("the snapshot mode is not recorded", "diag.go", "\ts.snapshot = h.Snapshot\n", ""),
    ("the degraded warning does not name the event types", "diag.go", "\t\t\tstrings.Join(why, \"; \"), mods, acts)", "\t\t\tstrings.Join(why, \"; \"), mods, \"some\")"),
    ("heartbeat: missing modules not reported", "health.go", '\ta.S("ModulesMissing", s.missing)', '\ta.S("ModulesMissing", "")'),
    ("heartbeat: missing programs not reported", "health.go", '\ta.S("ProgramsMissing", s.missingProgs)', '\ta.S("ProgramsMissing", "")'),
    ("heartbeat: missing event types not reported", "health.go", '\ta.S("ActionsMissing", s.missingActions)', '\ta.S("ActionsMissing", "")'),
    ("heartbeat: the loader's exit code is left out", "health.go", '\t\ta.I("KernExitCode", int64(s.kernCode))\n', ""),
    ("heartbeat: every heartbeat claims a loader failure", "health.go", '\tif reason == "kern_exit" {\n\t\ta.I("KernExitCode"', '\tif reason != "" {\n\t\ta.I("KernExitCode"'),
    ("heartbeat: the loader's own reason is replaced by the generic one", "health.go", "\t\tif s.kernErr != nil {\n\t\t\tr := s.kernErr.Reason", "\t\tif s.kernErr != nil && false {\n\t\t\tr := s.kernErr.Reason"),
    # the doctor (doctor.go) and the hints (main.go)
    ("doctor: a 4.18 kernel gets no word about backports", "doctor.go", "major < 5 || (major == 5 && minor < 8)", "major < 4 || (major == 5 && minor < 8)"),
    ("doctor: an output directory open to others is accepted", "doctor.go", "\tcase st.Mode().Perm()&0o022 != 0:", "\tcase st.Mode().Perm()&0o002 != 0:"),
    ("doctor: a low descriptor limit goes unmentioned", "doctor.go", "\tif nofile != 0 && nofile < minNofile {", "\tif nofile != 0 && nofile < 8 {"),
    ("doctor: programs that cannot run are not turned into event types", "doctor.go", "\tfor _, p := range k.Missing {\n\t\tif p == prog {\n\t\t\treturn true", "\tfor _, p := range k.Missing {\n\t\tif p == prog {\n\t\t\treturn false"),
    ("doctor: old lines of a running sensor are taken for its answer", "doctor.go", "\t\tif off := from[name]; off > 0 {\n\t\t\tf.Seek(off, 0)\n\t\t}\n", ""),
    ("doctor: loss in a running sensor's heartbeat is not a warning", "doctor.go", 'num("SelfChecksFailed") > 0 || num("KernelDropped") > 0 || ', 'num("SelfChecksFailed") > 0 || '),
    ("doctor: a degraded running sensor is not a warning", "doctor.go", 'if str("ProgramsMissing") != "" || str("ModulesMissing") != "" || str("Snapshot") == "unavailable" {', 'if str("Snapshot") == "unavailable" {'),
    ("doctor: a module the running sensor says is off is tested and failed", "doctor.go", '\t\t\treturn strings.Contains(have, ","+prog+",") || prog != "ye_exec" && strings.Contains(have, ",bpf,")', '\t\t\treturn have == ""'),
    ("doctor: auditing that is off goes unmentioned where it matters", "doctor.go", '\tcase on:\n\t\td.add("ok", "auditing"', '\tcase on || true:\n\t\td.add("ok", "auditing"'),
    ("audit: a number from a container is looked up in the host's files", "logon.go", 'if acct == "" && id != unsetID && p.ContainerID == "" {', 'if acct == "" && id != unsetID {'),
    ("audit: two accounts known by their numbers only are one", "logon.go", "\t\twhom = []string{strconv.Itoa(int(id)), acct}\n", "\t\twhom = []string{acct}\n"),
    ("audit: the name of a new account is not waited for", "logon.go", 'wait = acct == "" && !gone', 'wait = false && !gone'),
    ("audit: a new account gets the name of one that had its number", "logon.go", "over && !w.isNew", "over"),
    ("audit: the same before any waiting", "logon.go", "changed(id, aboutGroup, gone)", "changed(id, aboutGroup, true)"),
    ("audit: an account that failed to be made is waited for", "logon.go", " && !failed && len(s.logon.nameless)", " && len(s.logon.nameless)"),
    ('audit: what waits for a name is forgotten when the sensor stops', 'logon.go', 'over := all || !recent(now, w.t, nameGrace)', 'over := !recent(now, w.t, nameGrace)'),
    ("audit: a change reported by number and by name is two", "logon.go", "\t\t\tseen = true\n", "\t\t\tseen = i > 0\n"),
    ("network: every message to a syslog receiver over UDP makes another", "sensor.go", "d >= 0 && d < time.Minute {", "d >= 0 && d < 0 {"),
    ("network: the UDP traffic of others is taken for the sensor's own", "sensor.go", "s.kpid != 0 && r.Tgid == s.kpid", "s.kpid != 0"),
    ("doctor: a sensor that is ending is taken for one that runs", "doctor.go", '\tif args == "" { // its memory is gone already\n\t\treturn false\n\t}\n', ""),
    ("doctor: the same for a loader without its sensor", "doctor.go", 'return comm == "yelloweyed" || !strings.Contains(', 'return true || !strings.Contains('),
    ("doctor: another doctor is taken for a sensor", "doctor.go", 'case "doctor", "check-config",', 'case "check-config",'),
    ("audit: a deleted account has no name", "host.go", "\treturn before[id]\n", "\treturn before[id][:0]\n"),
    ("credentials: the same step is reported every time", "proc.go", "\t\treturn !step.from.mayTake(now)\n", "\t\treturn true\n"),
    ("credentials: a way back to root that nobody has is taken for the usual back and forth", "proc.go", "\t\treturn !step.from.mayTake(now)\n", "\t\treturn false\n"),
    ("credentials: the steps are remembered without end", "proc.go", "\tif len(p.steps) == maxCreds {", "\tif len(p.steps) < 0 {"),
    ("credentials: an id the fallback does not know is written as a number", "sensor.go", "\t\ta.Raw(\"New\", credJSON(sent))", "\t\ta.Raw(\"New\", credJSON(map[bool]credSet{true: now, false: sent}[true]))"),
    ("credentials: an id the fallback does not know replaces the one that was known", "sensor.go", "\t\t\tif v == unsetID {\n\t\t\t\tnow[i] = p.Creds[i]\n\t\t\t}\n", "\t\t\t_, _ = i, v\n"),
    ("health: event types that need auditing are not named", "diag.go", 'if h.Audit == "messages" {', 'if h.Audit == "never" {'),
    ("output: a syslog port that is no number is taken", "output.go", "err != nil || n == 0 {", "false && (err != nil || n == 0) {"),
    ("doctor: a line that only mentions a heartbeat is taken for one", "doctor.go", '\t\tif beats[i]["ActionType"] != "SensorHeartbeat" {\n\t\t\tcontinue\n\t\t}\n', ""),
    ("doctor: what it prints from a heartbeat is not made plain", "doctor.go", "\t\tif c < 0x20 || c > 0x7e {\n\t\t\tc = '?'\n\t\t}\n\t\tb = append(b, c)", "\t\tb = append(b, c)"),
    ("doctor: a running sensor without files goes unmentioned", "doctor.go", "\tif len(before) == 0 {\n\t\td.add(\"warn\", \"running sensor: output\"", "\tif len(before) == 0 && false {\n\t\td.add(\"warn\", \"running sensor: output\""),
    ("hint: descriptor exhaustion is not recognized when wrapped", "main.go", "(errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE))", "(err == syscall.EMFILE || err == syscall.ENFILE)"),
    ("hint: a denied output directory is called a missing parent", "main.go", "\tcase errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):", "\tcase errors.Is(err, syscall.EPERM):"),
    ("loader: the unpacked-kit exception also covers a file somewhere else", "main.go", "\tif beside && uid == self {", "\tif uid == self {"),
    ("loader: anyone's file next to yelloweyed is accepted", "main.go", "\tif beside && uid == self {", "\tif beside {"),
    ("loader: the unpacked-kit exception is gone", "main.go", "\tif beside && uid == self {", "\tif false {"),
    ("loader: the account running the sensor may not own it", "main.go", "\tif uid == 0 || uid == euid {", "\tif uid == 0 {"),
    ("loader: a group-writable ye-kern is accepted", "main.go", "st.Mode().Perm()&0o022 != 0", "st.Mode().Perm()&0o002 != 0"),
    ("loader: a directory is taken for ye-kern", "main.go", "if !ok || !st.Mode().IsRegular() {", "if !ok {"),
    ("loader: every directory counts as next to yelloweyed", "main.go", "!os.SameFile(mine, its)", "(!os.SameFile(mine, its) && false)"),
    ("loader: a link next to yelloweyed counts as a file there", "main.go", "!link.Mode().IsRegular()", "link.Mode().IsDir()"),
    ("doctor: a loader that is a directory gets the advice for a replaced file", "doctor.go", '\tcase strings.Contains(err.Error(), "not a regular file"):', '\tcase strings.Contains(err.Error(), "not a regular file !"):'),    ("state dump: the watcher of an answered request speaks for the next one", "diag.go", "\t\tif !s.dumpReq.CompareAndSwap(req, 0) {", "\t\tif s.dumpReq.Swap(0) == 0 {"),
    # the syslog header and what the process lets others see of it
    ("syslog: the traditional header carries no host name on udp and tcp", "output.go",
     "\t\tif s.network != \"unixgram\" {\n\t\t\tb = append(b, ' ')\n\t\t\tb = append(b, bsdHost(s.host)...)\n\t\t}\n", ""),
    ("syslog: RFC 5424 is the header unless the traditional one is asked for", "output.go", '\tif !s.rfc5424 || s.network == "unixgram" {', '\tif s.rfc5424 || s.network == "unixgram" {'),
    ("syslog: rfc5424 is accepted for a unix socket", "output.go", '\t\tif s.network == "unixgram" {\n\t\t\treturn fmt.Errorf("--syslog-format rfc5424', '\t\tif s.network == "none" {\n\t\t\treturn fmt.Errorf("--syslog-format rfc5424'),
    ("syslog: an unknown header format is accepted", "output.go", '\tdefault:\n\t\treturn fmt.Errorf("--syslog-format must be bsd or rfc5424")', "\tdefault:\n\t\treturn nil"),
    ("syslog: a host name with other characters goes into the traditional header as it is", "output.go", "b = append(b, bsdHost(s.host)...)", "b = append(b, s.host...)"),
    ("the process stays dumpable", "host.go", "syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 0, 0)", "syscall.RawSyscall(syscall.SYS_PRCTL, prSetDumpable, 1, 0)"),
    # the doctor on journald's socket
    ("doctor: a short queue between journald and the syslog daemon goes unmentioned", "doctor.go", "err == nil && q < systemdDgramQlen {", "err == nil && q < 0 {"),
    ("doctor: the queue warning for any value, systemd's included", "doctor.go", "err == nil && q < systemdDgramQlen {", "err == nil && q <= systemdDgramQlen {"),
    ("doctor: any unix socket is taken for journald's", "doctor.go", "\treturn err == nil && got == want\n", "\treturn err == nil && got != \"\" && want != \"\"\n"),
    ("doctor: journald's socket is not recognised through the /dev/log link", "doctor.go", "\tgot, err := filepath.EvalSymlinks(addr)\n", "\tgot, err := filepath.Abs(addr)\n"),
    ("doctor: nothing said about journald when the target is its socket", "doctor.go", "\tcase journald:\n\t\tnote = ", "\tcase journald && network == \"udp\":\n\t\tnote = "),
    # process ids and the PID namespace
    ("pidns: every namespace passes for the host's", "proc.go", "\tif n == initPidNs {", "\tif n != 0 {"),
    ("pidns: a link that is not a PID namespace link is read as one", "proc.go", '!strings.HasPrefix(t, "pid:[") || ', ""),
    ("pidns: without a view every process is declared gone", "proc.go", "\tif !v.on() {\n\t\treturn false\n\t}\n\t_, err := os.Stat(v.path(pid, \"\"))", "\t_, err := os.Stat(v.path(pid, \"\"))"),
    ("pidns: a placeholder is named from /proc whatever the namespace", "proc.go", 'if n, ok := c.proc.name(pid, start); ok {', 'if n, ok := (procView{root: "/proc"}).name(pid, start); ok {'),
    ("pidns: the sweep asks /proc whatever the namespace", "proc.go", "\t\tif c.proc.gone(p.Pid) {", '\t\tif (procView{root: "/proc"}).gone(p.Pid) {'),
    ("pidns: the snapshot reads command lines from /proc whatever the namespace", "sensor.go", 'if b, ok := s.cache.proc.read(r.Tgid, "/cmdline"); ok {', 'if b, ok := (procView{root: "/proc"}).read(r.Tgid, "/cmdline"); ok {'),
    ("pidns: process id 0 passes for a proc filesystem's self", "proc.go", "\tif err != nil || n == 0 {\n\t\treturn 0, os.ErrInvalid", "\tif err != nil {\n\t\treturn 0, os.ErrInvalid"),
    ("pidns: a wrong assumption about the daemon's number stands until the round times out", "health.go", '\tif s.kpid == 0 || (pid != s.kpid && s.kpidFrom != "event") {', "\tif s.kpid == 0 {"),
    ("pidns: a stranger's file of the same name is taken for the self-check's", "health.go", "\tif pid != s.kpid {\n\t\tc.other = pid\n\t\treturn false\n\t}", "\tif false {\n\t\tc.other = pid\n\t\treturn false\n\t}"),
    ("pidns: a confirmed number is given up for a stranger's", "health.go", '(pid != s.kpid && s.kpidFrom != "event")', "(pid != s.kpid)"),
    ("pidns: lookups go on in a --procfs that is not the host's", "health.go", '\tcase from == "procfs" && pid != was:', '\tcase from == "procfs" && pid != was && false:'),
    ("pidns: lookups go on in /proc after the kernel said it is not the host's", "health.go", '\tcase from == "here" && pid != was:', '\tcase from == "here" && pid != was && false:'),
    ("pidns: the host's namespace is not recognised by the daemon's own number", "health.go", "\tif pid == uint32(os.Getpid()) {\n\t\tif s.pidNs != \"host\" || !s.cache.proc.on() {", "\tif false {\n\t\tif s.pidNs != \"host\" || !s.cache.proc.on() {"),
    ("pidns: the heartbeat does not say which PID namespace", "health.go", '\ta.S("PidNamespace", s.pidNs)\n', ""),
    ("pidns: the heartbeat always says lookups are on", "health.go", "\tif s.cache.proc.on() {\n\t\treturn \"on\"\n\t}\n\treturn \"off\"", "\treturn \"on\""),
    ("log: the heartbeat does not count the log lines that did not get out", "health.go", '\ta.I("LogLinesDropped", lg.lost.Load())\n', ""),
    ("log: a failed write is not counted as a lost line", "log.go", "\t\tl.broken.Store(true) // stderr is gone (EPIPE) or failing: the sensor goes on without it\n\t\tl.lost.Add(1)", "\t\tl.broken.Store(true) // stderr is gone (EPIPE) or failing: the sensor goes on without it"),
    ("log: the heartbeat never says that the log is broken", "health.go", '\ta.I("LogBroken", b2i(lg.broken.Load()))\n', '\ta.I("LogBroken", 0)\n'),
    ("log: a line dropped for a full queue is not counted as lost", "log.go", "\tdefault:\n\t\tl.dropped.Add(1)\n\t\tl.lost.Add(1)", "\tdefault:\n\t\tl.dropped.Add(1)"),
    ("pidns doctor: the live test wants the doctor's number here", "doctor.go", "(me == 0 || int(pid) == me)", "(me != 0 && int(pid) == os.Getpid())"),
    ("pidns doctor: anybody's connection to the port passes", "doctor.go", "(me == 0 || int(pid) == me)", "(me == 0 || int(pid) != 0)"),
    ("pidns doctor: no event tells the kernel's number", "doctor.go", "\t\tif pid, _ := e[\"InitiatingProcessId\"].(float64); mine && pid > 0 {\n\t\t\treturn int(pid)", "\t\tif pid, _ := e[\"InitiatingProcessId\"].(float64); mine && pid > 0 {\n\t\t\treturn 0"),
    ("pidns doctor: a namespace of its own is reported as fine", "doctor.go", '\t\td.add("warn", "pid namespace", "not the host\'s, as in a container', '\t\td.add("ok", "pid namespace", "not the host\'s, as in a container'),
    ("pidns doctor: a measurement against the link is ignored", "doctor.go", '\tcase d.pidNs == "host" && kernel != me:', '\tcase d.pidNs == "host" && kernel != me && false:'),
    ("pidns doctor: a --procfs of another container is not noticed", "doctor.go", "\t\tif d.procSelf != 0 && kernel != d.procSelf {", "\t\tif false {"),
    ("pidns doctor: a directory without self passes for --procfs", "doctor.go", '\t\tn, err := selfIn(d.o.procfs)\n\t\tif err != nil {', '\t\tn, err := selfIn(d.o.procfs)\n\t\tif false {'),
    # files.go: the events for files
    ('files: .. leads out of a chroot', 'files.go', 'cleanPath(root.Full + cleanPath(up))', 'cleanPath(root.Full + up)'),
    ("files: a path from another mount namespace passes for the host's", 'files.go', '\t\ta.T("OtherMountNamespace")', '\t\t_ = a'),
    ("files: a relative path without a start is not marked", "files.go", 'a.T("PathUnresolved")', '_ = a'),
    ('files: the open flags of arm64 are read as those of x86', 'files.go', '\tif arm {', '\tif false {'),
    ('files: O_LARGEFILE is written on every open', 'files.go', 'if n.name != "O_LARGEFILE" {', 'if true {'),
    ('files: open flags nobody has a name for are left out', 'files.go', '\tif v != 0 {\n\t\tout += "|0x"', '\tif false {\n\t\tout += "|0x"'),
    ('files: a process that reads its own environment is reported', 'files.go', 'ino.Magic == procMagic && strings.HasPrefix(pt.Full, "/proc/") && strings.HasPrefix(pt.Full[6:]', 'ino.Magic == 1 && strings.HasPrefix(pt.Full[6:]'),
    ('files: process 40 passes for process 4', 'files.go', 'strconv.FormatUint(uint64(r.Tgid), 10)+"/")', 'strconv.FormatUint(uint64(r.Tgid), 10))'),
    ('files: a control file system mounted elsewhere is not marked', 'files.go', 'if !strange && (strings.HasPrefix(pt.Full, "/proc/") || strings.HasPrefix(pt.Full, "/sys/")) {', 'if !strange {'),
    ('files: a watched name in a user namespace is dropped', 'files.go', 'if !strange || !s.watch.telling(pt) {', 'if true {'),
    ('files: a disk has no number', 'files.go', 'a.S("Device", devText(d)) // its number', '_ = d // its number'),
    ("files: the number of a new device file is read in the kernel's own form", 'files.go', 'strconv.Itoa(int(d>>8&0xfff))', 'strconv.Itoa(int(d>>20))'),
    ('files: an owner that stays is written as a new one', 'files.go', 'if v := le.Uint32(b[0:4]); v != unsetID {', 'if v := le.Uint32(b[0:4]); v != 0 {'),
    ('files: two names that changed places look like a rename', 'files.go', 'fl&2 != 0', 'fl&4 != 0'),
    ('files: a truncate does not say the new length', 'files.go', 'ok && r.Kind == YE_K_FILE_WRITE {', 'ok && r.Kind == YE_K_DIR {'),
    ("files: immutable is not said of the other call's flags", 'files.go', 'inodeXFlags, 0x8, 0x10', 'inodeXFlags, 0x10, 0x20'),
    ('files: the value of an attribute keeps its secrets', 'files.go', 's.red.apply(valueText(v))', 'valueText(v)'),
    ('files: a value that was cut is not marked', 'files.go', '\t\t\t\ta.T("ValueTruncated")\n', '\t\t\t\t_ = cut\n'),
    ('files: bytes that are no text are written as text', 'files.go', 'if c < 0x20 || c == 0x7f ||', 'if c == 0x7f ||'),
    ('files: rights in an access list are read backwards', 'files.go', 'perm&(4>>i)', 'perm&(1<<i)'),
    ('files: a time of 32 bits is read as one of 64', 'files.go', 'if form&1 != 0 { // 32 bits each', 'if false { // 32 bits each'),
    ('files: a time that was left alone is written', 'files.go', 'frac == 0x3ffffffe:\n\t\t\tcontinue', 'frac == 0x3ffffffe:'),
    ('files: microseconds are taken for nanoseconds', 'files.go', '\t\t\tfrac *= 1000\n', '\t\t\tfrac *= 1\n'),
    # syscalls.go: names and lists of system calls
    ('syscalls: a 32-bit call gets the name of a 64-bit one', 'syscalls.go', '\tif compat {\n\t\tt = sysCompat()\n\t}\n', ''),
    ('syscalls: x32 calls have no name', 'syscalls.go', 'nr &^ x32Bit; int(n)', 'nr; int(n)'),
    ('syscalls: an exclamation mark leaves nothing out', 'syscalls.go', 'if !not[n] && !slices', 'if !slices'),
    ('syscalls: a call with an event of its own is written twice', 'syscalls.go', 'if ev := sysEvents(n); len(ev) > 0 {', 'if ev := sysEvents(n); len(ev) > 99 {'),
    ('syscalls: a misspelt name is taken', 'syscalls.go', 'return fmt.Errorf("syscalls: the kernel has no call named %q", n)', 'return nil'),
    # policy.go: what the kernel and systemd report by themselves
    ('policy: a refusal that SELinux granted is reported', 'policy.go', 'if !strings.HasPrefix(rest, "denied") {', 'if false {'),
    ('policy: a refusal that was only noted is not marked', 'policy.go', 'if v["permissive"] == "1" {', 'if v["permissive"] == "9" {'),
    ("policy: AppArmor's complain mode is not marked", 'policy.go', '\tif kind == "ALLOWED" {', '\tif kind == "allowed" {'),
    ('policy: a service that failed to start passes for started', 'policy.go', 'if m.msg["res"] == "failed" {', 'if m.msg["res"] == "no" {'),
    ('policy: a rule that was not taken passes for taken', 'policy.go', '\ta.put(v, "key", "RuleKey", "path", "RulePath", "dir", "RulePath")\n\tif v["res"] == "0" {', '\ta.put(v, "key", "RuleKey", "path", "RulePath", "dir", "RulePath")\n\tif false {'),
    ('policy: the generation of an nftables table is part of its name', 'policy.go', 'i > 0 { // nftables', 'i < 0 { // nftables'),
    ('policy: a card that stops listening looks like one that starts', 'policy.go', 'if v["prom"] == "0" {', 'if v["prom"] == "" {'),
    ('policy: the login id of a message without a process is lost', 'policy.go', '\t\tif v := auditNum(m.head, "auid"); v != unsetID {\n\t\t\te.I("LoginUid", int64(v))\n\t\t}\n', ''),
    # auditrules.go: the rules of auditd
    ('audit rules: a rule that says never and cannot be said exactly drops', 'auditrules.go', '(r.never && len(r.left) > 0)', '(r.never && false)'),
    ('audit rules: a path with a star is taken for a pattern', 'auditrules.go', "p[0] != '/' || !literal(p)", "p[0] != '/'"),
    ('audit rules: a watch of a directory is about the directory alone', 'auditrules.go', 'values = append(values, strings.TrimSuffix(d, "/")+"/*")', 'values = append(values, d)'),
    ('audit rules: auid!=unset is lost', 'auditrules.go', '\t\t\t\tr.when["LoginUid"] = "*"\n', '\t\t\t\t_ = unset\n'),
    ('audit rules: a condition on the number is turned around', 'auditrules.go', 'r.when[column] = op + val', 'r.when[column] = strings.ReplaceAll(op, ">", "<") + val'),
    ('audit rules: failed calls and calls that worked are mixed up', 'auditrules.go', 'r.succeeded, r.refused = yes, !yes', 'r.succeeded, r.refused = !yes, yes'),
    ('audit rules: what was renamed is only found under the new name', 'auditrules.go', '\t\tadd(moves, "PreviousFolderPath", false, nil)', '\t\tadd(nil, "PreviousFolderPath", false, nil)'),
    ('audit rules: a started script is not found under its own name', 'auditrules.go', '\t\tadd(starts, "ExecPath", true, nil)', '\t\tadd(nil, "ExecPath", true, nil)'),
    ('audit rules: euid is looked for where it is never written', 'auditrules.go', 'if v := r.when[k]; v != "" && !(n == "euid" && r.setid) {', 'if v := r.when[k]; v == "never" {'),
    ('audit rules: a refused call is not told from the others', 'auditrules.go', 'parts = append(parts, `"AdditionalFields.Operation": `+quoteList(f.ops))', '_ = f.ops'),
    ('audit rules: calls without an event are not switched on', 'auditrules.go', '\t\t\tr.named = append(r.named, c)\n', '\t\t\t_ = c\n'),
    ('audit rules: watches for reading are not carried over', 'auditrules.go', '\t\t\t\tr.reads = append(r.reads, r.paths...)\n', ''),
    ('audit rules: a rule that is partly covered passes for covered', 'auditrules.go', '\tcase len(r.less) > 0, slices', '\tcase slices'),
    ('audit rules: never takes the refused calls with it', 'auditrules.go', '\t\tcase e == "FileAccessDenied" || e == "OperationDenied":\n\t\t\twhy = "what was refused"\n', ''),
    ('audit rules: one call that is never asked for takes a whole event type', 'auditrules.go', 'slices.Contains(sysEvents(c), event) && !slices.Contains(r.calls, c)', 'slices.Contains(sysEvents(c), event) && len(r.calls) == 0'),
    ('audit rules: never for 32-bit calls takes all', 'auditrules.go', '\t\tr.when["AdditionalFields.Compat32"] = "true"\n\tcase r.arch', '\tcase r.arch'),
    ('audit rules: never for 64-bit calls takes all', 'auditrules.go', '\t\tr.unless["AdditionalFields.Compat32"] = "true"\n', ''),
    ('audit rules: the order of the rules does not count', 'auditrules.go', '\tinOrder(rules)\n', ''),
    ('audit rules: -A stands where it is written', 'auditrules.go', '\t\tif r.front {', '\t\tif false {'),
    ('audit rules: rules about different files get in the way of each other', 'auditrules.go', 'e != "FileRenamed" && !b.every && r.apart(b)', 'false'),
    ('audit rules: a renamed file is one file only', 'auditrules.go', 'e != "FileRenamed" && !b.every && r.apart(b)', '!b.every && r.apart(b)'),
    ('audit rules: a hard link is one file only', 'auditrules.go', '\t\t\t\t\t\tr.unless["AdditionalFields.HardLinkOf"] = "*"\n', ''),
    ('audit rules: auid>=1000 is not about services', 'auditrules.go', '!r.login && strings.HasPrefix(v, ">")', 'false && strings.HasPrefix(v, ">")'),
    ('audit rules: only the last key counts', 'auditrules.go', '\t\tr.keys = append(r.keys, k)\n', '\t\tr.keys = []string{k}\n'),
    ('audit rules: what a call is about but the sensor does not report is not said', 'auditrules.go', 'if gap := callGaps(c); gap != "" &&', 'if gap := callGaps(c); gap == "none" &&'),
    ('audit rules: a switch of the kernel is not watched', 'auditrules.go', '\t\t\t\t\t\t\tr.writes = append(r.writes, p)\n', '\t\t\t\t\t\t\t_ = p\n'),
    ('audit rules: a line that is not understood needs nothing done', 'auditrules.go', '\t\treturn "not understood"\n', '\t\treturn "nothing to do"\n'),
    ('audit rules: never for one call takes all that are written down', 'auditrules.go', '\t\tadd(named, "AdditionalFields.SystemCall", false, nil)\n', '\t\tvalues = nil\n\t\tadd(named, "", false, nil)\n'),
    ('audit rules: a call nobody asks for is written down', 'auditrules.go', '\t\tif !r.never {\n\t\t\treads, writes', '\t\tif true {\n\t\t\treads, writes'),
    ('output: a full disk takes the files of the last hours', 'output.go', 'byAge && own[i][7:17] > now', 'byAge && false && own[i][7:17] > now'),
    ('output: a disk that others have filled is not noticed', 'output.go', 's.slack = free - floor\n', 's.slack = free + floor\n'),
    ('hash: a slow disk holds everything up', 'output.go', 'h.budget < st.Size || h.spent >= h.most', 'h.budget < st.Size'),
    ('hash: a file that once took long is never tried again', 'output.go', 'ok && second-t < hashAgain && second >= t', 'ok && second >= t'),
    ('cache: whoever starts the most processes pushes out the others', 'proc.go', '\t\tif p.holder == holder {', '\t\tif true || p.holder == holder {'),
    ('cache: each id of a user namespace has a share of its own', 'proc.go', 'p.holder = p.LoginUID; p.holder == unsetID', 'p.holder = p.LoginUID; true'),
    ('json: AdditionalFields is cut in the middle', 'jsonenc.go', '\tif v := a.String(); v != "" {\n\t\te.f = append(e.f, field{k: "AdditionalFields", t: fStr, s: v})\n\t}\n', '\te.S("AdditionalFields", a.String())\n'),
    ('json: a long member grows with its escapes', 'jsonenc.go', 'len(a.b)-at > room+64;', 'len(a.b)-at > room+64 && false;'),
    ('heartbeat: the hits of hundreds of rules', 'filter.go', 'if len(list) > maxRuleCounts {', 'if false {'),
    ('files: a process hides a stolen key below /proc', 'files.go', 'ino.Magic == procMagic && strings', 'ino.Magic != 0 && strings'),
    ('policy: a command line says which context was refused', 'policy.go', 'x := lastPair(m.raw, n); x != ""', 'x := lastPair(m.raw, n); x == "none"'),
    ('policy: the name of a table says who made it', 'policy.go', 'table, m.head = t, auditPairs(m.raw[i:])', 'table = t'),
    ('redact: \\\\mysql is not mysql', 'redact.go', 'strings.IndexByte("/;|&(`{=\\\\", s[n-1])', 'strings.IndexByte("/;|&(`{=", s[n-1])'),
    ('redact: a program in a variable is not seen', 'redact.go', "if len(s) > 2 && s[0] == '$' && s[1] != '(' {", "if len(s) > 2 && s[0] == '$' && s[1] == '!' {"),
    ('redact: a password with a digit passes for a flag', 'redact.go', "(c < 'a' || c > 'z') && (i == 0 || c != '-')", "(c < 'a' || c > 'z') && (i == 0 || (c < '0' || c > '9') && c != '-')"),
    ('output: a small disk is full before anybody looks', 'output.go', 's.full == nil && s.since+n > s.slack/2', 'false && s.since+n > s.slack/2'),
    # file operations through io_uring, and the watchdog of others
    ("io_uring: the mark is left off", "sensor.go", "if r.Flags&YE_FL_URING != 0 {", "if false {"),
    ("io_uring: what was lost is not reported", "health.go", "if d := st[YE_ST_URING] - s.prev[YE_ST_URING]; d > 0 {", "if d := st[YE_ST_URING] - s.prev[YE_ST_URING]; d < 0 {"),
    ("io_uring: skipped programs are missing in the heartbeat", "health.go", 'a.I("IoUringMissesAtMost", int64(s.prev[YE_ST_URINGMISS]))', 'a.I("IoUringMissesAtMost", 0)'),
    ("io_uring: an audit rule about sockets is called covered", "auditrules.go", "if uringFiles[c] {", "if true {"),
    ("alive: a sensor that hangs counts as working", "notify.go", "case ago > aliveFor:", "case ago > 100*aliveFor:"),
    ("alive: a time from before a restart of the host counts", "notify.go", "case ago < 0:", "case ago < -1<<62:"),
    ("alive: a symbolic link is followed", "notify.go", "syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o644)", "syscall.O_NONBLOCK, 0o644)"),
    ("alive: every time is written behind the one before", "notify.go", 'boottimeNow())), 0)', 'boottimeNow())), 21)'),
]


# run executes the daemon's unit tests in directory d and returns the exit code and the
# output. -count=1 keeps the go command from answering out of its test cache.
def run(d):
    # A planted bug may make a test wait for ever (a logger that blocks): that counts as caught.
    r = subprocess.run(["go", "test", "-count=1", "-failfast", "-timeout=120s", "."], cwd=d, env=ENV, capture_output=True, text=True, check=False)
    return r.returncode, (r.stdout + r.stderr)


# plant tries one case in its own copy of the daemon and puts the file back. It returns whether the
# case is fine, and the line to print.
def plant(d, case):
    what, fname, find, repl = case
    f = d / fname
    orig = f.read_text()
    if orig.count(find) != 1:
        return False, f"FAIL  {what}: the mutation no longer applies to {fname} (found {orig.count(find)} times)"
    f.write_text(orig.replace(find, repl))
    rc, out = run(d)
    f.write_text(orig)
    # The first line of the output that says what went wrong: a failed test, a panic, or a
    # message of the compiler (which begins with ./ and the file).
    why = next((line.strip() for line in out.splitlines() if line.strip().startswith(("--- FAIL", "panic:", "./"))), "")
    if "[build failed]" in out or why.startswith("./"):
        # a planted bug that does not compile proves nothing about the tests
        return False, f"FAIL  {what}: the mutation does not compile ({why[:70]})"
    return rc != 0, ("PASS" if rc else "FAIL") + f"  {what}: " + (f"caught ({why[:70]})" if rc else "SURVIVED")


# main first checks that the unmodified code passes, in every copy at the same time: without that
# nothing after it means anything, and a test that fails under the load of the others would count a
# bug as caught that nobody caught. Then every case: plant, test, restore. The exit code is 1 if a
# bug survived, did not apply or did not compile.
def main():
    args = sys.argv[1:]
    jobs = int(args.pop(0).split("=", 1)[1]) if args and args[0].startswith("--jobs=") else max(1, (os.cpu_count() or 1) - 1)
    words = [w.lower() for w in args]   # run only the cases whose description has one of these words
    cases = [m for m in MUTATIONS if not words or any(w in m[0].lower() for w in words)]
    jobs = max(1, min(jobs, len(cases)))
    with tempfile.TemporaryDirectory() as t, concurrent.futures.ThreadPoolExecutor(jobs) as pool:
        free = queue.Queue()
        # Each copy with the files around it that the tests read.
        copies = [pathlib.Path(t) / str(n) / "sensor" / "daemon" for n in range(jobs)]
        for d in copies:
            shutil.copytree(DAEMON, d)
            for name in ("yelloweyed.json", "yelloweyed-example.json"):
                shutil.copy(DAEMON.parent / name, d.parent / name)
            shutil.copy(DAEMON.parent.parent / "README.md", d.parent.parent / "README.md")
            free.put(d)
        for _ in range(2):
            for rc, out in pool.map(run, copies):
                if rc:
                    print("FAIL  baseline: the unmodified tests do not pass\n" + out[-800:])
                    return 1
        print(f"PASS  baseline: the unmodified code passes, twice in each of {jobs} copies at a time", flush=True)

        def one(case):
            d = free.get()
            try:
                return plant(d, case)
            finally:
                free.put(d)
        good = 0
        for ok, line in pool.map(one, cases):
            print(line, flush=True)
            good += ok
        print(f"\n{good} of {len(cases)} planted bugs caught")
        return 0 if good == len(cases) else 1


if __name__ == "__main__":
    sys.exit(main())
