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
    ("filter: what a rule drops is not counted", "filter.go", "\t\t\tr.hits++\n", ""),
    ("filter: a rule by path hides a process in its own user namespace", "filter.go", "\tif r.bypath && e.ns {\n\t\treturn false\n\t}\n", ""),
    ("filter: a column that is not there matches a star", "filter.go", "\tv, ok := columnText(e, c.column)\n\tif !ok {\n\t\treturn false\n\t}\n", "\tv, _ := columnText(e, c.column)\n"),
    ("filter: a network with host bits is taken as it is", "filter.go", "if !ip.Equal(n.IP) {", "if false && !ip.Equal(n.IP) {"),
    ("filter: an unknown member of AdditionalFields is taken", "filter.go", "if dotted && !knownMember[member] {", "if false {"),
    ("repeats: the same event type is enough to be a repeat", "filter.go", "\t\t\tb = append(b, f.s...)\n", ""),
    ("repeats: a read from another session counts as the same", "filter.go", '!(f.k == "LoginSessionId" && action == "SensitiveFileRead")', "true"),
    ("repeats: with a full table events are lost instead of written", "filter.go", "\t\treturn false, nil // full:", "\t\treturn true, nil // full:"),
    ("repeats: the window never ends", "filter.go", "x != nil && t.Before(x.until)", "x != nil"),
    ("repeats: what was counted is not written", "filter.go", "if q[i].n > 0 {", "if q[i].n > 1<<40 {"),
    # the shape of the output
    ("shape: a column that is needed to see losses can be dropped", "shape.go", 'var mustHave = []string{"TimeGenerated", "ActionType", "DeviceName", "SensorBootId", "ReportId"}', 'var mustHave = []string{"TimeGenerated", "ActionType"}'),
    ("shape: AdditionalFields as an object is written as text", "shape.go", 'if sh.objects && f.k == "AdditionalFields" {', "if false {"),
    ("shape: added fields are left out", "shape.go", "\t\tput(sh.add[i].k, &sh.add[i])\n", "\t\t_ = i\n"),
    # logons
    ("logon: a login id a process gave itself is a logon", "logon.go", '\t\tif w.self {\n\t\t\taction = "LoginUidSet"\n\t\t}\n', ""),
    ("logon: a session is reported twice, by PAM and by its number", "logon.go", "\t\t\tdelete(l.waiting, ses)\n\t\t\tl.remember(ses)\n", ""),
    ("logon: a refusal by PAM is reported by sshd again", "logon.go", "\tif t, ok := l.pamSaid[pid]; ok && m.t.Sub(t) < failGrace {\n\t\treturn\n\t}\n", ""),
    ("logon: any program can vouch for a session", "logon.go", 'logonType(q.FileName, "") != "Other" && systemProgram(q.FolderPath)', 'logonType(q.FileName, "") != "Other"'),
    ("logon: the program a message names is not compared with the sender", "logon.go", "samePlace(exe) != samePlace(p.FolderPath)", "false"),
    ("logon: connections beyond the table are not counted", "logon.go", "\t\t\tl.noRoom++\n", ""),
    ("logon: a command sudo refused is not reported", "logon.go", '\t\t\ts.logonEvent("LogonFailed", m, p, uid, ses, "command_not_allowed")\n', ""),
    # rare system calls, DNS, containers
    ("mount: high bits of the flags hide a mount", "ops.go", "fl := uint64(uint32(arg[3]))", "fl := arg[3]"),
    ("mount: the password in a mount source is written", "ops.go", 'a.S("MountSource", s.red.apply(src))', 'a.S("MountSource", src)'),
    ("DNS: a name keeps its capitals", "ops.go", "\tname = strings.ToLower(sb.String())\n", "\tname = sb.String()\n"),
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
    ("files: one file per day instead of per hour", "output.go", "if h := t.Unix() / 3600; h != s.hourNum || s.f == nil {", "if h := t.Unix() / 86400; h != s.hourNum || s.f == nil {"),
    ("cleanup: the file being written can be removed", "output.go", 'stamp >= cut || stamp == s.hour {', 'stamp >= cut {'),
    ("cleanup: names that are not ten digits are removed", "output.go", 'if strings.Trim(stamp, "0123456789") != "" || stamp >= cut', 'if stamp >= cut'),
    ("cleanup: younger files are removed", "output.go", 'stamp >= cut || stamp == s.hour {', 'stamp < cut || stamp == s.hour {'),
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
    ("command lines not redacted", "sensor.go", "p.CmdLine = s.red.apply(line)\n\t} else if", "p.CmdLine = line\n\t} else if"),
    ("chroot root not applied to absolute names", "sensor.go", "\t\t\tfull = path.Clean(root.Full + full)\n", "\t\t\tfull = path.Clean(full)\n"),
    ("IPv4 addresses read from the wrong bytes", "sensor.go", "\t\treturn net.IP(b[:4]).String()\n", "\t\treturn net.IP(b[12:16]).String()\n"),
    ("a symlink target resolved as if it were a path", "sensor.go", "\t\ta.S(\"SymlinkTarget\", target)", "\t\ta.S(\"SymlinkTarget\", path.Clean(\"/\" + target))"),
    ("an O_TMPFILE create not marked", "sensor.go", "\t\tif r.Flags&YE_FL_UNNAMED != 0 {", "\t\tif false {"),
    ("a result from a filtered process not marked", "sensor.go", "\tif r.Flags&YE_FL_FILTERED != 0 {\n\t\t// The process runs", "\tif false {\n\t\t// The process runs"),
    ("process cache grows without bound", "proc.go", "\tif c.max > 0 && len(c.byKey) >= c.max {\n\t\tc.evict(p)\n\t}\n", ""),
    ("unaccounted records not reported", "health.go", "\tif unacct > s.prevUnacct {", "\tif false {"),
    ("an unavailable counter reported as a huge loss", "health.go", "\tif misses == ^uint64(0) {\n\t\ts.missUnknown = true\n\t} else if misses > s.prevMiss {", "\tif misses > s.prevMiss {"),
    ("the needle pre-filter skips a rule it should run", "redact.go", "\tif len(needles) == 0 {\n\t\treturn true\n\t}\n", "\tif len(needles) == 0 {\n\t\treturn false\n\t}\n"),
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
    ("audit: what waits for a name is forgotten when the sensor stops", "logon.go", "over := all || now.Sub(w.t) >= nameGrace", "over := now.Sub(w.t) >= nameGrace"),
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
    ("pidns: a placeholder is named from /proc whatever the namespace", "proc.go", 'if b, ok := c.proc.read(pid, "/comm"); ok {', 'if b, ok := (procView{root: "/proc"}).read(pid, "/comm"); ok {'),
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
