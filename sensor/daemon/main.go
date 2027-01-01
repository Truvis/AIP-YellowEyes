// yelloweyed: the unprivileged half of the reference sensor.
//
// It starts ye-kern (which loads the kernel programs and then drops its privileges), reads
// the records ye-kern copies out of the ring buffer, attributes them through the process
// cache and writes Defender-profile events as JSON Lines and, optionally, syslog.
//
//	yelloweyed --out-dir /var/log/yelloweye --group yelloweye-logreaders
//	yelloweyed --modules process,network --syslog unixgram:/dev/log --out-dir ""
//	yelloweyed --frames capture.bin --stdout        (replay recorded frames; needs nothing)
//
// Standard library only: nothing is fetched at build time.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"runtime"
	rtdebug "runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// How to read this file
//
// main() is the whole life of the daemon, in this order:
//   1. the options, and the modes that do something else and exit (--version, --doctor,
//      --selftest-redact);
//   2. the Sensor value: host identity, process cache, redaction, and where process ids can
//      be looked up;
//   3. the outputs (files, syslog, stdout), of which at least one is required;
//   4. the source of frames: a recording (--frames), or ye-kern started as a child. Once the
//      child is started this process gives up every privilege it has;
//   5. the loop: one frame at a time until the pipe ends;
//   6. the end: ye-kern's exit code is taken over, a last heartbeat is written, the outputs are
//      flushed and closed.
// The functions in front of main() are the checks it makes before it trusts something: the
// ye-kern binary it is about to run (checkKern and its two helpers) and the output directory.
//
// Exit codes: 0 after a normal stop; 1 for a failure that may go away, which systemd answers by
// starting the sensor again; 64 for a mistake in the arguments; and ye-kern's own codes 10 to
// 13 passed on. The unit does not retry the last five (RestartPreventExitStatus).

// fatal ends the daemon for a reason that is not a mistake in its arguments: exit code 1. The
// log gets two seconds to put the line out.
func fatal(format string, a ...any) {
	lg.Errorf(format+resourceHint(a...), a...)
	lg.close(2 * time.Second)
	os.Exit(1)
}

// exitUsage is the exit code for a mistake in the arguments, which trying again cannot mend:
// EX_USAGE of sysexits.h, and systemd shows it as status=64/USAGE. The unit lists it under
// RestartPreventExitStatus; exit code 1, by contrast, means: try again. It was 2 until kit v6.
// But 2 is also what a Go program exits with when it panics or when it is aborted with SIGABRT,
// as systemd's watchdog does, and the unit must start the sensor again then: with 2 on its
// list of codes not to retry, a crashed sensor stayed down.
const exitUsage = 64

// usage ends the daemon for a mistake in its own arguments, with exitUsage.
func usage(format string, a ...any) {
	lg.Errorf(format, a...)
	lg.close(2 * time.Second)
	os.Exit(exitUsage)
}

// resourceHint adds what to do when one of the errors says the process or the host ran out
// of file descriptors. The bare "too many open files" names neither the limit nor the need.
func resourceHint(a ...any) string {
	for _, v := range a {
		if err, ok := v.(error); ok && (errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE)) {
			return " (out of file descriptors: raise the limit with ulimit -n, or LimitNOFILE= in the unit; the sensor needs about 32)"
		}
	}
	return ""
}

// checkKern refuses to start a ye-kern that someone else could have replaced: it is the one
// program here that runs with capabilities. kit reports that it was accepted for being this
// yelloweyed's neighbour and of its owner (see kernOwnerOK), and owner is who that is.
func checkKern(path string) (kit bool, owner uint32, err error) {
	st, err := os.Stat(path)
	if err != nil {
		return false, 0, fmt.Errorf("ye-kern: %w", err)
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || !st.Mode().IsRegular() {
		return false, 0, fmt.Errorf("%s is not a regular file", path)
	}
	if st.Mode().Perm()&0o022 != 0 {
		return false, sys.Uid, fmt.Errorf("%s is writable by group or others (mode %04o); refusing to run it", path, st.Mode().Perm())
	}
	self, beside := besideSelf(path)
	ok, kit = kernOwnerOK(sys.Uid, uint32(os.Geteuid()), self, beside)
	if !ok {
		return false, sys.Uid, fmt.Errorf("%s is owned by uid %d; it must belong to root, to the user running the sensor, or to the owner of the yelloweyed next to it", path, sys.Uid)
	}
	return kit, sys.Uid, nil
}

// kernOwnerOK is the rule for who may own ye-kern. uid owns it and euid runs this process;
// self owns the yelloweyed that is running, and beside says ye-kern lies next to that file.
//
// Root and the user running the sensor, as ever. The third case is a kit that a user unpacked
// and starts with sudo, where both files are that user's: whoever owns the program that is
// running already decides what this process does, so a ye-kern of the same owner in the same
// directory is nobody new to trust. Installed, both files are root's and the case never
// arises. kit reports that it was this third case.
func kernOwnerOK(uid, euid, self uint32, beside bool) (ok, kit bool) {
	if uid == 0 || uid == euid {
		return true, false
	}
	if beside && uid == self {
		return true, true
	}
	return false, false
}

// besideSelf says who owns the program file this process is running and whether path is a
// file, not a link, in that file's directory. When it cannot tell, the answer is no.
func besideSelf(path string) (owner uint32, beside bool) {
	running, err := os.Stat("/proc/self/exe") // the file itself, whatever its name is by now
	if err != nil {
		return 0, false
	}
	sys, ok := running.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	name, err := os.Executable()
	if err != nil {
		return 0, false
	}
	if named, err := os.Stat(name); err != nil || !os.SameFile(named, running) {
		return 0, false // the name no longer leads to the file that is running
	}
	if link, err := os.Lstat(path); err != nil || !link.Mode().IsRegular() {
		return 0, false
	}
	mine, err1 := os.Stat(filepath.Dir(name))
	its, err2 := os.Stat(filepath.Dir(path))
	if err1 != nil || err2 != nil || !os.SameFile(mine, its) {
		return 0, false
	}
	return sys.Uid, true
}

// dirHint says what to do about the usual reasons an output directory cannot be used.
func dirHint(err error) string {
	switch {
	case errors.Is(err, syscall.ENOENT):
		return " (the parent directory does not exist: create it, or choose another --out-dir)"
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		return " (this user may not create or open it: create it for the sensor's account, as install.sh does, or choose another --out-dir)"
	case errors.Is(err, syscall.EROFS):
		return " (the filesystem is read-only)"
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		return " (no space left)"
	}
	return ""
}

// groupID turns a group name or number into a number. Names come from /etc/group only, for the
// reason user names come from /etc/passwd only (host.go): no lookup may leave the host.
func groupID(name string) (int, error) {
	if id, err := strconv.Atoi(name); err == nil {
		return id, nil
	}
	f, err := os.Open("/etc/group")
	if err != nil {
		return -1, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Split(sc.Text(), ":")
		if len(p) >= 3 && p[0] == name {
			return strconv.Atoi(p[2])
		}
	}
	return -1, fmt.Errorf("group %q not found in /etc/group", name)
}

// checkNumbers checks the options that go to ye-kern, with the limits it has for them.
func checkNumbers(modules string, ringMB, wake, rate, burst, seen, reserve, cacheMax, keepHours, maxMB, minFreeMB int, beat time.Duration) error {
	for _, m := range strings.Split(modules, ",") {
		if m = strings.TrimSpace(m); m != "" {
			if err := checkModule(m); err != nil {
				return fmt.Errorf("--modules: %v", err)
			}
		}
	}
	if ringMB < 1 || ringMB > 1024 || ringMB&(ringMB-1) != 0 {
		return fmt.Errorf("--ring-mb must be a power of two between 1 and 1024")
	}
	for _, x := range []struct {
		name   string
		v, max int
	}{{"wake-bytes", wake, 1 << 30}, {"rate", rate, 10000000}, {"burst", burst, 100000000}, {"seen", seen, 86400}, {"reserve-pct", reserve, 90}, {"cache-max", cacheMax, 1 << 26}, {"keep-hours", keepHours, 10 * 366 * 24},
		{"max-mb", maxMB, 1 << 30}, {"min-free-mb", minFreeMB, 1 << 30}} {
		if x.v < 0 || x.v > x.max {
			return fmt.Errorf("--%s must be between 0 and %d", x.name, x.max)
		}
	}
	if maxMB > 0 && maxMB < 16 {
		return fmt.Errorf("--max-mb must be 0 (no limit) or at least 16")
	}
	if beat < time.Second || beat > 24*time.Hour {
		return fmt.Errorf("--heartbeat must be between 1s and 24h")
	}
	return nil
}

// The account the unit runs the sensor as.
const serviceAccount = "yelloweye"

// serviceCannotRead is for --check-config, which is mostly run by root: root can read a file that
// the sensor then cannot. It says so, or nothing when the account does not exist here.
func serviceCannotRead(path, account string) []string {
	u, err := user.Lookup(account)
	st, err2 := os.Stat(path)
	if err != nil || err2 != nil {
		return nil
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	mode, can := st.Mode().Perm(), false
	gids, _ := u.GroupIds()
	member := slices.Contains(append(gids, u.Gid), strconv.Itoa(int(sys.Gid)))
	switch {
	case u.Uid == strconv.Itoa(int(sys.Uid)):
		can = mode&0o400 != 0
	case member:
		can = mode&0o040 != 0
	default:
		can = mode&0o004 != 0
	}
	if can {
		return nil
	}
	return []string{fmt.Sprintf("the account %s, which the service runs as, cannot read %s: it would start with the built-in settings (chgrp yelloweye-logreaders, chmod 0640)", account, path)}
}

func main() {
	self, _ := os.Executable()
	// The options. The text behind each one is its documentation, and --help prints them all.
	// Modules, ring size, wake-up threshold, rate, burst and reserve are passed to ye-kern on
	// every start, so ye-kern's own defaults matter only when it is run by hand.
	var (
		kern      = flag.String("kern", filepath.Join(filepath.Dir(self), "ye-kern"), "path to ye-kern")
		config    = flag.String("config", "", "configuration file: event types, filters, watched files, output format (sensor/yelloweyed.json is a commented example)")
		checkConf = flag.Bool("check-config", false, "read the configuration file, say what it amounts to and exit (64 when there is a mistake in it)")
		fromRules = flag.Bool("from-audit", false, "read auditd's rules from the files and directories given (- for the output of auditctl -l), print the configuration that stands for them, and exit")
		modules   = flag.String("modules", strings.Join(moduleOrder, ","), "modules to load")
		outDir    = flag.String("out-dir", "/var/log/yelloweye", `directory for events-YYYYMMDDHH.json ("" disables file output)`)
		group     = flag.String("group", "", "group that may read the files (root runs only; under systemd use Group=)")
		syslogTo  = flag.String("syslog", "", "also send events to syslog: unixgram:/dev/log, udp:host:514 or tcp:host:514")
		syslogFmt = flag.String("syslog-format", "bsd", "header of a syslog message sent to a udp: or tcp: target: bsd (RFC 3164, read correctly by rsyslog and syslog-ng as installed) or rfc5424 (syslog-ng needs flags(syslog-protocol) on its source for it)")
		syslogMax = flag.Int("syslog-max", 8000, "largest syslog message in bytes")
		syslogQ   = flag.Int("syslog-queue", 4096, "syslog messages that may wait for a slow receiver before new ones are dropped and counted (16 to 65536; memory used is at most this times --syslog-max)")
		toStdout  = flag.Bool("stdout", false, "also write events to stdout")
		ringMB    = flag.Int("ring-mb", 8, "kernel ring buffer size in MiB (power of two)")
		wake      = flag.Int("wake-bytes", 65536, "wake the reader once this much is waiting (0: let the kernel decide per record)")
		rate      = flag.Int("rate", 500, "events per second allowed per process, for each of these by itself: files, TCP, UDP, DNS, rare system calls, all others that can come in floods (0: unlimited). Process starts and ends, module loads and BPF programs have no limit")
		burst     = flag.Int("burst", 2000, "burst allowed on top of --rate")
		seen      = flag.Int("seen", 60, "seconds in which the same process opening the same file, or sending to the same UDP peer, is reported once (0: every time)")
		fallback  = flag.Bool("fallback", false, "on a kernel that cannot run the BPF programs, report process events and logons through the proc connector and the audit messages instead of not starting (needs CAP_NET_ADMIN and CAP_SYS_PTRACE; yelloweyed-fallback.conf gives them)")
		beat      = flag.Duration("heartbeat", time.Minute, "SensorHeartbeat interval")
		redact    = flag.Bool("redact", true, "remove secrets from command lines")
		hash      = flag.Bool("hash", false, "compute SHA256 of executed files the daemon can read (on by itself with the profile verbose or detail full; --hash=false switches it off)")
		maxMB     = flag.Int("max-mb", 4096, "the most the sensor's files may take on disk together, in MB: beyond it the oldest go first (0: no limit)")
		minFreeMB = flag.Int("min-free-mb", 256, "what the sensor's files leave free on their file system, in MB, but not more than a twentieth of a small one (0: nothing)")
		keepHours = flag.Int("keep-hours", 0, "delete the sensor's own files after this many hours (0: never; AMA needs at least 48)")
		frames    = flag.String("frames", "", `read frames from this file ("-" for stdin) instead of starting ye-kern`)
		record    = flag.String("record", "", "also save the raw frames to this file")
		noSnap    = flag.Bool("no-snapshot", false, "skip the startup snapshot of existing processes")
		verify    = flag.Bool("verify-entry", false, "also hook syscall entry, so a result faked with seccomp is reported instead of logged (adds a second program to every syscall)")
		reserve   = flag.Int("reserve-pct", 25, "share of the ring buffer file events may not use (keeps room for process, network and kernel events; 0: none)")
		cacheMax  = flag.Int("cache-max", 131072, "most processes to keep context for (0: no limit)")
		kernArgs  = flag.String("kern-args", "", "extra arguments for ye-kern (testing)")
		procfs    = flag.String("procfs", "", "where the host's /proc is mounted, for a sensor in a container that does not share the host's PID namespace (default: /proc when it does, no lookups when it does not)")
		strict    = flag.Bool("strict", false, "do not start unless every program asked for and the startup snapshot can run (default: start with what the kernel can run and report the rest as missing in every heartbeat)")
		logLevel  = flag.String("log-level", "info", "what to write to stderr: error, warn, info or debug (SIGUSR2 switches between info and debug while running)")
		debug     = flag.Bool("debug", false, "the same as --log-level debug, and ye-kern reports what libbpf says")
		doctor    = flag.Bool("doctor", false, "check whether the sensor can run on this host, say what is in the way and how to fix it, then exit")
		noLive    = flag.Bool("no-live", false, "with --doctor: skip the live test (one marked event per module, through a sensor started for a few seconds or through the one already running)")
		aliveAt   = flag.String("alive-file", "", "note the time in this file once a second while both halves of the sensor work: for a watchdog other than systemd's (give it a file in memory, such as one on tmpfs)")
		isAlive   = flag.String("is-alive", "", "say whether the sensor that was started with --alive-file and this file works, and exit (0: it does; 1: it does not)")
		jsonOut   = flag.Bool("json", false, "with --doctor: print the findings as JSON")
		version   = flag.Bool("version", false, "print the version")
		redactST  = flag.Bool("selftest-redact", false, "run the redaction corpus and exit")
	)
	flag.CommandLine.Init(os.Args[0], flag.ContinueOnError) // not ExitOnError: that exits with 2 (see exitUsage)
	if err := flag.CommandLine.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(exitUsage) // the flag package has said what is wrong
	}
	if *isAlive != "" {
		if err := alive(*isAlive); err != nil {
			fatal("%v", err)
		}
		return
	}
	if *fromRules {
		if flag.NArg() == 0 {
			usage("--from-audit needs the files or directories the rules are in (/etc/audit/rules.d), or - and the output of auditctl -l")
		}
		if err := fromAudit(flag.Args(), os.Stdin, os.Stdout, os.Stderr); err != nil {
			fatal("--from-audit: %v", err)
		}
		return
	}
	// The configuration file. An option on the command line wins over the same option in the file.
	// A file that is not there, or that this account may not read, does not stop a start: whoever
	// removes it must not blind the sensor that way. The built-in settings apply, and every heartbeat
	// says "missing" or "unreadable" (Config). A file with a mistake does stop it: half of what was
	// meant is worse than a clear refusal.
	st, err := loadSettings(*config)
	configGone := ""
	switch {
	case *checkConf:
	case errors.Is(err, os.ErrNotExist):
		configGone = "missing"
	case errors.Is(err, os.ErrPermission):
		configGone = "unreadable"
	}
	if configGone != "" {
		if st, err = loadSettings(""); err == nil {
			st.source = configGone
		}
	}
	if err != nil {
		usage("configuration: %v", err)
	}
	given := map[string]bool{}
	flag.Visit(func(f *flag.Flag) { given[f.Name] = true })
	for k, v := range st.options {
		if !given[k] {
			if err := flag.Set(k, v); err != nil {
				usage("configuration: options: %s: %v", k, err)
			}
		}
	}
	if st.modules != "" && !given["modules"] {
		*modules = st.modules
	}
	if _, inFile := st.options["hash"]; !inFile && !given["hash"] {
		*hash = st.raw
	}
	if *checkConf {
		if *config == "" {
			fmt.Println("no --config given: these are the built-in settings")
		}
		// What a start would trip over behind the file: the options it sets.
		err := checkNumbers(*modules, *ringMB, *wake, *rate, *burst, *seen, *reserve, *cacheMax, *keepHours, *maxMB, *minFreeMB, *beat)
		if err == nil {
			_, err = parseLevel(*logLevel)
		}
		if err == nil && *syslogTo != "" {
			var sl *syslogSink
			if sl, err = newSyslogSink(*syslogTo, *syslogMax, "", *syslogQ); err == nil {
				err = sl.setFormat(*syslogFmt)
			}
		}
		if err == nil && *group != "" {
			_, err = groupID(*group)
		}
		if err == nil && *outDir == "" && *syslogTo == "" && !*toStdout {
			err = errors.New("no output is left: give out-dir, syslog or stdout")
		}
		if err != nil {
			usage("configuration: options: %v", err)
		}
		if *config != "" {
			st.warn = append(st.warn, serviceCannotRead(*config, serviceAccount)...)
		}
		st.describe(os.Stdout, *modules)
		return
	}
	dumpErr := noDump() // before the first record is read; reported once the log level is known
	// A reader of stdout or stderr that goes away (a closed terminal, a log collector that
	// died) must not end the sensor. A Go program that has not asked for SIGPIPE exits on a
	// write to a broken pipe on descriptor 1 or 2 (package os/signal, "SIGPIPE"), whatever
	// the parent set, so the signal is asked for and never read: the write then fails with
	// EPIPE and is handled where it happens.
	signal.Notify(make(chan os.Signal, 1), syscall.SIGPIPE)
	if *version {
		fmt.Println("yelloweyed", sensorVersion, "abi", YE_ABI_VERSION)
		return
	}
	// Checked here as well as in ye-kern, so that a typing error is a usage error of this program
	// (64) and not a child that fails and is started again.
	if err := checkNumbers(*modules, *ringMB, *wake, *rate, *burst, *seen, *reserve, *cacheMax, *keepHours, *maxMB, *minFreeMB, *beat); err != nil {
		usage("%v", err)
	}
	// The log level is known from here on. What was noticed before that (dumpErr) is said now.
	level, err := parseLevel(*logLevel)
	if err != nil {
		usage("%v", err)
	}
	if *debug {
		level = lvDebug
	}
	lg.level.Store(level)
	if dumpErr != nil {
		lg.Warnf("this process could not be made non-dumpable (%v): if it crashed, a core file of it would contain command lines of other processes", dumpErr)
	}
	if configGone != "" && !*doctor {
		lg.Warnf("the configuration file %s is %s: starting with the built-in settings", *config, configGone)
	}
	for _, w := range st.warn {
		lg.Warnf("configuration: %s", w)
	}
	// --doctor is a program of its own (doctor.go). It is given the options a start would use, so
	// that it checks what a start would do.
	if *doctor {
		code := runDoctor(doctorOpts{kern: *kern, outDir: *outDir, modules: *modules, syslog: *syslogTo, live: !*noLive, json: *jsonOut, self: self,
			kernArgs: strings.Fields(*kernArgs), procfs: *procfs, config: *config, fallback: *fallback, sw: st.sw})
		lg.close(2 * time.Second)
		os.Exit(code)
	}
	// The rules are read even with --redact=false, so a broken rule file shows at every start.
	red, err := newRedactor(*redact)
	if err != nil {
		fatal("%v", err)
	}
	// --selftest-redact: run the embedded corpus through the scanner and exit, with 1 if
	// a case fails. The rules are switched on for it, whatever --redact says.
	if *redactST {
		red.on = true
		pos, neg, bad, msgs := red.selftest()
		for _, m := range msgs {
			fmt.Println("FAIL", m)
		}
		fmt.Printf("redaction: %d positive, %d negative, %d failure(s)\n", pos, neg, bad)
		if bad > 0 {
			os.Exit(1)
		}
		return
	}

	// The state of the sensor. asked and modules begin the same; onHello() corrects modules to
	// what ye-kern could load.
	// Garbage: the process cache is long-lived and an event leaves next to nothing behind, so the collector
	// may wait for more of it than it does by itself, up to a total that stays below the unit's MemoryHigh.
	rtdebug.SetGCPercent(400)
	rtdebug.SetMemoryLimit(300 << 20)
	start := time.Now()
	s := &Sensor{host: loadHost(start), cache: newCache(*cacheMax), red: red, hasher: newHasher(*hash), started: start,
		asked: normModules(*modules), modules: normModules(*modules), beatEvery: *beat, lastSweep: start, lastBeat: start,
		sw: st.sw, filt: st.filt, reps: newRepeats(st.reps), watch: st.watch, raw: st.raw, live: *frames == "", config: st.source, logon: newLogons(moduleSet(*modules)["logon"])}
	lg.Debugf("starting %s: modules %s, files %q, syslog %q, heartbeat %v, rate %d/s burst %d, ring %d MiB, uid %d, host %s",
		sensorVersion, s.asked, *outDir, *syslogTo, *beat, *rate, *burst, *ringMB, os.Geteuid(), s.host.Name)
	// Process ids in events are the kernel's. Where can they be looked up? Four cases: a
	// recording (nowhere: its ids are from another time); --procfs (that mount, and this
	// process's id as that mount numbers it); the host's PID namespace (/proc, and our own id);
	// anything else (nowhere, with a warning). kpid is this daemon's id as the kernel numbers it.
	// The self-check needs it to recognize its own events, and its first event confirms or
	// corrects it (learnPid in health.go).
	s.pidNs = pidNamespace("/proc/self/ns/pid")
	switch {
	case *frames != "":
		// a recording: its process ids are from another time, if not another machine
	case *procfs != "":
		n, err := selfIn(*procfs)
		if err != nil {
			usage("--procfs %s: %v (it must be the host's /proc, mounted in this container)", *procfs, err)
		}
		s.cache.proc, s.kpid, s.kpidFrom = procView{root: strings.TrimRight(*procfs, "/")}, n, "procfs"
	case s.pidNs == "host":
		s.cache.proc, s.kpid, s.kpidFrom = procView{root: "/proc"}, uint32(os.Getpid()), "here"
	default:
		lg.Warnf("this sensor is not in the host's PID namespace, as in a container started without it. Events carry the kernel's process ids all the same. " +
			"But the kernel shows a sensor only the processes of its own namespace at start, and /proc here numbers other processes, so nothing is looked up in it: " +
			"a program of the host that was already running has no name and no history until it starts another. " +
			"Start the sensor in the host's PID namespace (docker --pid=host, Kubernetes hostPID: true); if that cannot be, mount the host's /proc and pass --procfs, which gives such programs their name")
	}
	// The offset between kernel time and wall time, and the account names, before the first
	// event needs them.
	s.clock.sync()
	s.users.load()

	// The outputs. Each one is a Sink (output.go). A directory that cannot be prepared or opened
	// ends the start, with a hint. A syslog receiver that does not answer does not.
	if *outDir != "" {
		gid := -1
		if *group != "" {
			if gid, err = groupID(*group); err != nil {
				fatal("%v", err)
			}
		}
		if err := prepareDir(*outDir, gid); err != nil {
			fatal("output directory: %v%s", err, dirHint(err))
		}
		fs, err := newFileSink(*outDir, time.Duration(*keepHours)*time.Hour)
		if err != nil {
			fatal("output directory: %v%s", err, dirHint(err))
		}
		fs.shape = st.shapeFor("files")
		fs.max, fs.minFree = int64(*maxMB)<<20, int64(*minFreeMB)<<20
		s.sinks = append(s.sinks, fs)
	}
	if *syslogTo != "" {
		sl, err := newSyslogSink(*syslogTo, *syslogMax, s.host.Name, *syslogQ)
		if err == nil {
			err = sl.setFormat(*syslogFmt)
		}
		if err != nil {
			usage("syslog: %v", err)
		}
		// A receiver that is not there yet must not keep the sensor from starting: say so and
		// keep trying. Only a target that cannot be parsed is fatal.
		if c, err := net.DialTimeout(sl.network, sl.addr, time.Second); err != nil {
			lg.Warnf("syslog target not reachable now (%v): starting anyway, messages are counted as lost until it answers", err)
		} else {
			c.Close()
		}
		sl.shape = st.shapeFor("syslog")
		sl.start()
		s.sinks = append(s.sinks, sl)
	}
	if *toStdout {
		s.sinks = append(s.sinks, &stdoutSink{w: bufio.NewWriterSize(os.Stdout, 256<<10), shape: st.shapeFor("stdout")})
	}
	if len(s.sinks) == 0 {
		usage("no output: give --out-dir, --syslog or --stdout")
	}

	// Where frames come from: standard input or a file (a recording made with --record, replayed
	// without any privilege), or ye-kern as a child process.
	var src io.Reader
	var child *exec.Cmd
	var relayDone chan struct{}
	switch {
	case *frames == "-":
		src = os.Stdin
	case *frames != "":
		f, err := os.Open(*frames)
		if err != nil {
			fatal("%v", err)
		}
		defer f.Close()
		src = f
	default:
		args := []string{"--modules", *modules, "--ring-mb", strconv.Itoa(*ringMB), "--wake-bytes", strconv.Itoa(*wake),
			"--rate", strconv.Itoa(*rate), "--burst", strconv.Itoa(*burst), "--reserve-pct", strconv.Itoa(*reserve), "--seen", strconv.Itoa(*seen)}
		// What is switched off is switched off in the kernel, and the watch list goes there too.
		kinds, skip := st.sw.kernMasks()
		args = append(args, "--kinds", strconv.FormatUint(kinds, 10), "--skip-classes", strconv.FormatUint(skip, 10))
		args = append(args, st.watch.args(st.sw.watchBits())...)
		if st.sw.on["SystemCall"] {
			args = append(args, st.calls.args()...)
		}
		if *fallback {
			args = append(args, "--fallback")
		}
		if *noSnap {
			args = append(args, "--no-snapshot")
		}
		if *verify {
			args = append(args, "--verify-entry")
		}
		if *strict {
			args = append(args, "--strict")
		}
		if *debug {
			args = append(args, "-v")
		}
		args = append(args, strings.Fields(*kernArgs)...)
		// Before anything is run with capabilities: is this file the ye-kern it should be?
		kit, kitOwner, err := checkKern(*kern)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				fatal("%v (ye-kern belongs next to yelloweyed: build both with sensor/build.sh, or point --kern at it)", err)
			}
			fatal("%v", err)
		}
		if kit {
			lg.Warnf("ye-kern and yelloweyed belong to uid %d, not to root: fine for a look from an unpacked kit, not for a sensor that stays (install.sh installs both as root)", kitOwner)
		}
		child = exec.Command(*kern, args...)
		child.Env = []string{} // it needs nothing from the environment, so it gets nothing
		child.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGTERM}
		pipe, err := child.StdoutPipe()
		if err != nil {
			fatal("%v", err)
		}
		// ye-kern's stderr comes through here and not straight to ours: whatever happens to
		// the log, ye-kern is never kept waiting by it.
		errPipe, err := child.StderrPipe()
		if err != nil {
			fatal("%v", err)
		}
		// The two diagnostic signals reach every process of the unit when sent with systemctl
		// kill. An ignored signal stays ignored across exec, so ye-kern is born ignoring them:
		// there is no moment in which one could end it. watchSignals, below, takes them back
		// for this process.
		signal.Ignore(syscall.SIGUSR1, syscall.SIGUSR2)
		// The child asks the kernel to send it SIGTERM when its parent dies (Pdeathsig, and ye-kern asks
		// again itself). For the kernel the parent is the thread that started the child, not the
		// process, and the Go runtime may end a thread it no longer needs. So a goroutine that does
		// nothing else starts it and keeps its thread for good. (Not this one: a goroutine that is
		// tied to a thread has to be woken through it, twice for every frame that is waited for.)
		started := make(chan error)
		go func() {
			runtime.LockOSThread()
			started <- child.Start()
			select {}
		}()
		if err := <-started; err != nil {
			fatal("cannot start %s: %v", *kern, err)
		}
		lg.Debugf("started %s (pid %d) with %v", *kern, child.Process.Pid, args)
		relayDone = make(chan struct{})
		go relayStderr(errPipe, relayDone)
		src = pipe
		// The kernel-facing child has what it needs. This process parses untrusted bytes
		// and needs no privilege at all from here on.
		if err := dropPrivileges(); err != nil {
			fatal("%v", err)
		}
		sig := make(chan os.Signal, 2)
		// SIGHUP too: unhandled it would end the daemon at once, without the last flush and the
		// stop heartbeat.
		signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
		go func() {
			got := <-sig
			lg.Debugf("signal %v: asking ye-kern to stop", got)
			child.Process.Signal(syscall.SIGTERM) // it drains the ring buffer, then closes the pipe
		}()
	}
	// SIGUSR1 and SIGUSR2 are this process's from here on (diag.go).
	s.watchSignals()

	// --record: a copy of every frame as it arrived, for a replay with --frames. The file is
	// created for its owner alone and never through a symbolic link. Write errors are ignored: a
	// recording is an aid for debugging and must not stop the sensor.
	var rec *os.File
	if *record != "" {
		if rec, err = os.OpenFile(*record, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o600); err != nil {
			fatal("%v", err)
		}
		defer rec.Close()
	}

	// The loop. One frame is read and handled completely before the next one, so events are
	// written in the order of the records in the ring. The reader's 1 MiB matches ye-kern's
	// write buffer and the size it asks for the pipe.
	sd := newNotifier()
	still, err := openAlive(*aliveAt)
	if err != nil {
		fatal("--alive-file: %v", err)
	}
	br := bufio.NewReaderSize(src, 1<<20)
	var buf []byte
	var r Record
	for {
		if br.Buffered() == 0 { // for the state dump: when the loader was last heard from
			if _, err := br.Peek(1); err == nil {
				s.lastFrame.Store(time.Now().UnixNano())
			}
		}
		typ, data, err := readFrame(br, &buf)
		if err != nil {
			if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
				lg.Errorf("%v", err)
			}
			break
		}
		if rec != nil {
			var h [8]byte
			le.PutUint32(h[0:4], uint32(len(data)))
			le.PutUint32(h[4:8], typ)
			rec.Write(h[:])
			rec.Write(data)
		}
		// EVENT: decode one record and handle it. STATS: about once a second, and everything periodic
		// hangs on it (loss accounting, the heartbeat, the self-check, the cache clean-up, systemd's
		// watchdog, a state dump that was asked for), so there is no timer and no lock. HELLO and
		// FATAL: what ye-kern says about itself. SNAPDONE: the processes that were already running
		// are known, which makes this the moment to write the start heartbeat, tell systemd that
		// the service is ready and run the first self-check. A frame type this version does not know
		// is skipped.
		switch typ {
		case YE_FR_EVENT:
			if err := parseRecord(data, &r); err != nil {
				s.cnt.decodeErr++
			} else {
				s.handle(&r)
			}
		case YE_FR_STATS:
			now := time.Now()
			s.onStats(data, now)
			sd.send("WATCHDOG=1")
			still.beat()
			if s.dumpReq.Swap(0) != 0 {
				s.dumpState(now)
			}
		case YE_FR_HELLO:
			s.onHello(data)
		case YE_FR_AUDIT:
			s.audit(data)
		case YE_FR_FATAL:
			s.onFatal(data)
		case YE_FR_SNAPDONE:
			if len(data) > 0 {
				s.snapshot = string(data) // "incomplete": the kernel ended it early
			}
			lg.Debugf("startup snapshot done: %d processes known", s.cache.size())
			s.heartbeat("start", time.Now())
			sd.send("READY=1")
			// The self-check needs the file module and a live kernel side. Its test file is made in the
			// output directory, or in the temporary directory when there is none.
			if s.canary.want = s.canaryWants(); moduleSet(s.modules)["file"] && s.canary.want != 0 && child != nil {
				s.canary.enabled, s.canary.dir = true, *outDir
				s.startCanary()
			}
		}
		if br.Buffered() == 0 { // caught up with the kernel: put what we have on disk
			for _, k := range s.sinks {
				k.Flush() // a failure is counted by the sink
			}
		}
	}

	// The pipe has ended: ye-kern stopped by itself or was told to by the signal handler above.
	// Its exit code becomes ours.
	code := 0
	if child != nil {
		if relayDone != nil { // everything ye-kern said must be read before Wait closes the pipe
			select {
			case <-relayDone:
			case <-time.After(2 * time.Second):
			}
		}
		if err := child.Wait(); err != nil {
			code = 1
			var ee *exec.ExitError
			if errors.As(err, &ee) && ee.ExitCode() > 1 {
				code = ee.ExitCode() // ye-kern's exit codes name the cause: pass them on
			}
			if code == 2 { // ye-kern's word for a mistake in its arguments (--kern-args); ours is exitUsage
				code = exitUsage
			}
			switch {
			case s.kernErr != nil: // ye-kern's own lines, with its hint, are in the log just above
				lg.Errorf("ye-kern could not start (exit %d): %s", code, s.kernErr.Reason)
			case kernExit[code] != "":
				lg.Errorf("ye-kern: %v: %s", err, kernExit[code])
			default:
				lg.Errorf("ye-kern: %v", err)
			}
			if s.hello == "" {
				lg.Errorf("the sensor did not start. '%s --doctor' checks this host and says what is in the way", self)
			}
		}
	}
	// The last heartbeat says why the sensor ends: stop, or kern_exit with ye-kern's code and
	// reason. It is written before the outputs are closed, so it is in the files.
	sd.send("STOPPING=1")
	reason := "stop"
	if code != 0 {
		reason = "kern_exit"
	}
	s.kernCode = code
	s.logonTick(time.Now(), true) // what was still waiting for something is written as it stands
	s.writeRepeats(time.Now(), true)
	s.heartbeat(reason, time.Now())
	t0 := time.Now()
	for _, k := range s.sinks {
		k.Flush()
		k.Close()
	}
	lg.Debugf("stop: outputs flushed and closed in %v", time.Since(t0).Round(time.Millisecond))
	if s.hello != "" {
		lg.Infof("stopped after %v: %d events written", time.Since(s.started).Round(time.Second), s.cnt.written)
	}
	// The last word on loss goes to stderr (the journal): the stop heartbeat was written
	// before the sinks were closed and cannot count what the closing itself could not deliver.
	for _, k := range s.sinks {
		if n := k.Lost(); n > 0 {
			lg.Warnf("stopped: %d of %d events were not delivered to %s (last error: %v)", n, s.cnt.written, k.Name(), k.LastErr())
		}
	}
	lg.close(2 * time.Second)
	os.Exit(code)
}
