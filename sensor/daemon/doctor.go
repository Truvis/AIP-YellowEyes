// doctor.go: "yelloweyed --doctor". Can the sensor run on this host, and if not, what is in
// the way and what would fix it?
//
// The checks read /proc, /sys and /etc, ask ye-kern what the kernel can load (ye-kern
// --check: every program is loaded on its own, nothing is attached), and, as root, end with
// a live test: the sensor runs for a few seconds in a private directory while the doctor
// does one thing per module and then looks for the matching event. That last step is the one
// that counts on a kernel nobody has tested: a program can load and still not deliver.
//
// The doctor prints nothing from the host's own events: the live test reads only the events
// it caused itself.
package main

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

// doctorOpts is what the doctor is told: the daemon's options that matter to it, and a set of
// replacements through which the tests show it a host that is not this one.
type doctorOpts struct {
	kern, outDir, modules, syslog, self string
	live, json                          bool
	kernArgs                            []string // extra arguments for ye-kern (--kern-args; testing)
	procfs                              string   // --procfs: where the host's /proc is mounted, if this is a container
	config                              string   // --config: the configuration file; "" looks at the place install.sh puts it
	fallback                            bool     // --fallback: process events without BPF are good enough
	sw                                  *switches

	// Replaceable in tests.
	root     string                                    // prefix for /proc, /sys and /etc
	release  string                                    // kernel release; "" asks the kernel
	euid     int                                       // -1 asks the kernel
	capEff   uint64                                    // effective capabilities, when euid >= 0
	nofile   uint64                                    // soft limit on open files; 0 asks the kernel
	wait     time.Duration                             // how long to wait for a running sensor to write the test events; 0: six seconds
	pid      int                                       // this process's id here; 0 asks the kernel
	nsLink   string                                    // the PID namespace link; "" is /proc/self/ns/pid under root
	runKern  func(args ...string) ([]byte, int, error) // runs ye-kern
	auditing func() (bool, error)                      // askAuditing
	out      *os.File
}

// The sensor was measured to start with 28 descriptors and to fail with 26 (results/v6); below
// twice that the doctor says so.
const minNofile = 64

// finding is one line of the report. Status is ok; info (worth knowing, nothing to do); warn
// (the sensor runs, with less than was asked for or at a risk); fail (it cannot run as things
// are); or skip (a test that was not made, with the reason). Fix says what to do about it.
type finding struct {
	Status string `json:"status"` // ok, info, warn, fail, skip
	Check  string `json:"check"`
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

// doctor holds the findings and what one check learns for the next. kern is ye-kern's answer,
// priv says that the capabilities to load programs are there, canLoad that the programs
// really loaded, and otherPid is a sensor that is already running (0: none).
type doctor struct {
	o           doctorOpts
	f           []finding
	kern        *kernCheck
	priv        bool
	canLoad     bool
	procOnly    bool // no BPF here, and the fallback was asked for
	otherPid    int
	otherUid    int    // the account it runs as
	pidNs       string // host, own or unknown, by the namespace link
	filesShaped bool   // the configuration renames or leaves out columns in the files
	procSelf    int    // this process's id in --procfs, when that was given and is a proc filesystem
}

// kernCheck is what "ye-kern --check --json" prints.
type kernCheck struct {
	Kern          string   `json:"kern"`
	ABI           int      `json:"abi"`
	Release       string   `json:"release"`
	Machine       string   `json:"machine"`
	Lockdown      string   `json:"lockdown"`
	BTF           bool     `json:"btf"`
	Loaded        bool     `json:"loaded"`
	Snapshot      string   `json:"snapshot"`
	Missing       []string `json:"missing"` // programs asked for that cannot run (not: left out because the host has no such thing)
	ModulesActive string   `json:"modules_active"`
	Result        string   `json:"result"`
	Hint          string   `json:"hint"`
	Programs      map[string]struct {
		OK     bool   `json:"ok"`
		Reason string `json:"reason"`
	} `json:"programs"`
}

// add appends a finding.
func (d *doctor) add(status, check, detail, fix string) {
	d.f = append(d.f, finding{status, check, detail, fix})
}

// findSensor looks for a sensor that is running already, and for the way this host's service is
// started. On a kernel without BPF install.sh sets the service up with --fallback, and a doctor
// that does not know would call a sensor that is doing its work impossible.
func (d *doctor) findSensor() {
	entries, _ := os.ReadDir(d.path("/proc"))
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		if d.isSensor("/proc/" + e.Name()) {
			d.otherPid = pid
			if st, err := os.Stat(d.path("/proc/" + e.Name())); err == nil {
				if sys, ok := st.Sys().(*syscall.Stat_t); ok {
					d.otherUid = int(sys.Uid)
				}
			}
			break
		}
	}
	args := strings.Split(d.read(fmt.Sprintf("/proc/%d/cmdline", d.otherPid)), "\x00")
	unit := d.read("/etc/systemd/system/yelloweyed.service.d/20-fallback.conf")
	if slices.Contains(args, "--fallback") || d.otherPid == 0 && strings.Contains(unit, "--fallback") {
		d.o.fallback = true
	}
}

// isSensor reports whether a process is a sensor that is running, and not one that is just ending:
// taking its programs out of the kernel keeps a loader busy for a moment after its sensor is gone.
func (d *doctor) isSensor(proc string) bool {
	comm := d.read(proc + "/comm")
	if comm != "yelloweyed" && comm != "ye-kern" {
		return false
	}
	args := d.read(proc + "/cmdline")
	if args == "" { // its memory is gone already
		return false
	}
	for _, a := range strings.Split(args, "\x00")[1:] {
		switch name, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "="); name {
		case "doctor", "check-config", "version", "is-alive", "check", "check-btf", "self-test": // it looks and ends
			if strings.HasPrefix(a, "-") {
				return false
			}
		}
	}
	// A loader without its sensor: whoever started it has ended, and it is about to.
	return comm == "yelloweyed" || !strings.Contains("\n"+d.read(proc+"/status")+"\n", "\nPPid:\t1\n")
}

// path and read look at the host through the root prefix, which is empty outside tests. read
// returns the content of a file without the white space around it, or the empty string.
func (d *doctor) path(p string) string { return filepath.Join(d.o.root, p) }

func (d *doctor) read(p string) string {
	b, err := os.ReadFile(d.path(p))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// kernelVersion returns major and minor of a release string such as "5.15.0-25-generic".
func kernelVersion(release string) (int, int, bool) {
	parts := strings.SplitN(release, ".", 3)
	if len(parts) < 2 {
		return 0, 0, false
	}
	major, e1 := strconv.Atoi(parts[0])
	end := 0
	for end < len(parts[1]) && parts[1][end] >= '0' && parts[1][end] <= '9' {
		end++
	}
	minor, e2 := strconv.Atoi(parts[1][:end])
	if e1 != nil || e2 != nil || major < 2 || major > 99 {
		return 0, 0, false
	}
	return major, minor, true
}

// checkKernel reports the kernel version and what it means for the sensor, as a first
// orientation. The version does not decide anything: distribution kernels carry backports, and
// the answer that counts comes from the loader check. The thresholds are where a feature
// arrived upstream: 5.8 the ring buffer, 5.11 task storage, 5.18 the helper that reads the
// command line of another process.
func (d *doctor) checkKernel() {
	rel := d.o.release
	if rel == "" {
		var u syscall.Utsname
		if syscall.Uname(&u) == nil {
			b := make([]byte, 0, len(u.Release))
			for _, c := range u.Release {
				if c == 0 {
					break
				}
				b = append(b, byte(c))
			}
			rel = string(b)
		}
	}
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		d.add("fail", "architecture", runtime.GOARCH+": the programs know the registers of x86-64 and arm64 only", "x86_64 and aarch64 are supported")
	}
	major, minor, ok := kernelVersion(rel)
	switch {
	case !ok:
		d.add("info", "kernel", "Linux "+rel+" (version not understood; the loader check below decides)", "")
	case major < 5 || (major == 5 && minor < 8):
		d.add("info", "kernel", "Linux "+rel+": older than 5.8, where the BPF ring buffer arrived. A distribution kernel with backports (RHEL 8.4 and later) works all the same: the loader check below decides", "")
	case major == 5 && minor < 18:
		d.add("ok", "kernel", "Linux "+rel+" (before 5.18: the command lines of processes already running at start are read from /proc)", "")
	default:
		d.add("ok", "kernel", "Linux "+rel, "")
	}
}

// checkBTF looks for the kernel's type information. Without it no program can be loaded, and only
// the fallback is left (--fallback: process events from the proc connector).
func (d *doctor) checkBTF() {
	if _, err := os.Stat(d.path("/sys/kernel/btf/vmlinux")); err != nil {
		if d.o.fallback {
			d.add("info", "kernel BTF", "/sys/kernel/btf/vmlinux is missing: no BPF programs on this kernel", "")
			return
		}
		d.add("fail", "kernel BTF", "/sys/kernel/btf/vmlinux is missing", "the BPF programs need a kernel built with CONFIG_DEBUG_INFO_BTF=y. Without it --fallback gives process events and logons, and nothing else (install.sh sets that up)")
		return
	}
	d.add("ok", "kernel BTF", "/sys/kernel/btf/vmlinux", "")
}

// checkLockdown reads the lockdown mode. Confidentiality is a warning and not a failure,
// because whether the programs load is found out further down and not assumed.
func (d *doctor) checkLockdown() {
	v := d.read("/sys/kernel/security/lockdown")
	a, b := strings.Index(v, "["), strings.Index(v, "]")
	switch {
	case v == "" || a < 0 || b < a:
		d.add("info", "lockdown", "not readable (securityfs is not mounted, or the kernel has no lockdown)", "")
	case v[a+1:b] == "confidentiality":
		d.add("warn", "lockdown", "confidentiality: this mode restricts BPF programs that read kernel memory; whether the sensor's programs load is decided by 'kernel programs' below",
			"if they do not load there, the sensor cannot run under lockdown=confidentiality (integrity mode, which Secure Boot usually selects, is fine). Not tested with this sensor")
	default:
		d.add("ok", "lockdown", v[a+1:b], "")
	}
}

// Capability numbers (linux/capability.h). CAP_SYS_ADMIN stands in for the other two.
const (
	capSysAdmin = 21
	capPerfmon  = 38
	capBPF      = 39
)

// checkPrivileges decides whether this doctor can load programs, and with that whether the
// deeper checks can run. Missing capabilities are a warning about the doctor and not about
// the host: the service gets them from its unit.
func (d *doctor) checkPrivileges() {
	euid, eff := d.o.euid, d.o.capEff
	if euid < 0 {
		euid = os.Geteuid()
		for _, line := range strings.Split(d.read("/proc/self/status"), "\n") {
			if v, ok := strings.CutPrefix(line, "CapEff:"); ok {
				eff, _ = strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			}
		}
	}
	admin := eff>>capSysAdmin&1 == 1
	d.priv = admin || (eff>>capBPF&1 == 1 && eff>>capPerfmon&1 == 1)
	if d.priv {
		d.add("ok", "privileges", fmt.Sprintf("uid %d with CAP_BPF and CAP_PERFMON", euid), "")
		return
	}
	d.add("warn", "privileges", fmt.Sprintf("uid %d without CAP_BPF and CAP_PERFMON: the doctor cannot load the programs or run the live test", euid),
		"run the doctor as root (sudo). The service itself gets the two capabilities from its unit")
}

// checkLoader asks ye-kern. First, whether the file can be trusted to be run at all (checkKern,
// the rule a start applies). Then "ye-kern --check --json" for the modules asked for. Then
// whether the two binaries speak the same wire format. ye-kern's verdict becomes the "kernel
// programs" finding: ready; degraded, with the programs and the event types that will be
// missing; not verified for lack of privilege; or cannot run.
func (d *doctor) checkLoader() {
	kit, owner, err := checkKern(d.o.kern)
	if err != nil {
		fix := "someone else could have replaced this file. If it is the one you built or unpacked: chown root:root and chmod 0755 on it and on yelloweyed, then run this again"
		switch {
		case os.IsNotExist(err) || strings.Contains(err.Error(), "no such file"):
			fix = "build it (sensor/build.sh) or point --kern at it"
		case strings.Contains(err.Error(), "not a regular file"):
			fix = "point --kern at the ye-kern program itself"
		}
		d.add("fail", "loader", err.Error(), fix)
		return
	}
	run := d.o.runKern
	if run == nil {
		run = func(args ...string) ([]byte, int, error) {
			c := exec.Command(d.o.kern, args...)
			c.Env = []string{}
			out, err := c.Output()
			code := 0
			if ee, ok := err.(*exec.ExitError); ok {
				code, err = ee.ExitCode(), nil
			}
			return out, code, err
		}
	}
	args := []string{"--check", "--json", "--modules", normModules(d.o.modules)}
	if d.o.sw != nil { // what is switched off is not loaded and not missed
		kinds, skip := d.o.sw.kernMasks()
		args = append(args, "--kinds", strconv.FormatUint(kinds, 10), "--skip-classes", strconv.FormatUint(skip, 10))
	}
	out, code, err := run(append(args, d.o.kernArgs...)...)
	var k kernCheck
	if err != nil || json.Unmarshal(out, &k) != nil {
		d.add("fail", "loader", fmt.Sprintf("%s --check did not answer (exit %d, %v)", d.o.kern, code, err), "the file may be damaged or built for another machine: compare it with bin/SHA256SUMS or rebuild (sensor/build.sh)")
		return
	}
	d.kern = &k
	if k.ABI != YE_ABI_VERSION {
		d.add("fail", "loader", fmt.Sprintf("ye-kern %s speaks wire format %d, this yelloweyed %d", k.Kern, k.ABI, YE_ABI_VERSION), "the two binaries come from different builds: install both from the same build")
		return
	}
	d.add("ok", "loader", fmt.Sprintf("%s, version %s", d.o.kern, k.Kern), "")
	if kit {
		d.add("info", "loader owner", fmt.Sprintf("ye-kern and this yelloweyed belong to uid %d, not to root: accepted because they lie side by side, as in a kit you unpacked", owner),
			"install.sh installs both as root. Until then, whoever can act as that user can replace them")
	}

	var no []string
	// The reasons of the programs that cannot run. A host without module support is left out:
	// there is nothing to miss.
	for name, p := range k.Programs {
		if !p.OK && p.Reason != "" && k.gone(name) {
			no = append(no, name+": "+p.Reason)
		}
	}
	if k.gone("audit") {
		no = append(no, "audit messages cannot be read, so failed logons and account changes stay unseen")
	}
	sort.Strings(no)
	what := "the kernel's BTF says every program can run (nothing was loaded: needs root)"
	if k.Loaded {
		what = "every program loads on this kernel (nothing was attached)"
	}
	switch k.Result {
	case "ready":
		d.canLoad = k.Loaded
		d.add("ok", "kernel programs", what+"; startup snapshot: "+k.Snapshot, "")
	case "degraded":
		d.canLoad = k.Loaded
		acts := actionsMissing(d.o.modules, d.o.sw, 0, k.gone)
		if acts == "" {
			acts = "none"
		}
		if k.Snapshot == "unavailable" {
			no = append(no, "the startup snapshot cannot run, so processes older than the sensor stay unknown until they exec or fork")
		}
		d.add("warn", "kernel programs", "not everything can run here: "+strings.Join(no, "; ")+". Event types that will not arrive: "+acts,
			"the sensor starts without them and says so in every heartbeat (ProgramsMissing, ModulesMissing, ActionsMissing, Snapshot). --strict refuses to start instead")
	case "proc_only":
		if d.o.fallback {
			d.add("warn", "kernel programs", "this kernel cannot run the BPF programs: "+strings.Join(no, "; "), "with --fallback the sensor starts all the same and reports process events, changed credentials and logons, through the proc connector and, where the kernel passes them on, the audit messages. File, network and other kernel events are not possible here")
			d.procOnly = d.priv
			return
		}
		d.add("fail", "kernel programs", "this kernel cannot run the BPF programs: "+strings.Join(no, "; "), "--fallback gives process events and logons without them (install.sh sets that up)")
	case "not_verified":
		d.add("warn", "kernel programs", "the kernel's BTF says the programs can run, but they were not loaded", "run the doctor as root to load them for real")
	default:
		fix := k.Hint
		if fix == "" {
			fix = "run '" + d.o.kern + " --check -v' for the kernel's own words"
		}
		d.add("fail", "kernel programs", "cannot run here ("+k.Result+"): "+strings.Join(no, "; "), fix)
	}
}

// gone reports whether a program asked for cannot run, as ye-kern --check listed it.
func (k *kernCheck) gone(prog string) bool {
	for _, p := range k.Missing {
		if p == prog {
			return true
		}
	}
	return false
}

// checkAuditing asks whether the kernel's auditing is switched on. It matters most to a sensor without
// ye_audit: that one gets what PAM, sshd and useradd report from the kernel, which passes it on
// while auditing is on and throws it away otherwise. To any other it is about the three things the
// kernel itself says only then. Debian and Ubuntu start with it off.
func (d *doctor) checkAuditing() {
	if d.kern == nil || !strings.Contains(normModules(d.o.modules), "logon") {
		return
	}
	if p, ok := d.kern.Programs["ye_audit"]; ok && p.OK && !d.procOnly && d.kern.Result != "proc_only" {
		if on, err := d.o.auditing(); err == nil && !on {
			d.add("info", "auditing", "switched off on this host: changes of audit rules, of the firewall and of the mode of a network card are not reported (AuditConfigChanged, FirewallRulesChanged, PromiscuousModeChanged). Everything else is reported",
				"'auditctl -e 1' switches it on until the next boot, the kernel parameter audit=1 for good. No audit rule is needed")
		}
		return
	}
	if d.kern.gone("audit") { // before Linux 3.16
		d.add("warn", "auditing", "this kernel passes the messages of PAM, sshd and the account tools to auditd and to nobody else. Not reported: failed logons, changes of accounts; logons come without the address",
			"nothing on this host changes that; a kernel from Linux 3.16 on has it. auditd's own log has these messages")
		return
	}
	on, err := d.o.auditing()
	switch {
	case err != nil:
		d.add("skip", "auditing", "cannot ask the kernel whether auditing is on ("+err.Error()+"); failed logons and changed accounts are only reported while it is", "")
	case on:
		d.add("ok", "auditing", "switched on: the messages of PAM, sshd and the account tools reach the sensor", "")
	default:
		d.add("warn", "auditing", "switched off on this host. The kernel throws away what PAM, sshd and the account tools report, and this sensor cannot read it before that. Not reported: failed logons, changes of accounts; logons come without the address",
			"'auditctl -e 1' (package audit or auditd) switches it on until the next boot, the kernel parameter audit=1 for good. No audit rule is needed")
	}
}

// askAuditing asks the kernel: AUDIT_GET, answered with a struct audit_status whose second member
// says whether auditing is on. It needs CAP_AUDIT_CONTROL, which root has.
func askAuditing() (bool, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, 9) // NETLINK_AUDIT
	if err != nil {
		return false, err
	}
	defer syscall.Close(fd)
	syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &syscall.Timeval{Sec: 2})
	ask := make([]byte, 16) // a struct nlmsghdr with nothing behind it
	binary.NativeEndian.PutUint32(ask[0:], 16)
	binary.NativeEndian.PutUint16(ask[4:], 1000) // AUDIT_GET
	binary.NativeEndian.PutUint16(ask[6:], syscall.NLM_F_REQUEST)
	if err := syscall.Sendto(fd, ask, 0, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return false, err
	}
	b := make([]byte, 4096)
	for i := 0; i < 4; i++ {
		n, _, err := syscall.Recvfrom(fd, b, 0)
		if err != nil {
			return false, err
		}
		if n < 24 {
			continue
		}
		switch binary.NativeEndian.Uint16(b[4:]) {
		case 1000:
			return binary.NativeEndian.Uint32(b[20:]) != 0, nil // 16 bytes of header, then mask, then enabled
		case syscall.NLMSG_ERROR:
			if e := int32(binary.NativeEndian.Uint32(b[16:])); e != 0 {
				return false, syscall.Errno(-e)
			}
		}
	}
	return false, errors.New("no answer")
}

// checkOutDir applies the rules prepareDir enforces at a start (output.go), without changing
// anything, and adds a look at the free space.
func (d *doctor) checkOutDir() {
	dir := d.o.outDir
	if dir == "" {
		d.add("info", "output directory", "file output is off (--out-dir \"\")", "")
		return
	}
	st, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		if _, perr := os.Stat(filepath.Dir(dir)); perr != nil {
			d.add("fail", "output directory", dir+" does not exist, and neither does its parent", "create "+filepath.Dir(dir)+" or choose another --out-dir")
		} else {
			d.add("info", "output directory", dir+" does not exist yet; the sensor creates it (mode 0750)", "")
		}
		return
	}
	if err != nil {
		d.add("fail", "output directory", err.Error(), "")
		return
	}
	sys, _ := st.Sys().(*syscall.Stat_t)
	switch {
	case st.Mode()&os.ModeSymlink != 0 || !st.IsDir():
		d.add("fail", "output directory", dir+" is not a real directory", "remove it or choose another --out-dir; the sensor does not follow a symlink there")
	case st.Mode().Perm()&0o022 != 0:
		d.add("fail", "output directory", fmt.Sprintf("%s is writable by group or others (mode %04o)", dir, st.Mode().Perm()), "chmod 0750 "+dir+": whoever can write there can replace the log")
	case sys != nil && sys.Uid != 0 && int(sys.Uid) != os.Geteuid() && !d.sensorAccount(int(sys.Uid)):
		d.add("warn", "output directory", fmt.Sprintf("%s is owned by uid %d", dir, sys.Uid), "it must belong to root or to the account the sensor runs as")
	default:
		var fs syscall.Statfs_t
		free := ""
		if syscall.Statfs(dir, &fs) == nil {
			mb := fs.Bavail * uint64(fs.Bsize) >> 20
			free = fmt.Sprintf(", %d MiB free", mb)
			if mb < 200 {
				d.add("warn", "output directory", fmt.Sprintf("%s has only %d MiB free", dir, mb), "events that do not fit are counted as lost (SensorDropped, Reason output); free some space or set --keep-hours")
				return
			}
		}
		d.add("ok", "output directory", fmt.Sprintf("%s, mode %04o%s", dir, st.Mode().Perm(), free), "")
	}
}

// sensorAccount reports whether uid is the account the sensor runs as here: the one a running
// sensor has, or the one install.sh makes for the service.
func (d *doctor) sensorAccount(uid int) bool {
	if d.otherPid != 0 && d.otherUid == uid {
		return true
	}
	for _, line := range strings.Split(d.read("/etc/passwd"), "\n") {
		if f := strings.Split(line, ":"); len(f) > 2 && f[0] == serviceAccount && f[2] == strconv.Itoa(uid) {
			return true
		}
	}
	return false
}

// checkHost collects what surrounds the sensor: a sensor that is already running, the service
// manager, the limit on open files, and the things that can refuse BPF although the
// capabilities are there (SELinux, a container). Most of it is information, and nothing of it
// is a failure by itself.
func (d *doctor) checkHost() {
	if d.otherPid != 0 {
		d.add("info", "running sensor", fmt.Sprintf("a sensor is already running (pid %d): the live test goes through that one and the files it writes", d.otherPid), "")
	}
	// service manager
	if comm := d.read("/proc/1/comm"); comm == "systemd" {
		unit := "not installed as a service (sensor/install.sh does that)"
		if _, err := os.Stat(d.path("/etc/systemd/system/yelloweyed.service")); err == nil {
			unit = "yelloweyed.service is installed: systemctl status yelloweyed; journalctl -u yelloweyed"
		}
		d.add("ok", "service manager", "systemd; "+unit, "")
	} else {
		caps := "+bpf,+perfmon,+audit_read"
		d.add("info", "service manager", "PID 1 is "+strconv.Quote(comm)+", not systemd: install.sh and the unit do not apply",
			"start it by hand or from your init system: setpriv --reuid yelloweye --regid yelloweye-logreaders --clear-groups --inh-caps "+caps+" --ambient-caps "+caps+" --bounding-set -all,"+caps+" --no-new-privs "+d.o.self+" --out-dir /var/log/yelloweye")
	}
	// limits the sensor would inherit from this shell
	nofile := d.o.nofile
	if nofile == 0 {
		var r syscall.Rlimit
		if syscall.Getrlimit(syscall.RLIMIT_NOFILE, &r) == nil {
			nofile = r.Cur
		}
	}
	if nofile != 0 && nofile < minNofile {
		d.add("warn", "open file limit", fmt.Sprintf("this shell allows %d open files; the sensor needs about 32", nofile),
			"raise it before starting the sensor from here (ulimit -n 1024). A systemd service does not inherit the shell's limit; LimitNOFILE= in the unit sets it there")
	}
	// things that can say no although the capabilities are there
	if d.read("/sys/fs/selinux/enforce") == "1" {
		d.add("info", "SELinux", "enforcing", "the targeted policy as RHEL and its relatives ship it lets the sensor run. With another one: if loading fails with 'operation not permitted' although the capabilities are there, look for a denial: ausearch -m avc -ts recent | grep -e yelloweye -e ye-kern")
	}
	cg := d.read("/proc/1/cgroup")
	if _, err := os.Stat(d.path("/.dockerenv")); err == nil || strings.Contains(cg, "docker") || strings.Contains(cg, "kubepods") || strings.Contains(cg, "/lxc/") {
		d.add("warn", "container", "this looks like a container", "the sensor is meant for the host. In a container it needs the host's PID namespace and the two capabilities, and that is untested")
	}
	if y := time.Now().Year(); y < 2024 {
		d.add("warn", "clock", fmt.Sprintf("the clock says %d", y), "event times come from this clock; set it before trusting timestamps")
	}
}

// checkSyslog tries the syslog target once, if one was given. An answer proves little for UDP
// and for journald's socket, and the finding says so.
func (d *doctor) checkSyslog() {
	if d.o.syslog == "" {
		return
	}
	network, addr, ok := strings.Cut(d.o.syslog, ":")
	if !ok || (network != "unixgram" && network != "udp" && network != "tcp") {
		d.add("fail", "syslog target", d.o.syslog+" is not unixgram:/path, udp:host:port or tcp:host:port", "")
		return
	}
	c, err := net.DialTimeout(network, addr, 2*time.Second)
	if err != nil {
		d.add("warn", "syslog target", fmt.Sprintf("%s does not answer: %v", d.o.syslog, err), "the sensor starts anyway, counts what it cannot send and keeps trying; files are not affected")
		return
	}
	c.Close()
	note := ""
	journald := network == "unixgram" && d.journaldSocket(addr)
	switch {
	case network == "udp":
		note = " (UDP: a datagram can always be sent; whether anyone receives it cannot be known from here)"
	case journald:
		note = " (journald's socket: journald keeps a copy in the journal, as far as its limit per service allows, and it is journald or the journal that the syslog daemon gets the message from; neither tells the sensor what it dropped)"
	}
	d.add("ok", "syslog target", d.o.syslog+" accepts a connection"+note, "")
	if !journald {
		return
	}
	if q, err := strconv.Atoi(d.read("/proc/sys/net/unix/max_dgram_qlen")); err == nil && q < systemdDgramQlen {
		d.add("warn", "syslog queue", fmt.Sprintf("net.unix.max_dgram_qlen is %d here, where a host booted by systemd has %d. Where journald forwards to a syslog daemon, this many messages can wait for a daemon that is busy; the rest are dropped, and only journald's own log says so", q, systemdDgramQlen),
			fmt.Sprintf("set the sysctl to %d for this network namespace before systemd starts (in a container: from the container runtime), or give the syslog daemon a socket of its own and point --syslog there: TROUBLESHOOTING.md, section 6", systemdDgramQlen))
	}
}

// systemdDgramQlen is what systemd sets net.unix.max_dgram_qlen to at boot where it may write
// it (bump_unix_max_dgram_qlen in its src/core/main.c). The kernel's own value is 10, and a
// new network namespace starts with that again.
const systemdDgramQlen = 512

// journaldSocket says whether a unix socket path leads to the socket journald reads syslog
// messages from. /dev/log is a link to it on a host with systemd.
func (d *doctor) journaldSocket(addr string) bool {
	got, err := filepath.EvalSymlinks(addr)
	if err != nil {
		return false
	}
	want, err := filepath.EvalSymlinks(d.path("/run/systemd/journal/dev-log"))
	return err == nil && got == want
}

// checkPidNs says where process ids can be looked up. Those in events are the kernel's, and
// /proc shows the kernel's numbering only in the host's PID namespace (procView).
func (d *doctor) checkPidNs() {
	link := d.o.nsLink
	if link == "" {
		link = d.o.root + "/proc/self/ns/pid"
	}
	d.pidNs = pidNamespace(link)
	switch {
	case d.o.procfs != "":
		n, err := selfIn(d.o.procfs)
		if err != nil {
			d.add("fail", "pid namespace", fmt.Sprintf("--procfs %s is not a mounted proc filesystem (%v)", d.o.procfs, err),
				"give the path where the host's /proc is mounted in this container, or leave --procfs out")
			return
		}
		d.procSelf = int(n)
		d.add("ok", "pid namespace", fmt.Sprintf("process ids are looked up in %s, where this process is %d (here it is %d)", d.o.procfs, n, d.myPid()), "")
	case d.pidNs == "host":
		d.add("ok", "pid namespace", "the host's", "")
	case d.pidNs == "own":
		d.add("warn", "pid namespace", "not the host's, as in a container started without it. Events carry the kernel's process ids all the same. But the kernel shows a sensor only "+
			"the processes of its own namespace at start, and /proc here numbers other processes, so the sensor looks nothing up in it: a program of the host that was already running has no name and no history until it starts another", pidNsFix)
	default:
		d.add("info", "pid namespace", "cannot tell ("+link+" is not readable)", "")
	}
}

const pidNsFix = "start the sensor in the host's PID namespace (docker --pid=host, Kubernetes hostPID: true). If that cannot be, mount the host's /proc into the container and pass --procfs with its path: that gives such programs their name, not their history"

// myPid is this process's id in its own PID namespace (replaceable in tests).
func (d *doctor) myPid() int {
	if d.o.pid != 0 {
		return d.o.pid
	}
	return os.Getpid()
}

// measuredPidNs holds the guess against a measurement: the doctor's own process id as the
// kernel numbers it, from an event of the live test (0: there was none).
func (d *doctor) measuredPidNs(kernel int) {
	me := d.myPid()
	switch {
	case kernel == 0:
	case d.o.procfs != "":
		if d.procSelf != 0 && kernel != d.procSelf {
			d.add("fail", "pid namespace: measured", fmt.Sprintf("the kernel numbers this process %d, and %s numbers it %d: that is not the host's /proc", kernel, d.o.procfs, d.procSelf),
				"mount the /proc of the host itself, not of another container, and pass that path")
		}
	case d.pidNs == "host" && kernel != me:
		d.add("warn", "pid namespace: measured", fmt.Sprintf("the kernel numbers this process %d, here it is %d: this is not the host's PID namespace after all", kernel, me), pidNsFix)
	case d.pidNs != "host" && kernel == me:
		for i := range d.f { // the link said otherwise or nothing; the kernel numbers this process as /proc does
			if d.f[i].Check == "pid namespace" {
				d.f[i].Status, d.f[i].Detail, d.f[i].Fix = "ok", "the host's (the kernel numbers this process as /proc does)", ""
			}
		}
	case d.pidNs == "own":
		for i := range d.f {
			if d.f[i].Check == "pid namespace" {
				d.f[i].Detail += fmt.Sprintf(" (this process is %d here and %d for the kernel)", me, kernel)
			}
		}
	}
}

// liveActs is what the doctor did for a live test: one harmless thing per module, each
// carrying a mark, so that only the doctor's own events are ever looked at.
type liveActs struct {
	mark  string
	port  int  // 0: no IPv4 loopback to connect over
	memfd bool // false: no memfd could be created here
}

// act does the marked things: it starts a program whose command line carries the mark (this
// binary with --version, which exits at once), creates and removes a file named after the
// mark, connects to a listener of its own on loopback, and creates a memfd named after the
// mark. Each of them is harmless and leaves nothing behind.
func (d *doctor) act(dir string) liveActs {
	a := liveActs{mark: fmt.Sprintf("doctor-%d", os.Getpid())}
	work := filepath.Join(dir, a.mark+".txt")
	exec.Command(d.o.self, "--version", "--kern", a.mark).Run() // an exec with the mark in its command line
	if f, err := os.Create(work); err == nil {
		f.Close()
		os.Remove(work)
	}
	if ln, err := net.Listen("tcp4", "127.0.0.1:0"); err == nil {
		a.port = ln.Addr().(*net.TCPAddr).Port
		if conn, err := net.DialTimeout("tcp4", ln.Addr().String(), time.Second); err == nil {
			conn.Close()
		}
		ln.Close()
	}
	if nr := map[string]uintptr{"amd64": 319, "arm64": 279}[runtime.GOARCH]; nr != 0 { // memfd_create
		name, _ := syscall.BytePtrFromString(a.mark)
		if fd, _, e := syscall.Syscall(nr, uintptr(unsafe.Pointer(name)), 0, 0); e == 0 {
			syscall.Close(int(fd))
			a.memfd = true
		}
	}
	return a
}

// texts are what the lines of the doctor's own events contain: the mark, and for the
// connection, which carries no text of the doctor's choosing, the port it went to.
func (a liveActs) texts() []string {
	t := []string{a.mark}
	if a.port != 0 {
		t = append(t, fmt.Sprintf(`"RemotePort":%d`, a.port))
	}
	return t
}

// eventSizes lists the events files in dir with their sizes; nil if the directory cannot be read.
func eventSizes(dir string) map[string]int64 {
	names, err := filepath.Glob(filepath.Join(dir, "events-*.json"))
	if err != nil {
		return nil
	}
	if _, err := os.ReadDir(dir); err != nil {
		return nil
	}
	sizes := map[string]int64{}
	for _, name := range names {
		if st, err := os.Stat(name); err == nil {
			sizes[name] = st.Size()
		}
	}
	return sizes
}

// readEvents returns the events in dir that carry one of the given texts, reading each file
// from the offset in from (the start for a file not in it). Every other line is skipped
// unparsed: on a host with a running sensor these files hold what its users did, which is
// none of the doctor's business and must not reach its output.
func readEvents(dir string, from map[string]int64, texts ...string) []map[string]any {
	var out []map[string]any
	names, _ := filepath.Glob(filepath.Join(dir, "events-*.json"))
	sort.Strings(names)
	for _, name := range names {
		f, err := os.Open(name)
		if err != nil {
			continue
		}
		if off := from[name]; off > 0 {
			f.Seek(off, 0)
		}
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			line := sc.Bytes()
			for _, t := range texts {
				if bytes.Contains(line, []byte(t)) {
					var m map[string]any
					if json.Unmarshal(line, &m) == nil {
						out = append(out, m)
					}
					break
				}
			}
		}
		f.Close()
	}
	return out
}

// hasEvent reports whether evs has an event of this type that match accepts (nil: any).
func hasEvent(evs []map[string]any, action string, match func(map[string]any) bool) bool {
	for _, e := range evs {
		if e["ActionType"] == action && (match == nil || match(e)) {
			return true
		}
	}
	return false
}

// evStr returns a string column of an event, or the empty string.
func evStr(e map[string]any, k string) string { s, _ := e[k].(string); return s }

// kernelPid is the doctor's own process id as the kernel numbers it, read off an event the
// doctor caused itself; 0 if there is none. In a PID namespace it is not os.Getpid().
func (a liveActs) kernelPid(evs []map[string]any) int {
	for _, e := range evs {
		mine := (e["ActionType"] == "ProcessCreated" && strings.Contains(evStr(e, "ProcessCommandLine"), a.mark)) ||
			(e["ActionType"] == "FileCreated" && evStr(e, "FileName") == a.mark+".txt")
		if pid, _ := e["InitiatingProcessId"].(float64); mine && pid > 0 {
			return int(pid)
		}
	}
	return 0
}

// seen says, per module, whether the event of the doctor's own action is among evs.
func (a liveActs) seen(evs []map[string]any) map[string]bool {
	me := a.kernelPid(evs)
	return map[string]bool{
		"process": hasEvent(evs, "ProcessCreated", func(e map[string]any) bool { return strings.Contains(evStr(e, "ProcessCommandLine"), a.mark) }),
		"file": hasEvent(evs, "FileCreated", func(e map[string]any) bool { return evStr(e, "FileName") == a.mark+".txt" }) &&
			hasEvent(evs, "FileDeleted", func(e map[string]any) bool { return evStr(e, "FileName") == a.mark+".txt" }),
		"network": hasEvent(evs, "ConnectionSuccess", func(e map[string]any) bool { // the doctor's own connection, not one that happens to share the port
			p, _ := e["RemotePort"].(float64)
			pid, _ := e["InitiatingProcessId"].(float64)
			return a.port != 0 && int(p) == a.port && (me == 0 || int(pid) == me) // by the kernel's number for the doctor, when an event told it
		}),
		"kernel": hasEvent(evs, "MemfdCreated", func(e map[string]any) bool {
			return strings.Contains(evStr(e, "AdditionalFields"), a.mark) || strings.Contains(evStr(e, "FileName"), a.mark)
		}),
	}
}

// judge turns what was seen into findings. gone says which programs are known not to run;
// their modules are skipped, not failed.
func (d *doctor) judge(a liveActs, seen map[string]bool, gone func(prog string) bool, how string) {
	for _, t := range []struct{ module, prog, action, what string }{
		{"process", "ye_exec", "ProcessCreated", "started a program"}, {"file", "ye_sys_exit", "FileDeleted", "created and deleted a file"},
		{"network", "ye_tcp_state", "ConnectionSuccess", "opened a TCP connection on loopback"}, {"kernel", "ye_sys_exit", "MemfdCreated", "created a memfd"},
	} {
		check := "live test: " + t.module
		switch {
		case !strings.Contains(normModules(d.o.modules), t.module):
		case d.otherPid != 0 && d.o.sw != nil && !d.o.sw.on[t.action]:
			d.add("skip", check, t.action+" is switched off in the configuration", "")
		case gone(t.prog):
			d.add("skip", check, t.prog+" cannot run on this kernel (see kernel programs)", "")
		case t.module == "network" && a.port == 0:
			d.add("skip", check, "no IPv4 loopback to connect over", "")
		case t.module == "kernel" && !a.memfd:
			d.add("skip", check, "could not create a memfd on this host to test with", "")
		case seen[t.module]:
			d.add("ok", check, t.what+": the event arrived"+how, "")
		default:
			d.add("fail", check, t.what+": no event arrived although the program is loaded"+how,
				"on a kernel this sensor was not tested on, this is the finding that matters. Send the output of '"+d.o.kern+" --check -v' and the kernel version")
		}
	}
}

// allSeen reports whether every module that can be tested here has shown its event. It lets
// liveRunning stop waiting early.
func allSeen(seen map[string]bool, a liveActs, modules string, gone func(string) bool) bool {
	for _, t := range []struct{ module, prog string }{{"process", "ye_exec"}, {"file", "ye_sys_exit"}, {"network", "ye_tcp_state"}, {"kernel", "ye_sys_exit"}} {
		if !strings.Contains(modules, t.module) || gone(t.prog) || (t.module == "network" && a.port == 0) || (t.module == "kernel" && !a.memfd) {
			continue
		}
		if !seen[t.module] {
			return false
		}
	}
	return true
}

// liveTest looks for one event per module. Without a sensor on the host it runs one for a
// few seconds in a private directory; with one already running it tests that one.
func (d *doctor) liveTest() {
	switch {
	case !d.o.live:
		d.add("skip", "live test", "not asked for (--no-live)", "")
		return
	case d.otherPid != 0:
		d.liveRunning()
		return
	case !d.priv || !d.canLoad && !d.procOnly:
		d.add("skip", "live test", "needs root and programs that load", "")
		return
	}
	// A sensor of our own, for a few seconds: this binary, the same ye-kern, a private output
	// directory, and a heartbeat interval so long that only the start and stop heartbeats are
	// written. Its environment is empty, and its stderr goes to a file in case it fails.
	tmp, err := os.MkdirTemp("", "yelloweye-doctor-")
	if err != nil {
		d.add("skip", "live test", "no temporary directory: "+err.Error(), "")
		return
	}
	defer os.RemoveAll(tmp)
	events := filepath.Join(tmp, "events")
	errFile, _ := os.Create(filepath.Join(tmp, "stderr"))
	args := []string{"--kern", d.o.kern, "--out-dir", events, "--heartbeat", "1h", "--modules", normModules(d.o.modules), "--log-level", "warn"}
	if len(d.o.kernArgs) > 0 {
		args = append(args, "--kern-args", strings.Join(d.o.kernArgs, " "))
	}
	if d.o.procfs != "" {
		args = append(args, "--procfs", d.o.procfs)
	}
	if d.procOnly {
		args = append(args, "--fallback")
	}
	c := exec.Command(d.o.self, args...)
	c.Env = []string{}
	c.Stderr = errFile
	if err := c.Start(); err != nil {
		d.add("fail", "live test", "cannot start the sensor: "+err.Error(), "")
		return
	}
	exited := make(chan error, 1)
	go func() { exited <- c.Wait() }()
	started := false
	// The start heartbeat is written once the startup snapshot is in: a second on most machines, and
	// much longer on a small one that is still busy with its own start.
	const patience = 45 // seconds
	gaveUp := true
	for i := 0; i < patience*10 && !started; i++ {
		select {
		case <-exited:
			i, gaveUp = patience*10, false
		case <-time.After(100 * time.Millisecond):
			started = hasEvent(readEvents(events, nil, "SensorHeartbeat"), "SensorHeartbeat", nil)
		}
	}
	if !started {
		c.Process.Kill()
		msg, _ := os.ReadFile(filepath.Join(tmp, "stderr"))
		first := strings.SplitN(strings.TrimSpace(string(msg)), "\n", 2)[0]
		if gaveUp {
			first = strings.TrimSpace(fmt.Sprintf("no start heartbeat after %d seconds. %s", patience, first))
		}
		d.add("fail", "live test", "the sensor did not start: "+first, "the lines above name the cause; '"+d.o.self+" --debug' shows every step")
		return
	}
	// Act, give the events time to arrive, stop the sensor in order, and read what it wrote.
	a := d.act(tmp)
	time.Sleep(1500 * time.Millisecond)
	c.Process.Signal(syscall.SIGTERM)
	select {
	case <-exited:
	case <-time.After(8 * time.Second):
		c.Process.Kill()
		d.add("warn", "live test", "the sensor did not stop within 8 s of SIGTERM and was killed", "")
	}
	evs := readEvents(events, nil, append(a.texts(), "SensorHeartbeat")...)
	gone := func(prog string) bool {
		if d.procOnly {
			return prog != "ye_exec" // process events come another way
		}
		return d.kern != nil && d.kern.gone(prog)
	}
	d.judge(a, a.seen(evs), gone, "")
	d.measuredPidNs(a.kernelPid(evs))
	if !hasEvent(evs, "SensorHeartbeat", func(e map[string]any) bool { return strings.Contains(evStr(e, "AdditionalFields"), `"Reason":"stop"`) }) {
		d.add("warn", "live test: stop", "the sensor wrote no stop heartbeat", "")
	}
}

// heartbeatFinding turns a sensor's heartbeat event into the doctor's finding about it: ok,
// or a warning when the heartbeat is old, reports loss or failed self-checks, or says the
// sensor runs degraded. missing is nil for a heartbeat from before ProgramsMissing existed.
func heartbeatFinding(last map[string]any, now time.Time) (status, detail, fix string, missing func(prog string) bool, ok bool) {
	var hb map[string]any
	if json.Unmarshal([]byte(evStr(last, "AdditionalFields")), &hb) != nil || hb == nil {
		return "", "", "", nil, false
	}
	str := func(k string) string { s, _ := hb[k].(string); return s }
	num := func(k string) int64 { f, _ := hb[k].(float64); return int64(f) }
	age := "at an unknown time"
	status = "ok"
	var notes []string
	if t, err := time.Parse(time.RFC3339Nano, evStr(last, "TimeGenerated")); err == nil {
		secs := int64(now.Sub(t).Seconds())
		age = fmt.Sprintf("%d s ago", secs)
		if secs > 600 {
			status = "warn"
			notes = append(notes, "no heartbeat for more than ten minutes")
		}
	}
	if str("ProgramsMissing") != "" || str("ModulesMissing") != "" || str("Snapshot") == "unavailable" {
		status = "warn"
		notes = append(notes, "it runs degraded")
	}
	if num("SelfChecksFailed") > 0 || num("KernelDropped") > 0 || num("OutputErrors") > 0 || num("DecodeErrors") > 0 {
		status = "warn"
		notes = append(notes, "it reports loss or failed self-checks")
	}
	gone := str("ProgramsMissing")
	if _, has := hb["ProgramsMissing"]; has {
		have := "," + gone + ","
		missing = func(prog string) bool {
			return strings.Contains(have, ","+prog+",") || prog != "ye_exec" && strings.Contains(have, ",bpf,") // process events come without BPF too
		}
	}
	if gone == "" {
		gone = "none"
	}
	detail = fmt.Sprintf("%s (%s): up %d s, modules %s, programs missing %s, snapshot %s, self-check %s (failed %d), written %d, kernel dropped %d, output errors %d",
		age, plainText(str("Reason"), 20), num("UptimeSec"), plainText(str("Modules"), 60), plainText(gone, 120), plainText(str("Snapshot"), 20),
		plainText(str("SelfCheck"), 30), num("SelfChecksFailed"), num("Written"), num("KernelDropped"), num("OutputErrors"))
	return status, detail, strings.Join(notes, "; "), missing, true
}

// plainText keeps what the doctor prints from a file to printable ASCII of a sane length:
// the heartbeat is the sensor's own, but the file it is read from is only a file.
func plainText(s string, max int) string {
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s) && len(b) < max; i++ {
		c := s[i]
		if c < 0x20 || c > 0x7e {
			c = '?'
		}
		b = append(b, c)
	}
	return string(b)
}

// liveRunning tests the sensor that is already running, through the files it writes: its
// last heartbeat, and then the same marked actions as above.
func (d *doctor) liveRunning() {
	dir := d.o.outDir
	if dir == "" {
		d.add("skip", "live test", "a sensor is running and --out-dir is empty: its files are what this test reads", "")
		return
	}
	if d.filesShaped {
		d.add("skip", "live test", "a sensor is running and its configuration gives the files another form than the one this test reads", "")
		return
	}
	before := eventSizes(dir)
	if before == nil {
		d.add("skip", "live test", "a sensor is running, but "+dir+" cannot be read by this account",
			"run the doctor as root, or as a member of the group that owns the directory (yelloweye-logreaders)")
		return
	}
	if len(before) == 0 {
		d.add("warn", "running sensor: output", fmt.Sprintf("a sensor is running (pid %d) and %s has no events file", d.otherPid, dir),
			"give the doctor the --out-dir the sensor writes to; if this is it, the sensor's own log says why it does not write: journalctl -u yelloweyed -n 30")
		return
	}
	// Its own account of itself: the last heartbeat, from the end of the newest file.
	names := make([]string, 0, len(before))
	for name := range before {
		names = append(names, name)
	}
	sort.Strings(names)
	newest := names[len(names)-1]
	tail := map[string]int64{}
	for _, name := range names {
		tail[name] = before[name] // skip the older files altogether
	}
	if tail[newest] = before[newest] - 8<<20; tail[newest] < 0 {
		tail[newest] = 0
	}
	gone := func(prog string) bool { return d.kern != nil && d.kern.gone(prog) }
	found := false
	// The last event that is a heartbeat, not the last line that mentions one: a command line
	// may contain the word.
	beats := readEvents(dir, tail, "SensorHeartbeat")
	for i := len(beats) - 1; i >= 0 && !found; i-- {
		if beats[i]["ActionType"] != "SensorHeartbeat" {
			continue
		}
		if status, detail, fix, missing, ok := heartbeatFinding(beats[i], time.Now()); ok {
			found = true
			d.add(status, "running sensor: heartbeat", detail, fix)
			if missing != nil { // what the running sensor itself says is not loaded
				gone = missing
			}
		}
	}
	if !found {
		d.add("info", "running sensor: heartbeat", "none in the last 8 MiB of "+filepath.Base(newest), "")
	}
	tmp, err := os.MkdirTemp("", "yelloweye-doctor-")
	if err != nil {
		d.add("skip", "live test", "no temporary directory: "+err.Error(), "")
		return
	}
	defer os.RemoveAll(tmp)
	a := d.act(tmp)
	wait := d.o.wait
	if wait == 0 {
		wait = 6 * time.Second // the sensor writes within a second
	}
	var seen map[string]bool
	var evs []map[string]any
	for end := time.Now().Add(wait); ; {
		time.Sleep(100 * time.Millisecond)
		evs = readEvents(dir, before, a.texts()...)
		seen = a.seen(evs)
		if allSeen(seen, a, normModules(d.o.modules), gone) || time.Now().After(end) {
			break
		}
	}
	d.judge(a, seen, gone, fmt.Sprintf(" in %s, through the running sensor (pid %d)", dir, d.otherPid))
	d.measuredPidNs(a.kernelPid(evs))
}

// defaultConfig is where install.sh puts the configuration file and the unit reads it.
const defaultConfig = "/etc/yelloweye/yelloweyed.json"

// checkConfig reads the configuration file the way a start does.
func (d *doctor) checkConfig() {
	p := d.o.config
	if p == "" {
		p = d.path(defaultConfig)
		if _, err := os.Lstat(p); err != nil {
			return // no file: the built-in settings
		}
	}
	st, err := loadSettings(p)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			d.add("warn", "configuration", err.Error(), "the sensor starts with its built-in settings and says \"Config\":\"missing\" in every heartbeat")
			return
		}
		if errors.Is(err, os.ErrPermission) {
			d.add("skip", "configuration", err.Error(), "run the doctor as root to have it checked")
			return
		}
		d.add("fail", "configuration", err.Error(), "the sensor does not start with a mistake in its configuration. '"+d.o.self+" --config "+p+" --check-config' checks it by itself")
		return
	}
	d.o.sw, d.filesShaped = st.sw, st.shapeFor("files") != nil
	d.add("ok", "configuration", p+" (profile "+st.sw.profile+", "+st.source+")", "")
}

// runDoctor makes the checks in an order in which each can use what the earlier ones found,
// prints the report as a table or as JSON and returns the exit code: 0 ready, 3 can run with
// warnings, 1 cannot run as it is.
func runDoctor(o doctorOpts) int {
	if o.out == nil {
		o.out = os.Stdout
	}
	// Outside tests nothing is replaced: ask the kernel who we are.
	if o.runKern == nil && o.root == "" {
		o.euid = -1
	}
	if o.auditing == nil {
		o.auditing = askAuditing
	}
	d := &doctor{o: o}
	d.findSensor()
	d.checkKernel()
	d.checkBTF()
	d.checkLockdown()
	d.checkPrivileges()
	d.checkPidNs()
	d.checkConfig()
	d.checkLoader()
	d.checkAuditing()
	d.checkOutDir()
	d.checkSyslog()
	d.checkHost()
	d.liveTest()

	fails, warns := 0, 0
	for _, f := range d.f {
		switch f.Status {
		case "fail":
			fails++
		case "warn":
			warns++
		}
	}
	result, code := "ready", 0
	switch {
	case fails > 0:
		result, code = "cannot run as it is", 1
	case warns > 0:
		result, code = "can run, with the warnings above", 3
	}
	if o.json {
		b, _ := json.Marshal(map[string]any{"version": sensorVersion, "findings": d.f, "result": result, "exit": code})
		fmt.Fprintln(o.out, string(b))
		return code
	}
	fmt.Fprintf(o.out, "yelloweyed %s doctor\n", sensorVersion)
	for _, f := range d.f {
		tag := map[string]string{"ok": "ok", "info": "info", "warn": "WARN", "fail": "FAIL", "skip": "skip"}[f.Status]
		fmt.Fprintf(o.out, "  %-5s %-22s %s\n", tag, f.Check, f.Detail)
		if f.Fix != "" {
			fmt.Fprintf(o.out, "        %-22s -> %s\n", "", f.Fix)
		}
	}
	fmt.Fprintf(o.out, "result: %s (%d failed, %d warnings)\n", result, fails, warns)
	return code
}
