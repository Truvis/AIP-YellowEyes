// doctor_test.go: "yelloweyed --doctor" against hosts that are made of files. fakeHost writes
// the files the doctor reads (/proc, /sys and /etc under a temporary root) and puts a function
// in the place of ye-kern, so that every finding can be provoked without the kernel or the
// privileges it is about.

package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// TestKernelVersion: the release strings of real distributions give major and minor. Anything
// else is reported as not understood, without a panic and without a guess.
func TestKernelVersion(t *testing.T) {
	for _, c := range []struct {
		in           string
		major, minor int
		ok           bool
	}{
		{"6.18.44-fc-v726", 6, 18, true}, {"5.15.0-25-generic", 5, 15, true}, {"4.18.0-553.el8_10.x86_64", 4, 18, true},
		{"7.0.0-14-generic", 7, 0, true}, {"5.10-rc1", 5, 10, true}, {"6.12", 6, 12, true},
		{"", 0, 0, false}, {"linux", 0, 0, false}, {"5", 0, 0, false}, {"x.y.z", 0, 0, false}, {"999999999999999999999.1", 0, 0, false}, {"5.-1", 0, 0, false},
	} {
		major, minor, ok := kernelVersion(c.in)
		if major != c.major || minor != c.minor || ok != c.ok {
			t.Errorf("kernelVersion(%q) = %d, %d, %v", c.in, major, minor, ok)
		}
	}
}

// fakeHost builds the files the doctor reads and returns options that point at them.
func fakeHost(t *testing.T, files map[string]string) doctorOpts {
	t.Helper()
	root := t.TempDir()
	base := map[string]string{
		"/sys/kernel/btf/vmlinux":       "btf",
		"/sys/kernel/security/lockdown": "none [integrity] confidentiality",
		"/proc/1/comm":                  "systemd",
		"/proc/1/cgroup":                "0::/init.scope",
		"/proc/self/ns/pid":             "->pid:[4026531836]", // "->": a link to that
	}
	for k, v := range files {
		base[k] = v
		if cmd := strings.Replace(k, "/comm", "/cmdline", 1); cmd != k && files[cmd] == "" {
			base[cmd] = "/usr/local/libexec/yelloweye/" + v + "\x00--config\x00/etc/yelloweye/yelloweyed.json\x00"
		}
	}
	for name, content := range base {
		if content == "-" { // absent on this host
			continue
		}
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if strings.HasPrefix(content, "->") {
			if err := os.Symlink(content[2:], p); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	kern := filepath.Join(t.TempDir(), "ye-kern")
	if err := os.WriteFile(kern, []byte("#!/bin/true\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "events")
	if err := os.Mkdir(out, 0o750); err != nil {
		t.Fatal(err)
	}
	return doctorOpts{root: root, release: "6.8.0-31-generic", euid: 0, capEff: 1<<capBPF | 1<<capPerfmon, kern: kern, outDir: out, nofile: 1024,
		modules: "process,file,network,kernel", self: "/x/yelloweyed", json: true, live: false,
		runKern:  func(...string) ([]byte, int, error) { return []byte(kernReady), 0, nil },
		auditing: func() (bool, error) { t.Error("nobody asked for logons"); return false, nil }}
}

const kernReady = `{"kern":"0.4.0","abi":4,"release":"6.8.0","machine":"x86_64","lockdown":"integrity","btf":true,"loaded":true,"snapshot":"full",
"modules_active":"process,file,network,kernel","result":"ready","hint":"","programs":{"ye_exec":{"ok":true,"reason":""},"ye_kmod":{"ok":false,"reason":"kernel has no module support"}}}`

// diagnose runs the doctor with JSON output and returns the findings by the name of the check,
// and the exit code. It also checks that the exit code in the JSON is the one returned.
func diagnose(t *testing.T, o doctorOpts) (map[string]finding, int) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "out")
	if err != nil {
		t.Fatal(err)
	}
	o.out = f
	code := runDoctor(o)
	f.Close()
	b, _ := os.ReadFile(f.Name())
	var res struct {
		Findings []finding `json:"findings"`
		Exit     int       `json:"exit"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(b), &res); err != nil {
		t.Fatalf("the doctor's JSON does not parse: %v\n%s", err, b)
	}
	if res.Exit != code {
		t.Errorf("exit %d in the JSON, %d returned", res.Exit, code)
	}
	by := map[string]finding{}
	for _, x := range res.Findings {
		by[x.Check] = x
	}
	return by, code
}

// The loader is asked about what the configuration switches on, and about nothing else.
func TestDoctorAsksForWhatIsOn(t *testing.T) {
	o := fakeHost(t, nil)
	var asked []string
	o.runKern = func(a ...string) ([]byte, int, error) { asked = a; return []byte(kernReady), 0, nil }
	o.sw = mustBuild(t, `{"events": {"ConnectionSuccess.Udp": false, "DnsQuery": false}}`).sw
	diagnose(t, o)
	i := slices.Index(asked, "--kinds")
	if i < 0 {
		t.Fatalf("asked without --kinds: %v", asked)
	}
	n, err := strconv.ParseUint(asked[i+1], 10, 64)
	if err != nil || n&(1<<YE_K_UDP|1<<YE_K_DNS) != 0 || n&(1<<YE_K_TCP_CONNECT) == 0 {
		t.Errorf("asked for the kinds %x", n)
	}
}

// What the doctor says about a kernel's version: a kernel before 5.8 may have the backports, and
// one before 5.18 gives less at start.
func TestDoctorKernelVersions(t *testing.T) {
	for rel, want := range map[string][2]string{
		"4.18.0-553.el8_10.x86_64": {"info", "with backports"}, "5.7.19-generic": {"info", "with backports"},
		"5.8.0-63-generic": {"ok", "before 5.18"}, "5.18.0-1-generic": {"ok", "Linux 5.18.0-1-generic"}, "7.0.1": {"ok", "Linux 7.0.1"},
	} {
		o := fakeHost(t, nil)
		o.release = rel
		by, _ := diagnose(t, o)
		if f := by["kernel"]; f.Status != want[0] || !strings.Contains(f.Detail, want[1]) {
			t.Errorf("%s: %+v, want %v", rel, f, want)
		}
	}
}

// TestDoctorFindings: first a host where everything is in order (exit 0, every check ok, the
// live test skipped because it was not asked for). Then one case per thing that can be wrong.
// Each case changes one file, or one answer of ye-kern, and names the check that has to report
// it, its status, a word the fix has to contain, and the exit code.
func TestDoctorFindings(t *testing.T) {
	// A host where everything is in order: no failure, no warning, exit 0.
	by, code := diagnose(t, fakeHost(t, nil))
	if code != 0 {
		t.Fatalf("a healthy host got exit %d: %+v", code, by)
	}
	for _, check := range []string{"kernel", "kernel BTF", "lockdown", "privileges", "loader", "kernel programs", "output directory", "service manager"} {
		if by[check].Status != "ok" {
			t.Errorf("healthy host: %s is %q (%s)", check, by[check].Status, by[check].Detail)
		}
	}
	if by["live test"].Status != "skip" {
		t.Errorf("the live test was not skipped when not asked for: %+v", by["live test"])
	}

	type want struct {
		check, status, inFix string
		exit                 int
	}
	procOnly := func(o *doctorOpts) {
		o.runKern = func(...string) ([]byte, int, error) {
			return []byte(`{"kern":"0.4.0","abi":4,"result":"proc_only","missing":["ye_exec"],"programs":{"ye_exec":{"ok":false,"reason":"no ring buffer"}}}`), 3, nil
		}
	}
	cases := []struct {
		name  string
		setup func(o *doctorOpts)
		files map[string]string
		want  want
	}{
		{"no BTF", nil, map[string]string{"/sys/kernel/btf/vmlinux": "-"}, want{"kernel BTF", "fail", "CONFIG_DEBUG_INFO_BTF", 1}},
		{"lockdown confidentiality", nil, map[string]string{"/sys/kernel/security/lockdown": "none integrity [confidentiality]"}, want{"lockdown", "warn", "integrity mode", 3}},
		{"lockdown unreadable", nil, map[string]string{"/sys/kernel/security/lockdown": "-"}, want{"lockdown", "info", "", 0}},
		{"old kernel", func(o *doctorOpts) { o.release = "5.4.0-26-generic" }, nil, want{"kernel", "info", "", 0}},
		{"kernel 5.10", func(o *doctorOpts) { o.release = "5.10.0-8-amd64" }, nil, want{"kernel", "ok", "", 0}},
		{"kernel 5.15", func(o *doctorOpts) { o.release = "5.15.0-25-generic" }, nil, want{"kernel", "ok", "", 0}},
		{"no privilege", func(o *doctorOpts) { o.euid, o.capEff = 1000, 0 }, nil, want{"privileges", "warn", "as root", 3}},
		{"one capability", func(o *doctorOpts) { o.euid, o.capEff = 994, 1<<capBPF }, nil, want{"privileges", "warn", "as root", 3}},
		{"CAP_SYS_ADMIN is enough", func(o *doctorOpts) { o.euid, o.capEff = 0, 1<<capSysAdmin }, nil, want{"privileges", "ok", "", 0}},
		{"loader missing", func(o *doctorOpts) { o.kern = "/nonexistent/ye-kern" }, nil, want{"loader", "fail", "build.sh", 1}},
		{"loader writable by others", func(o *doctorOpts) { os.Chmod(o.kern, 0o777) }, nil, want{"loader", "fail", "chown root:root and chmod 0755", 1}},
		{"loader is a directory", func(o *doctorOpts) { o.kern = filepath.Dir(o.kern) }, nil, want{"loader", "fail", "the ye-kern program itself", 1}},
		{"loader from another build", func(o *doctorOpts) {
			o.runKern = func(...string) ([]byte, int, error) {
				return []byte(strings.Replace(kernReady, `"abi":4`, `"abi":9`, 1)), 0, nil
			}
		}, nil, want{"loader", "fail", "same build", 1}},
		{"loader prints garbage", func(o *doctorOpts) {
			o.runKern = func(...string) ([]byte, int, error) { return []byte("Segmentation fault"), 139, nil }
		}, nil,
			want{"loader", "fail", "SHA256SUMS", 1}},
		{"degraded", func(o *doctorOpts) {
			o.runKern = func(...string) ([]byte, int, error) {
				return []byte(`{"kern":"0.4.0","abi":4,"loaded":true,"snapshot":"lite","modules_active":"process,network","result":"degraded","missing":["ye_sys_exit"],
				"programs":{"ye_sys_exit":{"ok":false,"reason":"the kernel has no task storage for BPF"}}}`), 3, nil
			}
		}, nil, want{"kernel programs", "warn", "ActionsMissing", 3}},
		{"cannot run", func(o *doctorOpts) {
			o.runKern = func(...string) ([]byte, int, error) {
				return []byte(`{"kern":"0.4.0","abi":4,"result":"cannot_run","hint":"use another collector","programs":{"ye_exec":{"ok":false,"reason":"no ring buffer"}}}`), 12, nil
			}
		}, nil, want{"kernel programs", "fail", "use another collector", 1}},
		{"only the fallback is possible", procOnly, nil, want{"kernel programs", "fail", "--fallback", 1}},
		{"only the fallback is possible, and it was asked for", func(o *doctorOpts) { procOnly(o); o.fallback = true }, nil, want{"kernel programs", "warn", "process events", 3}},
		{"no BTF and the fallback", func(o *doctorOpts) { o.fallback = true }, map[string]string{"/sys/kernel/btf/vmlinux": "-"}, want{"kernel BTF", "info", "", 0}},
		{"audit messages cannot be read", func(o *doctorOpts) {
			o.runKern = func(...string) ([]byte, int, error) {
				return []byte(strings.Replace(strings.Replace(kernReady, `"result":"ready"`, `"result":"degraded"`, 1), `"missing":[]`, `"missing":["audit"]`, 1)), 3, nil
			}
		}, nil, want{"kernel programs", "warn", "ActionsMissing", 3}},
		{"a configuration that is right", nil, map[string]string{defaultConfig: `{"profile": "minimal"}`}, want{"configuration", "ok", "", 0}},
		{"a mistake in the configuration", nil, map[string]string{defaultConfig: `{"profil": "minimal"}`}, want{"configuration", "fail", "--check-config", 1}},
		{"not loaded", func(o *doctorOpts) {
			o.runKern = func(...string) ([]byte, int, error) {
				return []byte(`{"kern":"0.4.0","abi":4,"result":"not_verified"}`), 10, nil
			}
		}, nil, want{"kernel programs", "warn", "as root", 3}},
		{"output directory open to others", func(o *doctorOpts) { os.Chmod(o.outDir, 0o777) }, nil, want{"output directory", "fail", "chmod 0750", 1}},
		{"output directory writable by its group", func(o *doctorOpts) { os.Chmod(o.outDir, 0o770) }, nil, want{"output directory", "fail", "chmod 0750", 1}},
		{"output directory is a symlink", func(o *doctorOpts) { os.Remove(o.outDir); os.Symlink("/tmp", o.outDir) }, nil, want{"output directory", "fail", "symlink", 1}},
		{"output directory is a file", func(o *doctorOpts) { os.Remove(o.outDir); os.WriteFile(o.outDir, nil, 0o600) }, nil, want{"output directory", "fail", "", 1}},
		{"output directory not there yet", func(o *doctorOpts) { os.Remove(o.outDir) }, nil, want{"output directory", "info", "", 0}},
		{"output directory without a parent", func(o *doctorOpts) { o.outDir = "/nonexistent-parent/events" }, nil, want{"output directory", "fail", "create", 1}},
		{"file output off", func(o *doctorOpts) { o.outDir = "" }, nil, want{"output directory", "info", "", 0}},
		{"no systemd", nil, map[string]string{"/proc/1/comm": "init"}, want{"service manager", "info", "setpriv", 0}},
		{"SELinux enforcing", nil, map[string]string{"/sys/fs/selinux/enforce": "1"}, want{"SELinux", "info", "ausearch", 0}},
		{"container", nil, map[string]string{"/proc/1/cgroup": "0::/kubepods/besteffort/pod1"}, want{"container", "warn", "host", 3}},
		{"bad syslog target", func(o *doctorOpts) { o.syslog = "pipe:/x" }, nil, want{"syslog target", "fail", "", 1}},
		{"syslog target absent", func(o *doctorOpts) { o.syslog = "unixgram:/nonexistent/log" }, nil, want{"syslog target", "warn", "starts anyway", 3}},
		{"sensor already running", nil, map[string]string{"/proc/4242/comm": "ye-kern", "/proc/4242/status": "Name:\tye-kern\nPPid:\t1540\n"}, want{"running sensor", "info", "", 0}},
		{"a sensor that is ending", nil, map[string]string{"/proc/4242/comm": "yelloweyed", "/proc/4242/cmdline": "\n"}, want{"running sensor", "", "", 0}},
		{"a loader whose sensor has ended", nil, map[string]string{"/proc/4242/comm": "ye-kern", "/proc/4242/status": "Name:\tye-kern\nPPid:\t1\nPPid:\t0\n"}, want{"running sensor", "", "", 0}},
		{"a loader whose parent's number begins with 1", nil, map[string]string{"/proc/4242/comm": "ye-kern", "/proc/4242/status": "PPid:\t15\n"}, want{"running sensor", "info", "", 0}},
		{"another doctor", nil, map[string]string{"/proc/4242/comm": "yelloweyed", "/proc/4242/cmdline": "yelloweyed\x00--json\x00-doctor=true\x00"}, want{"running sensor", "", "", 0}},
		{"a sensor with its events in a directory called check", nil, map[string]string{"/proc/4242/comm": "yelloweyed", "/proc/4242/cmdline": "yelloweyed\x00--out-dir\x00check\x00"}, want{"running sensor", "info", "", 0}},
		{"descriptor limit too low", func(o *doctorOpts) { o.nofile = 20 }, nil, want{"open file limit", "warn", "ulimit -n", 3}},
		{"descriptor limit as usual", func(o *doctorOpts) { o.nofile = 1024 }, nil, want{"open file limit", "", "", 0}},
		{"no startup snapshot", func(o *doctorOpts) {
			o.runKern = func(...string) ([]byte, int, error) {
				return []byte(`{"kern":"0.4.0","abi":4,"loaded":true,"snapshot":"unavailable","modules_active":"process,file,network,kernel","result":"degraded","missing":[],"programs":{}}`), 3, nil
			}
		}, nil, want{"kernel programs", "warn", "Snapshot", 3}},
	}
	for _, c := range cases {
		o := fakeHost(t, c.files)
		if c.setup != nil {
			c.setup(&o)
		}
		by, code := diagnose(t, o)
		got := by[c.want.check]
		if got.Status != c.want.status || code != c.want.exit || !strings.Contains(got.Fix, c.want.inFix) {
			t.Errorf("%s: %q is %q with exit %d (want %q, exit %d, fix containing %q); detail %q, fix %q",
				c.name, c.want.check, got.Status, code, c.want.status, c.want.exit, c.want.inFix, got.Detail, got.Fix)
		}
	}
}

// --syslog unixgram:/dev/log on a host with systemd is journald's socket. The doctor says what
// that means, and warns where the queue journald forwards through is shorter than systemd makes
// it: with the kernel's 10, a syslog daemon that is busy for a moment loses messages (measured
// under systemd 255: 10 of 56 events of a quiet run; results/v7).
func TestDoctorJournaldSocket(t *testing.T) {
	cases := []struct {
		name, qlen, target string
		note, warn         bool
	}{
		{"/dev/log on a host booted by systemd", "512\n", "/dev/log", true, false},
		{"/dev/log with the kernel's own queue length", "10\n", "/dev/log", true, true},
		{"journald's socket by its own name", "10", "/run/systemd/journal/dev-log", true, true},
		{"a longer queue than systemd's", "1024", "/dev/log", true, false},
		{"a socket that is not journald's", "10", "/run/other.sock", false, false},
		{"the sysctl cannot be read", "-", "/dev/log", true, false},
		{"the sysctl is not a number", "many", "/dev/log", true, false},
	}
	for _, c := range cases {
		o := fakeHost(t, map[string]string{"/proc/sys/net/unix/max_dgram_qlen": c.qlen})
		jd := filepath.Join(o.root, "run/systemd/journal/dev-log")
		if len(jd) > 100 {
			t.Skipf("the temporary directory is too long for a unix socket path: %s", jd)
		}
		if err := os.MkdirAll(filepath.Dir(jd), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(filepath.Join(o.root, "dev"), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, sock := range []string{jd, filepath.Join(o.root, "run/other.sock")} {
			l, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
		}
		if err := os.Symlink("../run/systemd/journal/dev-log", filepath.Join(o.root, "dev/log")); err != nil {
			t.Fatal(err)
		}
		o.syslog = "unixgram:" + filepath.Join(o.root, c.target)
		by, code := diagnose(t, o)
		target, queue := by["syslog target"], by["syslog queue"]
		if target.Status != "ok" || strings.Contains(target.Detail, "journald's socket") != c.note {
			t.Errorf("%s: syslog target is %q, %q; want ok and the note on journald: %v", c.name, target.Status, target.Detail, c.note)
		}
		wantExit := 0
		if c.warn {
			wantExit = 3
		}
		if (queue.Status == "warn") != c.warn || code != wantExit {
			t.Errorf("%s: syslog queue is %q (%s), exit %d; want a warning: %v, exit %d", c.name, queue.Status, queue.Detail, code, c.warn, wantExit)
		}
		if c.warn && (!strings.Contains(queue.Detail, "is "+strings.TrimSpace(c.qlen)+" here") || !strings.Contains(queue.Detail, "has 512") || !strings.Contains(queue.Fix, "section 6")) {
			t.Errorf("%s: the warning does not give the value found, systemd's value and where to read on: %q, %q", c.name, queue.Detail, queue.Fix)
		}
		if !c.warn && queue.Status != "" {
			t.Errorf("%s: a finding on the queue that should not be there: %+v", c.name, queue)
		}
	}
}

// On a kernel where a program cannot run, the doctor says which event types will not arrive,
// and a program the host has no use for (no module support) is not among the reasons.
func TestDoctorDegradedNamesEventTypes(t *testing.T) {
	o := fakeHost(t, nil)
	o.runKern = func(...string) ([]byte, int, error) {
		return []byte(`{"kern":"0.4.0","abi":4,"loaded":true,"snapshot":"lite","modules_active":"process,file,kernel","result":"degraded","missing":["ye_tcp_state"],
		"programs":{"ye_tcp_state":{"ok":false,"reason":"the kernel offers no inet_sock_set_state tracepoint to BPF"},"ye_kmod":{"ok":false,"reason":"kernel has no module support"}}}`), 3, nil
	}
	by, code := diagnose(t, o)
	got := by["kernel programs"]
	if code != 3 || got.Status != "warn" || !strings.Contains(got.Detail, "ye_tcp_state: the kernel offers no inet_sock_set_state") ||
		!strings.Contains(got.Detail, "will not arrive: ConnectionSuccess,ConnectionFailed,ListeningConnectionCreated") || strings.Contains(got.Detail, "ye_kmod") ||
		strings.Contains(got.Detail, "InboundConnectionAccepted") {
		t.Fatalf("exit %d, %+v", code, got)
	}
	// Only the network module was asked for and the syscall program is the one missing: of
	// that module, accepted connections are what is lost.
	o.modules = "process,network"
	o.runKern = func(...string) ([]byte, int, error) {
		return []byte(`{"kern":"0.4.0","abi":4,"loaded":true,"snapshot":"full","modules_active":"process,network","result":"degraded","missing":["ye_sys_exit"],
		"programs":{"ye_sys_exit":{"ok":false,"reason":"the kernel has no task storage for BPF"}}}`), 3, nil
	}
	by, _ = diagnose(t, o)
	if got := by["kernel programs"]; !strings.HasSuffix(got.Detail, "will not arrive: ListeningConnectionCreated.Udp,InboundConnectionAccepted") {
		t.Fatalf("%+v", got)
	}
}

// With a sensor already running the doctor tests that one: it reports the sensor's last
// heartbeat and looks for its own marked actions in the files the sensor writes, reading only
// what was written after it began and only lines that carry its mark.
func TestDoctorTestsTheRunningSensor(t *testing.T) {
	mark := fmt.Sprintf("doctor-%d", os.Getpid())
	now := time.Now().UTC().Format(time.RFC3339Nano)
	ev := func(action, extra string) string {
		return fmt.Sprintf(`{"TimeGenerated":%q,"ActionType":%q%s}`+"\n", now, action, extra)
	}
	beat := func(af string) string {
		return ev("SensorHeartbeat", fmt.Sprintf(`,"AdditionalFields":%q`, af))
	}
	const healthy = `{"Reason":"interval","UptimeSec":120,"Modules":"process,file,network,kernel","ModulesMissing":"","ProgramsMissing":"","ActionsMissing":"","Snapshot":"full","SelfCheck":"file:ok","SelfChecksFailed":0,"Written":7,"KernelDropped":0,"OutputErrors":0}`
	someoneElse := ev("ProcessCreated", `,"ProcessCommandLine":"mysql -pHunter2 not the doctor's business"`)
	own := ev("ProcessCreated", `,"ProcessCommandLine":"yelloweyed --version --kern `+mark+`"`) +
		ev("FileCreated", `,"FileName":"`+mark+`.txt"`) + ev("FileDeleted", `,"FileName":"`+mark+`.txt"`) + ev("MemfdCreated", `,"FileName":"memfd:`+mark+`"`)

	setup := func(t *testing.T, first string, later string) doctorOpts {
		o := fakeHost(t, map[string]string{"/proc/4242/comm": "yelloweyed"})
		o.live, o.wait, o.modules = true, 1500*time.Millisecond, "process,file,kernel"
		file := filepath.Join(o.outDir, "events-2026112308.json")
		if err := os.WriteFile(file, []byte(first), 0o640); err != nil {
			t.Fatal(err)
		}
		if later != "" { // the running sensor writes a moment after the doctor has acted
			go func() {
				time.Sleep(300 * time.Millisecond)
				f, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
				if err == nil {
					f.WriteString(later)
					f.Close()
				}
			}()
		}
		return o
	}

	// A later event that only mentions a heartbeat in its command line is not one.
	decoy := ev("ProcessCreated", `,"ProcessCommandLine":"echo SensorHeartbeat","AdditionalFields":"{\"Reason\":\"decoy\",\"KernelDropped\":99}"`)
	by, code := diagnose(t, setup(t, someoneElse+beat(healthy)+decoy, someoneElse+own))
	if code != 0 {
		t.Fatalf("exit %d: %+v", code, by)
	}
	if hb := by["running sensor: heartbeat"]; hb.Status != "ok" || !strings.Contains(hb.Detail, "(interval): up 120 s, modules process,file,network,kernel, programs missing none, snapshot full") {
		t.Errorf("heartbeat finding: %+v", hb)
	}
	for _, m := range []string{"process", "file", "kernel"} {
		if f := by["live test: "+m]; f.Status != "ok" || !strings.Contains(f.Detail, "through the running sensor (pid 4242)") {
			t.Errorf("live test %s: %+v", m, f)
		}
	}
	for check, f := range by {
		if strings.Contains(f.Detail+f.Fix, "Hunter2") || strings.Contains(f.Detail+f.Fix, "mysql") {
			t.Errorf("%s carries someone else's event: %+v", check, f)
		}
	}

	// The same actions already in the file before the doctor began do not count: it reads
	// from where the file ended. And a sensor that writes nothing new fails the test.
	by, code = diagnose(t, setup(t, own+beat(healthy), ""))
	if f := by["live test: process"]; code != 1 || f.Status != "fail" || !strings.Contains(f.Detail, "no event arrived") {
		t.Errorf("stale events were taken for new ones: exit %d, %+v", code, f)
	}

	// A degraded sensor: its own heartbeat says which program is missing; that module is
	// skipped, the heartbeat is a warning, and the rest is still tested.
	degraded := strings.Replace(strings.Replace(healthy, `"ProgramsMissing":""`, `"ProgramsMissing":"ye_sys_exit"`, 1), `"ModulesMissing":""`, `"ModulesMissing":"file,kernel"`, 1)
	by, code = diagnose(t, setup(t, beat(degraded), own))
	if hb := by["running sensor: heartbeat"]; code != 3 || hb.Status != "warn" || !strings.Contains(hb.Fix, "degraded") {
		t.Errorf("degraded heartbeat: exit %d, %+v", code, hb)
	}
	if by["live test: process"].Status != "ok" || by["live test: file"].Status != "skip" || by["live test: kernel"].Status != "skip" {
		t.Errorf("degraded live test: %+v %+v %+v", by["live test: process"], by["live test: file"], by["live test: kernel"])
	}

	// Loss or a failed self-check in the heartbeat is a warning too.
	lossy := strings.Replace(healthy, `"KernelDropped":0`, `"KernelDropped":12`, 1)
	by, code = diagnose(t, setup(t, beat(lossy), own))
	if hb := by["running sensor: heartbeat"]; code != 3 || hb.Status != "warn" || !strings.Contains(hb.Detail, "kernel dropped 12") {
		t.Errorf("lossy heartbeat: exit %d, %+v", code, hb)
	}

	// A directory without events files, although a sensor runs: the doctor says so.
	o := fakeHost(t, map[string]string{"/proc/4242/comm": "yelloweyed"})
	o.live = true
	by, code = diagnose(t, o)
	if f := by["running sensor: output"]; code != 3 || f.Status != "warn" || !strings.Contains(f.Fix, "--out-dir") {
		t.Errorf("no events file: exit %d, %+v", code, f)
	}
}

// The text form names every finding and its fix on lines a person can read.
// A kernel without BPF where install.sh has set the service up with --fallback: the doctor has to
// find that out by itself, from the running sensor or from the unit, and to judge the sensor by
// what it can do there.
func TestDoctorKnowsTheFallback(t *testing.T) {
	const cannot = `{"kern":"0.5.0","abi":4,"release":"5.4.0","machine":"x86_64","btf":false,"loaded":false,"snapshot":"full","missing":["bpf"],"modules_active":"process,kernel,logon","result":"proc_only","hint":"","programs":{"ye_exec":{"ok":false,"reason":"the kernel has no BTF"}}}`
	const dropIn = "/etc/systemd/system/yelloweyed.service.d/20-fallback.conf"
	host := func(files map[string]string) doctorOpts {
		files["/sys/kernel/btf/vmlinux"] = "-"
		o := fakeHost(t, files)
		o.modules, o.release = "process,file,network,kernel,logon", "5.4.0-216-generic"
		o.runKern = func(...string) ([]byte, int, error) { return []byte(cannot), 12, nil }
		o.auditing = func() (bool, error) { return false, nil }
		return o
	}
	if by, code := diagnose(t, host(map[string]string{})); code != 1 || by["kernel BTF"].Status != "fail" || by["kernel programs"].Status != "fail" {
		t.Errorf("nothing says --fallback: exit %d, %+v, %+v", code, by["kernel BTF"], by["kernel programs"])
	}
	for name, files := range map[string]map[string]string{
		"the running sensor": {"/proc/4242/comm": "yelloweyed", "/proc/4242/cmdline": "/usr/local/libexec/yelloweye/yelloweyed\x00--config\x00x\x00--fallback\x00"},
		"the unit":           {dropIn: "[Service]\nExecStart=\nExecStart=/x/yelloweyed --fallback\n"},
	} {
		by, code := diagnose(t, host(files))
		if code != 3 || by["kernel BTF"].Status != "info" || by["kernel programs"].Status != "warn" {
			t.Errorf("%s says --fallback: exit %d, %+v, %+v", name, code, by["kernel BTF"], by["kernel programs"])
		}
		if f := by["auditing"]; f.Status != "warn" || !strings.Contains(f.Fix, "audit=1") {
			t.Errorf("auditing off, and no program that reads the messages: %+v", f)
		}
	}
	// A sensor that runs with BPF is not judged by a drop-in that is left over.
	if by, _ := diagnose(t, host(map[string]string{dropIn: "--fallback", "/proc/4242/comm": "yelloweyed", "/proc/4242/cmdline": "yelloweyed\x00--config\x00x"})); by["kernel programs"].Status != "fail" {
		t.Errorf("the running sensor has no --fallback: %+v", by["kernel programs"])
	}
	// What the running one says it lacks is not tested: with "bpf" that is all but the processes.
	_, _, _, missing, ok := heartbeatFinding(map[string]any{"AdditionalFields": `{"ProgramsMissing":"audit,bpf"}`}, time.Now())
	if !ok || missing("ye_exec") || !missing("ye_sys_exit") || !missing("ye_tcp_state") {
		t.Error("without BPF only the process events are there")
	}
}

func TestDoctorAuditing(t *testing.T) {
	noGroup := strings.Replace(kernReady, `"result":"ready"`, `"missing":["audit"],"result":"degraded"`, 1)
	if noGroup == kernReady {
		t.Fatal("kernReady has another form")
	}
	ready := strings.Replace(kernReady, `"ye_exec":`, `"ye_audit":{"ok":true,"reason":""},"ye_exec":`, 1)
	for _, c := range []struct {
		modules, kern string
		on            bool
		err           error
		want          string
	}{
		{"process,logon", ready, false, nil, "info"}, // the program reads the messages of others, on or off; the kernel's own come only while it is on
		{"process,logon", ready, true, nil, ""},
		{"process,logon", ready, false, syscall.EPERM, ""},
		{"process", kernReady, false, nil, ""},        // no logons asked for
		{"process,logon", kernReady, true, nil, "ok"}, // no such program: it depends on the host
		{"process,logon", kernReady, false, nil, "warn"},
		{"process,logon", kernReady, false, syscall.EPERM, "skip"},
		{"process,logon", noGroup, true, nil, "warn"}, // Linux 3.10: auditing is on, and nobody but auditd hears of it
	} {
		o := fakeHost(t, nil)
		o.modules = c.modules
		o.runKern = func(...string) ([]byte, int, error) { return []byte(c.kern), 0, nil }
		o.auditing = func() (bool, error) { return c.on, c.err }
		if by, _ := diagnose(t, o); by["auditing"].Status != c.want {
			t.Errorf("%+v: %+v", c, by["auditing"])
		}
	}
}

// The directory belongs to the service's account, and it is mostly root who runs the doctor.
func TestDoctorKnowsTheAccount(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root to give a directory away")
	}
	for _, c := range []struct {
		files map[string]string
		want  string
	}{
		{map[string]string{"/etc/passwd": "root:x:0:0::/root:/bin/sh\nyelloweye:x:999:998::/nonexistent:/bin/false"}, "ok"},
		{map[string]string{"/etc/passwd": "somebody:x:999:998::/home/somebody:/bin/sh"}, "warn"},
		{nil, "warn"},
	} {
		o := fakeHost(t, c.files)
		if err := os.Chown(o.outDir, 999, 998); err != nil {
			t.Fatal(err)
		}
		if by, _ := diagnose(t, o); by["output directory"].Status != c.want {
			t.Errorf("%v: %+v", c.files, by["output directory"])
		}
	}
	o := fakeHost(t, map[string]string{"/proc/4242/comm": "yelloweyed"}) // whatever a running sensor runs as
	os.Chown(o.outDir, 999, 998)
	os.Chown(filepath.Join(o.root, "/proc/4242"), 999, 998)
	if by, _ := diagnose(t, o); by["output directory"].Status != "ok" {
		t.Errorf("the running sensor's account: %+v", by["output directory"])
	}
}

func TestDoctorText(t *testing.T) {
	o := fakeHost(t, map[string]string{"/sys/kernel/btf/vmlinux": "-"})
	o.json = false
	f, _ := os.CreateTemp(t.TempDir(), "out")
	o.out = f
	if code := runDoctor(o); code != 1 {
		t.Errorf("exit %d", code)
	}
	f.Close()
	b, _ := os.ReadFile(f.Name())
	s := string(b)
	for _, want := range []string{"yelloweyed " + sensorVersion + " doctor", "FAIL  kernel BTF", "-> the BPF programs need a kernel built with CONFIG_DEBUG_INFO_BTF=y", "result: cannot run as it is (1 failed"} {
		if !strings.Contains(s, want) {
			t.Errorf("text output lacks %q:\n%s", want, s)
		}
	}
}

// TestDirHint: the usual reasons an output directory cannot be used get a hint that says what
// to do. Other errors get none.
func TestDirHint(t *testing.T) {
	_, err := os.Stat("/nonexistent-parent/x")
	if !strings.Contains(dirHint(err), "parent directory does not exist") {
		t.Errorf("ENOENT: %q", dirHint(err))
	}
	if dirHint(nil) != "" {
		t.Error("a hint without an error")
	}
	for _, c := range []struct {
		err  error
		want string
	}{
		{fmt.Errorf("mkdir /x: %w", syscall.EACCES), "may not create or open it"}, {fmt.Errorf("mkdir /x: %w", syscall.EROFS), "read-only"},
		{fmt.Errorf("write: %w", syscall.ENOSPC), "no space left"}, {fmt.Errorf("write: %w", syscall.EINVAL), ""},
	} {
		if got := dirHint(c.err); (c.want == "") != (got == "") || !strings.Contains(got, c.want) {
			t.Errorf("%v: hint %q, want one containing %q", c.err, got, c.want)
		}
	}
}

// Running out of descriptors gets the limit and the need named, whoever reports it and
// however deep the error is wrapped; other errors get nothing added.
func TestResourceHint(t *testing.T) {
	wrapped := &os.PathError{Op: "fork/exec", Path: "/x/ye-kern", Err: syscall.EMFILE}
	for _, c := range []struct {
		args []any
		want bool
	}{
		{[]any{wrapped}, true}, {[]any{"/x/ye-kern", wrapped}, true}, {[]any{os.NewSyscallError("pipe2", syscall.ENFILE)}, true},
		{[]any{fmt.Errorf("start: %w", wrapped)}, true}, {[]any{os.ErrNotExist}, false}, {[]any{"too many open files"}, false}, {nil, false},
		{[]any{&os.PathError{Op: "open", Path: "/x", Err: syscall.EACCES}}, false},
	} {
		got := resourceHint(c.args...)
		if (got != "") != c.want || (c.want && !(strings.Contains(got, "ulimit -n") && strings.Contains(got, "LimitNOFILE") && strings.Contains(got, "about 32"))) {
			t.Errorf("resourceHint(%v) = %q, want a hint: %v", c.args, got, c.want)
		}
	}
}
