// watch.go: the files whose reading is reported (SensitiveFileRead), the controls of the
// kernel whose writing is (FileModified on /proc, /sys and the like), and the sockets of programs that
// do what they are told as root (UnixSocketConnected).
//
// Every open on the host passes the kernel programs, so what they do about this has to be one
// lookup: they compare the name of the file, or of the directory it is in, with a small table.
// What gets through is compared here with the whole path. The table is made from the patterns,
// which is why a pattern has to end in a name that is written out, or be about the files of a
// directory whose name is.
package main

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// The files with secrets that stealers and people looking for a way on read, and that few
// programs have a reason to. A star stands for anything, a slash included; a pattern that begins
// with ! is an exception. The way a pattern begins with */ makes it match in a container too.
var defaultReads = []string{
	"*/etc/shadow", "*/etc/shadow-", "*/etc/gshadow", "*/etc/gshadow-", "*/etc/security/opasswd",
	"*/etc/ssh/ssh_host_rsa_key", "*/etc/ssh/ssh_host_ecdsa_key", "*/etc/ssh/ssh_host_ed25519_key",
	"*/.ssh/id_*", "!*.pub", "*/.ssh/*.pem", "*/.gnupg/private-keys-v1.d/*",
	"*/.aws/credentials", "*/.aws/sso/cache/*", "*/.azure/msal_token_cache.json", "*/.azure/msal_token_cache.bin", "*/.azure/accessTokens.json",
	"*/.azure/service_principal_entries.json", "*/gcloud/credentials.db", "*/gcloud/access_tokens.db", "*/gcloud/application_default_credentials.json",
	"*/.kube/config", "*/etc/kubernetes/admin.conf", "*/etc/rancher/k3s/k3s.yaml", "*/kubernetes.io/serviceaccount/*/token", "*/.docker/config.json",
	"*/.vault-token", "*/.git-credentials", "*/.netrc", "*/.pgpass", "*/.my.cnf", "*/.npmrc", "*/.pypirc", "*/.config/gh/hosts.yml", "*/.terraform.d/credentials.tfrc.json",
	"*/proc/*/mem", "*/proc/*/environ", "*/proc/kcore", // the memory and the environment of other processes, the memory of the kernel
	"*/etc/krb5.keytab", "*/firefox/*/logins.json", "*/firefox/*/key4.db", "*/Login Data",
}

// The controls: where the kernel is told which program to run, what to allow, or whose memory is
// written. */mem is /proc/PID/mem, the way to change another process without ptrace.
var defaultWrites = []string{
	"*/sys/kernel/core_pattern", "*/sys/kernel/modprobe", "*/sys/kernel/hotplug", "*/kernel/uevent_helper", "*/release_agent", "*/proc/*/mem",
	"*/sys/fs/binfmt_misc/register", "*/sysrq-trigger", "*/sys/kernel/sysrq", "*/sys/kernel/randomize_va_space", "*/sys/kernel/kptr_restrict",
	"*/sys/kernel/dmesg_restrict", "*/sys/kernel/yama/ptrace_scope", "*/sys/kernel/perf_event_paranoid", "*/sys/kernel/unprivileged_bpf_disabled",
	"*/sys/kernel/unprivileged_userns_clone", "*/sys/kernel/modules_disabled", "*/sys/kernel/kexec_load_disabled", "*/sys/fs/suid_dumpable",
	"*/sys/net/ipv4/ip_forward", "*/sys/vm/nr_hugepages", "*/selinux/enforce", "*/selinux/load", "*/apparmor/.remove", "*/apparmor/.replace",
	"*/tracing/kprobe_events", "*/tracing/uprobe_events",
}

// The sockets behind which a program runs whatever it is asked to, as root: container engines, builders,
// virtual machines. Whoever can connect to one of them is as good as root on the host.
var defaultSockets = []string{
	"*/docker.sock", "*/containerd.sock", "*/crio.sock", "*/cri-dockerd.sock", "*/podman.sock", "*/buildkitd.sock", "*/libvirt-sock", "*/virtqemud-sock",
	"*/lxd/unix.socket", "*/incus/unix.socket",
}

// The file systems made of controls (statfs(2) and include/uapi/linux/magic.h), as in
// ye_is_control in yelloweye.bpf.c: proc, sysfs, cgroup, cgroup2, debugfs, tracefs, securityfs,
// selinuxfs, configfs, binfmt_misc.
var controlFS = map[uint32]bool{0x9fa0: true, 0x62656572: true, 0x27e0eb: true, 0x63677270: true, 0x64626720: true, 0x74726163: true,
	0x73636673: true, 0xf97cff8c: true, 0x62656570: true, 0x42494e4d: true}

const maxWatch = 1024 // what the kernel table holds

type watchList struct {
	read, notRead   []pattern
	write, notWrite []pattern
	sock, notSock   []pattern
	keys            map[string]uint32 // for the kernel table: name to YE_W_*
	warn            []string
}

// newWatchList makes the list. The word "default" in a list stands for the built-in one.
func newWatchList(read, write, sockets []string) (*watchList, error) {
	w := &watchList{keys: map[string]uint32{}}
	expand := func(list, def []string) []string {
		var out []string
		for _, p := range list {
			if p == "default" {
				out = append(out, def...)
			} else {
				out = append(out, p)
			}
		}
		return out
	}
	for _, x := range []struct {
		what      string
		list      []string
		yes, no   *[]pattern
		base, dir uint32
	}{{"watch.read", expand(read, defaultReads), &w.read, &w.notRead, YE_W_READ_BASE, YE_W_READ_DIR},
		{"watch.write", expand(write, defaultWrites), &w.write, &w.notWrite, YE_W_WRITE_BASE, 0},
		{"watch.sockets", expand(sockets, defaultSockets), &w.sock, &w.notSock, YE_W_SOCKET, 0}} {
		for _, text := range x.list {
			not := strings.HasPrefix(text, "!")
			p, err := newPattern("", strings.TrimPrefix(text, "!"))
			if err != nil {
				return nil, fmt.Errorf("%s: %v", x.what, err)
			}
			if not {
				*x.no = append(*x.no, p)
				continue
			}
			if text[0] != '/' && text[0] != '*' {
				return nil, fmt.Errorf("%s: %q has to begin with / or *", x.what, text)
			}
			if strings.HasSuffix(text, "/") {
				return nil, fmt.Errorf("%s: %q is a directory: write %s* for the files in it", x.what, text, text)
			}
			if p.form == '=' && x.base != YE_W_SOCKET {
				if st, err := os.Stat(text); err == nil && st.IsDir() {
					w.warn = append(w.warn, fmt.Sprintf("%s: %s is a directory here, and only the opening of files is reported: write %s/* for the files in it", x.what, text, text))
				}
			}
			*x.yes = append(*x.yes, p)
			key, bit, err := watchKey(text, x.base, x.dir)
			if err != nil {
				return nil, fmt.Errorf("%s: %v", x.what, err)
			}
			w.keys[key] |= bit
		}
	}
	if len(w.keys) > maxWatch {
		return nil, fmt.Errorf("watch: %d different names, and %d is the most", len(w.keys), maxWatch)
	}
	return w, nil
}

// watchKey finds the name the kernel programs can look for: the last component when it is
// written out, otherwise the one before it.
func watchKey(p string, base, dir uint32) (string, uint32, error) {
	parts := strings.Split(p, "/")
	last := parts[len(parts)-1]
	if last != "" && !strings.ContainsAny(last, "*?") {
		return cutKey(last), base, nil
	}
	if dir == 0 {
		return "", 0, fmt.Errorf("%q: the name of the file has to be written out", p)
	}
	if len(parts) >= 2 {
		if d := parts[len(parts)-2]; d != "" && !strings.ContainsAny(d, "*?") {
			return cutKey(d), dir, nil
		}
	}
	return "", 0, fmt.Errorf("%q: the name of the file, or of the directory it is in, has to be written out", p)
}

// cutKey cuts a name to what fits into the kernel table with its NUL, as the programs cut it.
func cutKey(s string) string {
	if len(s) > YE_WATCH_NAME-1 {
		return s[:YE_WATCH_NAME-1]
	}
	return s
}

// args is the table as ye-kern takes it, in a fixed order. want: the meanings somebody asks for; a name
// that has none of them stays out.
func (w *watchList) args(want uint32) []string {
	names := make([]string, 0, len(w.keys))
	for k, bits := range w.keys {
		if bits&want != 0 {
			names = append(names, k)
		}
	}
	sort.Strings(names)
	out := make([]string, 0, 2*len(names))
	for _, k := range names {
		out = append(out, "--watch", strconv.Itoa(int(w.keys[k]&want))+":"+k)
	}
	return out
}

// watchBits is what the switches leave to look for.
func (sw *switches) watchBits() (want uint32) {
	if sw.on["SensitiveFileRead"] {
		want |= YE_W_READ_BASE | YE_W_READ_DIR
	}
	if sw.on["FileModified"] {
		want |= YE_W_WRITE_BASE
	}
	if sw.on["UnixSocketConnected"] {
		want |= YE_W_SOCKET
	}
	return want
}

func anyMatch(ps []pattern, s string) bool {
	for i := range ps {
		if ps[i].match(s) {
			return true
		}
	}
	return false
}

// reads, writes and connects compare a whole path. Without a list everything the kernel side sent counts.
func (w *watchList) reads(p string) bool {
	return w == nil || (anyMatch(w.read, p) && !anyMatch(w.notRead, p))
}

// telling reports whether the name of a file alone says that it is one of the list. The names
// left out are those of files that nearly every program has.
func (w *watchList) telling(p Path) bool {
	return w == nil || (w.keys[cutKey(p.Name)]&YE_W_READ_BASE != 0 && !everyday[p.Name] && !anyMatch(w.notRead, p.Full))
}

var everyday = map[string]bool{"config": true, "config.json": true, "token": true, "hosts.yml": true}

func (w *watchList) connects(p string) bool {
	return w == nil || (anyMatch(w.sock, p) && !anyMatch(w.notSock, p))
}

func (w *watchList) writes(p string) bool {
	return w == nil || (anyMatch(w.write, p) && !anyMatch(w.notWrite, p))
}
