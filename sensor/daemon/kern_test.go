// kern_test.go: the checks yelloweyed makes before it runs ye-kern (checkKern, kernOwnerOK and
// besideSelf in main.go), and the non-dumpable flag. These are security decisions: every row
// and every case is a situation in which running the wrong file would hand somebody else a
// process with capabilities.

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Who may own ye-kern. The rows are the situations the rule was written for and the ones it
// must keep refusing.
func TestKernOwnerRule(t *testing.T) {
	for _, c := range []struct {
		name            string
		uid, euid, self uint32
		beside          bool
		ok, kit         bool
	}{
		{"installed: root's file, root runs it", 0, 0, 0, true, true, false},
		{"installed: root's file, the service account runs it", 0, 994, 0, true, true, false},
		{"root's file wherever it lies", 0, 1000, 1000, false, true, false},
		{"the user's own file, run by that user", 1000, 1000, 0, false, true, false},
		{"a kit a user unpacked, started with sudo", 1000, 0, 1000, true, true, true},
		{"a kit a user unpacked, started as a third account", 1000, 994, 1000, true, true, true},
		{"the same user's file somewhere else (--kern)", 1000, 0, 1000, false, false, false},
		{"someone's file next to root's yelloweyed", 1000, 0, 0, true, false, false},
		{"someone's file next to another user's yelloweyed", 1000, 0, 1001, true, false, false},
		{"someone's file next to the service account's yelloweyed", 1000, 994, 994, true, false, false},
		{"someone's file, nothing known about this program", 1000, 0, 0, false, false, false},
	} {
		ok, kit := kernOwnerOK(c.uid, c.euid, c.self, c.beside)
		if ok != c.ok || kit != c.kit {
			t.Errorf("%s: kernOwnerOK(%d, %d, %d, %v) = %v, %v; want %v, %v", c.name, c.uid, c.euid, c.self, c.beside, ok, kit, c.ok, c.kit)
		}
	}
}

// TestCheckKernFile puts real files in front of checkKern: a missing one, a directory, files
// that group or others can write, this user's own file and, as root only, a file of another
// account, which has to be refused with its uid in the message.
func TestCheckKernFile(t *testing.T) {
	dir := t.TempDir()
	put := func(name string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil { // WriteFile's mode goes through the umask
			t.Fatal(err)
		}
		return p
	}
	if _, _, err := checkKern(filepath.Join(dir, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a missing file: %v, want an error that is os.ErrNotExist", err)
	}
	if _, _, err := checkKern(dir); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("a directory: %v, want 'not a regular file'", err)
	}
	for _, mode := range []os.FileMode{0o775, 0o757, 0o777} {
		if _, _, err := checkKern(put("open", mode)); err == nil || !strings.Contains(err.Error(), "writable by group or others") {
			t.Errorf("mode %04o: %v, want a refusal that names the mode", mode, err)
		}
	}
	mine := put("mine", 0o755)
	kit, owner, err := checkKern(mine)
	if err != nil || kit || int(owner) != os.Geteuid() {
		t.Errorf("this user's own file: kit %v, owner %d, %v; want accepted as this user's", kit, owner, err)
	}
	if os.Geteuid() != 0 {
		return // the rest needs chown
	}
	// Another account's file that is not next to this program: refused, by name.
	if err := os.Chown(mine, 65534, 65534); err != nil {
		t.Skipf("chown: %v", err)
	}
	if _, _, err := checkKern(mine); err == nil || !strings.Contains(err.Error(), "is owned by uid 65534") {
		t.Errorf("another account's file elsewhere: %v, want a refusal that names uid 65534", err)
	}
}

// besideSelf is asked about this test program: what lies in its directory counts, what lies
// elsewhere or is only linked there does not.
func TestBesideSelf(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	st, err := os.Stat(exe)
	if err != nil {
		t.Skip(err)
	}
	me := st.Sys().(*syscall.Stat_t).Uid
	here := filepath.Dir(exe)
	next := filepath.Join(here, "ye-kern-beside-test")
	if err := os.WriteFile(next, []byte("x"), 0o755); err != nil {
		t.Skipf("cannot write next to the test program: %v", err)
	}
	defer os.Remove(next)
	if owner, beside := besideSelf(next); !beside || owner != me {
		t.Errorf("a file next to this program: owner %d, beside %v; want %d, true", owner, beside, me)
	}
	// The same directory by another name is still the same directory.
	if owner, beside := besideSelf(filepath.Join(here, ".", "ye-kern-beside-test")); !beside || owner != me {
		t.Errorf("the same file by a longer path: owner %d, beside %v; want %d, true", owner, beside, me)
	}
	away := filepath.Join(t.TempDir(), "ye-kern")
	if err := os.WriteFile(away, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, beside := besideSelf(away); beside {
		t.Error("a file in another directory counts as next to this program")
	}
	link := filepath.Join(here, "ye-kern-link-test")
	if err := os.Symlink(away, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	defer os.Remove(link)
	if _, beside := besideSelf(link); beside {
		t.Error("a link next to this program to a file elsewhere counts as next to it")
	}
	if _, beside := besideSelf(filepath.Join(here, "no-such-file")); beside {
		t.Error("a missing file counts as next to this program")
	}
}

// The process must not be dumpable: a core file or a read of /proc/PID/mem by the same account
// would give away command lines before secrets are removed from them.
func TestNoDump(t *testing.T) {
	if err := noDump(); err != nil {
		t.Fatalf("noDump: %v", err)
	}
	if d := dumpable(); d != 0 {
		t.Fatalf("after noDump the process is still dumpable (%d)", d)
	}
}
