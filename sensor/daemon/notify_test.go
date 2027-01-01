package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// What a probe is told about a sensor that works, one that hangs, and one that has not begun.
func TestAliveFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "alive")
	if err := alive(p); err == nil {
		t.Error("a sensor that has written nothing counts as working")
	}
	a, err := openAlive(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := alive(p); err == nil {
		t.Error("a file that is still empty counts as a sensor that works")
	}
	a.beat()
	a.beat()
	if b, _ := os.ReadFile(p); len(b) != 21 {
		t.Errorf("two times after each other: %q", b)
	}
	if err := alive(p); err != nil {
		t.Error(err)
	}
	for _, c := range []struct {
		at   int64
		want string
	}{
		{boottimeNow() - int64(aliveFor+5*time.Second), "35s ago"},
		{boottimeNow() + int64(time.Hour), "before the host was started"},
	} {
		os.WriteFile(p, []byte(fmt.Sprintf("%020d\n", c.at)), 0o644)
		if err := alive(p); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v, want %q", err, c.want)
		}
	}
	// What was there before, and a name that leads somewhere else.
	if b, err := openAlive(p); err != nil || b == nil {
		t.Errorf("a file of the run before: %v", err)
	}
	os.Symlink(p, p+".link")
	if _, err := openAlive(p + ".link"); err == nil {
		t.Error("a symbolic link was followed")
	}
	if n, err := openAlive(""); n != nil || err != nil {
		t.Error("without the option there is a file")
	}
	var none *aliveFile
	none.beat()
}
