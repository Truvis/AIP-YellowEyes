// T16: Go os/exec. Go's runtime issues clone/execve as raw syscalls and the
// binary is static by default (CGO_ENABLED=0), so libc is never involved.
// The target lives under $XC_BASE (validated and exported by tests.sh; no default).
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// main starts the target once. tests.sh does not look at the exit code: what counts is what
// the observers logged.
func main() {
	base := os.Getenv("XC_BASE")
	if !filepath.IsAbs(base) || len(base) > 200 {
		fmt.Fprintln(os.Stderr, "goexec: XC_BASE must be an absolute path of at most 200 bytes")
		os.Exit(2)
	}
	cmd := exec.Command(filepath.Join(base, "bin", "mark-T16"), "MARK-T16")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		os.Exit(1)
	}
}
