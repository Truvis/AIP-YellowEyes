//go:build race

package main

// raceBuild is true in a `go build -race` binary. Such a binary links the C runtime, where
// syscall.AllThreadsSyscall is unavailable, so it cannot drop its privileges. It exists for
// tests only and says so when it starts.
const raceBuild = true
