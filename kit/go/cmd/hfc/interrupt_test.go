// SPDX-License-Identifier: Apache-2.0 OR MIT

//go:build darwin || linux

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// Deliver each signal in a child while both a final and a temporary name exist.
func TestInterruptOutput(t *testing.T) {
	if dir := os.Getenv("HFC_TEST_WRITE_DIR"); dir != "" {
		sig := syscall.SIGINT
		if os.Getenv("HFC_TEST_STOP") == "term" {
			sig = syscall.SIGTERM
		}
		key := filepath.Join(dir, "key")
		link := func(temp, path string) error {
			if path != key {
				if err := syscall.Kill(os.Getpid(), sig); err != nil {
					t.Fatal(err)
				}
				time.Sleep(20 * time.Millisecond)
			}
			return os.Link(temp, path)
		}
		if err := writeOutputs(link, output{key, []byte("a")}, output{key + ".pub", []byte("b")}); err == nil {
			t.Fatal("interrupted output succeeded")
		}
		return
	}
	for _, stop := range []string{"int", "term"} {
		dir := t.TempDir()
		cmd := exec.Command(os.Args[0], "-test.run=^TestInterruptOutput$")
		cmd.Env = append(os.Environ(), "HFC_TEST_WRITE_DIR="+dir, "HFC_TEST_STOP="+stop)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: %v, %s", stop, err, out)
		}
		if files := names(t, dir); len(files) != 0 {
			t.Errorf("%s left %v", stop, files)
		}
	}
}

func TestFailedExclusiveCopy(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	// Simulate a destination that cannot honour the required permissions
	// after the temporary file has already passed its check.
	link := func(temp, path string) error {
		if path == key {
			return os.Link(temp, path)
		}
		mask := syscall.Umask(0o600)
		t.Cleanup(func() { syscall.Umask(mask) })
		return syscall.EPERM
	}
	if err := writeOutputs(link, output{key, []byte("first")}, output{key + ".pub", []byte("second")}); err == nil {
		t.Fatal("copied with unusable permissions")
	}
	if files := names(t, dir); len(files) != 0 {
		t.Errorf("left %v", files)
	}
}
