// SPDX-License-Identifier: Apache-2.0 OR MIT

package census

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

func put(t *testing.T, path string, b []byte) {
	t.Helper()
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestWalk(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	sub := filepath.Join(dir, "nested")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	header, tail := fixture(suites.All()[1], false, 1)
	file := append(header, make([]byte, tail+28)...)
	// Cross several directory batches. Names and extensions do not decide
	// which files count, and nested or repeated roots do not count twice.
	const n = 201
	for i := range n {
		put(t, filepath.Join(dir, fmt.Sprint(i)), file)
	}
	put(t, filepath.Join(sub, "file"), file)
	put(t, filepath.Join(dir, "other.hfc"), []byte("hfc0.secret"))
	put(t, filepath.Join(dir, "empty"), nil)
	put(t, filepath.Join(outside, "hidden"), []byte("HFC"))
	for link, target := range map[string]string{
		"cycle": dir, "link": outside, "bad": filepath.Join(outside, "hidden"), "inside": filepath.Join(sub, "file"),
	} {
		if err := os.Symlink(target, filepath.Join(dir, link)); err != nil {
			// ERROR_PRIVILEGE_NOT_HELD on Windows without symlink rights.
			if runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(1314)) {
				t.Logf("SKIP symbolic link: %v", err)
				continue
			}
			t.Fatal(err)
		}
	}
	seen := map[string]bool{}
	stop := func(_ string, err error) error { return err }
	err := walk([]string{sub, dir, dir}, func(f File) error {
		if seen[f.Path] || f.Bytes != int64(len(file)) {
			t.Fatalf("unexpected %v", f)
		}
		seen[f.Path] = true
		return nil
	}, stop)
	if err != nil || len(seen) != n+1 || !seen[filepath.Join(sub, "file")] {
		t.Errorf("%d files, %v", len(seen), err)
	}
	// A second name for the folder above must not count its files again.
	above := filepath.Join(t.TempDir(), "above")
	if err := os.Symlink(dir, above); err == nil {
		clear(seen)
		err := walk([]string{filepath.Join(above, "nested"), dir}, func(f File) error {
			seen[f.Path] = true
			return nil
		}, stop)
		if err != nil || len(seen) != n+1 {
			t.Errorf("%d files through two names, %v", len(seen), err)
		}
	} else if runtime.GOOS == "windows" && errors.Is(err, syscall.Errno(1314)) {
		t.Logf("SKIP symbolic link above a root: %v", err)
	} else {
		t.Fatal(err)
	}
	sentinel := errors.New("stop")
	if err := walk([]string{dir}, func(File) error { return sentinel }, stop); !errors.Is(err, sentinel) {
		t.Errorf("lost visitor error: %v", err)
	}
	for _, root := range []string{outside, filepath.Join(dir, "empty"), filepath.Join(dir, "link"), filepath.Join(dir, "missing")} {
		if err := walk([]string{root}, func(File) error { t.Fatal("unexpected file"); return nil }, stop); err == nil {
			t.Errorf("accepted %s", root)
		}
	}
}

// Somebody who can write to the folder swaps a file for a pipe after the walk
// has seen it. Opening the pipe must not wait for a writer.
func TestSwappedForPipe(t *testing.T) {
	mkfifo, err := exec.LookPath("mkfifo")
	if err != nil || runtime.GOOS == "windows" {
		t.Skip("needs mkfifo")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "file")
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	seen, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(mkfifo, path).CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	b := walker{headerBuffer(), func(File) error { return nil }, func(string, error) error { return nil }}
	done := make(chan error, 1)
	go func() { done <- b.walk(root, "file", seen, 1) }()
	select {
	case err := <-done:
		if err == nil || err.Error() != changed().Error() {
			t.Fatalf("got %v, want %v", err, changed())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the walk waits for the pipe")
	}
}
