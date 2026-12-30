// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"syscall"
	"testing"
	"time"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

// Stop at the requested boundary until the parent kills this process.
func TestChild(t *testing.T) {
	if len(flag.Args()) != 2 || flag.Arg(0) != "rotation-child" {
		t.Skip("only run as the child of TestRotation")
	}
	stop, err := strconv.Atoi(flag.Arg(1))
	if err != nil {
		t.Fatal(err)
	}
	err = rotate(func(name string) {
		stop--
		if stop == 0 {
			fmt.Println(name)
			// A blocking select with no other runnable goroutine can
			// trigger Go's deadlock detector before the parent kills us.
			time.Sleep(time.Minute)
			t.Fatal("parent did not stop the child")
		}
	})
	t.Fatalf("did not reach the stop: %v", err)
}

func crash(t *testing.T, index int, name string) {
	t.Helper()
	cmd := exec.Command(must(os.Executable()), "-test.run=^TestChild$", "--", "rotation-child", strconv.Itoa(index))
	cmd.Stderr = os.Stderr
	output := must(cmd.StdoutPipe())
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	line, readErr := bufio.NewReader(output).ReadString('\n')
	killErr := cmd.Process.Kill()
	err := cmd.Wait()
	if readErr != nil || line != name+"\n" || killErr != nil {
		t.Fatalf("wanted %q, got %q (read %v, kill %v)", name, line, readErr, killErr)
	}
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
		t.Fatalf("wanted SIGKILL, got %v", err)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func put(t *testing.T, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(name, data, 0600); err != nil {
		t.Fatal(err)
	}
}

type fixture struct {
	old, next *hfc.DecryptionKey
	policy    *hfc.Policy
	contents  map[string][]byte
}

func (f fixture) seal(plain []byte, keys ...*hfc.EncryptionKey) []byte {
	return must(hfc.Seal(plain, hfc.SealOptions{Policy: f.policy, Purpose: "archive", To: keys}))
}

func (f fixture) setup(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir("archive", 0700); err != nil {
		t.Fatal(err)
	}
	put(t, "old", []byte(f.old.SecretText()))
	put(t, "next", []byte(f.next.SecretText()))
	put(t, "policy", []byte(f.policy.String()))
	for name, data := range f.contents {
		key := f.old
		if name == "archive/completed.hfc" {
			key = f.next
		}
		put(t, name, f.seal(data, key.Public()))
	}
	// A previous run may have left even a broken header.
	put(t, ".rotate-stale", []byte("HFC"))
}

// Check the live names before recovery. A later successful retry could hide
// the loss of a file, a swapped name or a second recipient.
func (f fixture) check(t *testing.T, finished bool) {
	t.Helper()
	for name, want := range f.contents {
		file := must(os.ReadFile(name))
		var accepted int
		for _, key := range []*hfc.DecryptionKey{f.old, f.next} {
			opened, err := hfc.Open(file, hfc.OpenOptions{Policy: f.policy, Purpose: "archive", Key: key})
			if hfc.KindOf(err) == hfc.NoKey {
				continue
			}
			if err != nil || !bytes.Equal(opened.Plaintext, want) || len(opened.Header.Recipients) != 1 {
				t.Fatalf("%s lost or changed: %v", name, err)
			}
			if finished && key == f.old {
				t.Fatalf("%s still opens with the retired key", name)
			}
			accepted++
		}
		if accepted != 1 {
			t.Fatalf("%s opened with %d keys", name, accepted)
		}
	}
	if string(must(os.ReadFile(".rotate-stale"))) != "HFC" {
		t.Fatal("deleted or changed an unrelated scratch file")
	}
	if finished && len(must(os.ReadDir("archive"))) != len(f.contents) {
		t.Fatal("left extra files")
	}
}

func buildCLI(t *testing.T) {
	t.Helper()
	bin := t.TempDir()
	// Building into a directory lets Go choose the executable suffix.
	cmd := exec.Command("go", "build", "-o", bin, "github.com/husnain-ce/post-quantum-toolkit/kit/go/cmd/hfc")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build hfc: %v\n%s", err, output)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func TestRotation(t *testing.T) {
	buildCLI(t)
	f := fixture{
		old:    must(hfc.GenerateDecryptionKey(hfc.HybridX25519)),
		next:   must(hfc.GenerateDecryptionKey(hfc.HybridX25519)),
		policy: must(hfc.NewPolicy("archive", hfc.HybridX25519, false)),
		contents: map[string][]byte{
			"archive/completed.hfc":  nil,
			"archive/first file.hfc": bytes.Repeat([]byte{1}, 540000),
			"archive/second.hfc":     bytes.Repeat([]byte{2}, 530000),
		},
	}
	if !hasDirectoryLock {
		// Refusing the operation is the only safe result without a directory lock.
		f.setup(t)
		before := must(os.ReadFile("archive/first file.hfc"))
		if err := rotate(func(string) {}); !errors.Is(err, errors.ErrUnsupported) {
			t.Fatalf("expected an unsupported directory lock, got %v", err)
		}
		f.check(t, false)
		if !bytes.Equal(before, must(os.ReadFile("archive/first file.hfc"))) {
			t.Fatal("changed a file without holding a lock")
		}
		t.Log("SKIP crash and recovery cases: no directory lock on this system")
		return
	}
	steps := []string{"policy", "old key", "next key", "archive stat", "archive open", "lock", "recovery sync", "list", "census", "check completed", "plan"}
	perFile := []string{"open original", "seal", "create", "write", "write", "file sync", "close", "verify", "rename", "directory sync"}
	setupSteps := len(steps)
	steps = append(append(steps, perFile...), perFile...)
	t.Run("trace", func(t *testing.T) {
		f.setup(t)
		var got []string
		if err := rotate(func(s string) { got = append(got, s) }); err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got, steps) {
			t.Fatalf("unexpected order: %q", got)
		}
		f.check(t, true)
	})
	for index, name := range steps {
		t.Run(strconv.Itoa(index+1)+"_"+name, func(t *testing.T) {
			f.setup(t)
			crash(t, index+1, name)
			f.check(t, false)
			if err := rotate(func(string) {}); err != nil {
				t.Fatal(err)
			}
			f.check(t, true)
		})
	}
	t.Run("retry after both files have been staged", func(t *testing.T) {
		f.setup(t)
		crash(t, len(steps)-2, "verify")
		f.check(t, false)
		// One more completed file, then the first half of the last write.
		crash(t, setupSteps+1+4, "write")
		f.check(t, false)
		if err := rotate(func(string) {}); err != nil {
			t.Fatal(err)
		}
		f.check(t, true)
	})
	t.Run("idempotent", func(t *testing.T) {
		f.setup(t)
		if err := rotate(func(string) {}); err != nil {
			t.Fatal(err)
		}
		if err := rotate(func(s string) {
			if s == "create" {
				t.Fatal("rewriting a completed file")
			}
		}); err != nil {
			t.Fatal(err)
		}
		f.check(t, true)
	})
	t.Run("refusals", func(t *testing.T) { refusals(t, f) })
}

func refusals(t *testing.T, f fixture) {
	const path = "archive/first file.hfc"
	t.Run("unrecognised scratch name", func(t *testing.T) {
		f.setup(t)
		const name = "archive/.rotate.pending"
		other := f.seal([]byte("only copy"), f.old.Public())
		put(t, name, other)
		if err := rotate(func(string) {}); err == nil {
			t.Error("reported success with an unexpected archive file")
		}
		if got, err := os.ReadFile(name); err != nil || !bytes.Equal(got, other) {
			t.Fatal("removed a file it did not create", err)
		}
	})
	t.Run("linked archive", func(t *testing.T) {
		f.setup(t)
		if err := os.Rename("archive", "other"); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("other", "archive"); err != nil {
			t.Fatal(err)
		}
		if err := rotate(func(string) {}); err == nil || string(must(os.ReadFile(".rotate-stale"))) != "HFC" {
			t.Fatal("used a linked archive")
		}
	})
	t.Run("linked file", func(t *testing.T) {
		f.setup(t)
		if err := os.Symlink("../policy", "archive/link.hfc"); err != nil {
			t.Fatal(err)
		}
		if err := rotate(func(string) {}); err == nil {
			t.Fatal("accepted a link")
		}
	})
	for name, data := range map[string][]byte{
		"unknown magic":         []byte("bad"),
		"two recipients":        f.seal(nil, f.old.Public(), f.next.Public()),
		"oversized":             f.seal(make([]byte, 1<<20), f.old.Public()),
		"broken original":       damaged(f.seal(nil, f.old.Public())),
		"broken completed file": damaged(f.seal(nil, f.next.Public())),
	} {
		t.Run(name, func(t *testing.T) {
			f.setup(t)
			put(t, path, data)
			if err := rotate(func(string) {}); err == nil {
				t.Fatal("accepted unsuitable input")
			}
			if !bytes.Equal(must(os.ReadFile(path)), data) {
				t.Fatal("changed input")
			}
		})
	}
	for name, data := range map[string][]byte{
		"bad tag":                   damaged(f.seal(nil, f.next.Public())),
		"valid but wrong plaintext": f.seal([]byte("other"), f.next.Public()),
		"wrong recipient":           f.seal(nil, f.old.Public()),
	} {
		t.Run(name, func(t *testing.T) {
			f.setup(t)
			before := must(os.ReadFile(path))
			injected := false
			err := rotate(func(step string) {
				if step == "close" {
					for _, name := range must(filepath.Glob(".rotate-*")) {
						if name != ".rotate-stale" {
							put(t, name, data)
						}
					}
					injected = true
				}
			})
			if !injected || err == nil || !bytes.Equal(must(os.ReadFile(path)), before) {
				t.Fatal("failed to preserve the original")
			}
			if err := rotate(func(string) {}); err != nil {
				t.Fatal(err)
			}
			f.check(t, true)
		})
	}
	t.Run("same key", func(t *testing.T) {
		f.setup(t)
		put(t, "next", must(os.ReadFile("old")))
		if err := rotate(func(string) {}); err == nil {
			t.Fatal("accepted identical keys")
		}
	})
	t.Run("other writer", func(t *testing.T) {
		f.setup(t)
		locked := false
		err := rotate(func(s string) {
			if s == "create" {
				locked = errors.Is(rotate(func(string) {}), syscall.EWOULDBLOCK)
			}
		})
		if err != nil || !locked {
			t.Fatalf("concurrent rotation was not excluded: %v", err)
		}
	})
}

func damaged(file []byte) []byte {
	file[len(file)-1] ^= 1
	return file
}
