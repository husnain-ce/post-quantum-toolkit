// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// Use real files. A failed write leaves a prefix and a failed close still
// consumes the handle. Both matter to the cleanup code.
type stepFile struct {
	outputFile
	step func(string) error
}

func (f stepFile) Stat() (fs.FileInfo, error) {
	if err := f.step("stat"); err != nil {
		return nil, err
	}
	return f.outputFile.Stat()
}

func (f stepFile) Write(data []byte) (int, error) {
	if err := f.step("write"); err != nil {
		n, _ := f.outputFile.Write(data[:1])
		if errors.Is(err, io.ErrShortWrite) {
			return n, nil
		}
		return n, err
	}
	return f.outputFile.Write(data)
}

func (f stepFile) Sync() error {
	if err := f.step("sync"); err != nil {
		return err
	}
	return f.outputFile.Sync()
}

func (f stepFile) Close() error {
	return errors.Join(f.outputFile.Close(), f.step("close"))
}

func TestWriteSteps(t *testing.T) {
	for _, kind := range []string{"error", "readonly", "signal", "short", "persistent"} {
		for _, step := range []string{
			"temp open", "temp stat", "temp write", "temp sync", "temp close",
			"temp check", "link", "copy open", "copy stat", "copy write",
			"copy sync", "copy close", "temp remove", "final check",
		} {
			if kind == "short" && !strings.HasSuffix(step, "write") {
				continue
			}
			if kind == "persistent" && !strings.HasSuffix(step, "stat") && !strings.HasSuffix(step, "check") {
				continue
			}
			t.Run(kind+" "+step, func(t *testing.T) {
				dir := t.TempDir()
				path := filepath.Join(dir, "out")
				stop := make(chan os.Signal, 1)
				fired := false
				failure := syscall.ENOSPC
				if kind == "readonly" {
					failure = syscall.EROFS
				}
				hit := func(at string) error {
					if at != step || fired && kind != "persistent" {
						return nil
					}
					fired = true
					switch kind {
					case "signal":
						stop <- os.Interrupt
						return nil
					case "short":
						return io.ErrShortWrite
					default:
						return failure
					}
				}
				d := disk(func(temp, target string) error {
					if err := hit("link"); err != nil {
						return err
					}
					if strings.HasPrefix(step, "copy ") {
						return syscall.EPERM
					}
					return os.Link(temp, target)
				})
				create := d.create
				d.create = func(name string, temporary bool) (outputFile, error) {
					role := "copy "
					if temporary {
						role = "temp "
					}
					if err := hit(role + "open"); err != nil {
						return nil, err
					}
					f, err := create(name, temporary)
					return stepFile{f, func(s string) error { return hit(role + s) }}, err
				}
				d.stat = func(name string) (fs.FileInfo, error) {
					role := "temp check"
					if name == path {
						role = "final check"
					}
					if err := hit(role); err != nil {
						return nil, err
					}
					return os.Lstat(name)
				}
				d.remove = func(name string) error {
					if name != path {
						if err := hit("temp remove"); err != nil {
							return err
						}
					}
					return os.Remove(name)
				}
				err := d.write(stop, output{path, []byte("complete")})
				diskError := kind == "error" || kind == "readonly" || kind == "persistent"
				if !fired || err == nil || diskError && !errors.Is(err, failure) ||
					kind == "short" && !errors.Is(err, io.ErrShortWrite) {
					t.Fatalf("injected=%t, got %v", fired, err)
				}
				left := names(t, dir)
				if kind == "persistent" || diskError && step == "temp remove" {
					want := "complete"
					if strings.HasSuffix(step, "stat") {
						want = ""
					}
					temp := strings.HasPrefix(step, "temp ")
					if len(left) != 1 || temp != strings.HasPrefix(left[0], ".hfc-") ||
						!temp && left[0] != "out" || read(t, dir, left[0]) != want {
						t.Fatalf("expected only the unidentified or undeletable file, got %v", left)
					}
				} else if len(left) != 0 {
					t.Fatalf("left %v", left)
				}
			})
		}
	}
}

func TestRollbackTriesBothNames(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	stop := make(chan os.Signal, 1)
	d := disk(func(temp, path string) error {
		if path != key {
			stop <- os.Interrupt
		}
		return os.Link(temp, path)
	})
	d.remove = func(name string) error {
		if name == key {
			return syscall.EACCES
		}
		return os.Remove(name)
	}
	if err := d.write(stop, output{key, nil}, output{key + ".pub", nil}); !errors.Is(err, syscall.EACCES) {
		t.Fatalf("cleanup error missing: %v", err)
	}
	if left := names(t, dir); len(left) != 1 || left[0] != "key" {
		t.Fatalf("expected just the undeletable key, got %v", left)
	}
}
