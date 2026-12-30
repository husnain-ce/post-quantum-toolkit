// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
)

func TestOutputWithoutLinks(t *testing.T) {
	for _, why := range []error{syscall.EPERM, syscall.EACCES, syscall.ENOSYS, syscall.EOPNOTSUPP} {
		dir := t.TempDir()
		target := filepath.Join(dir, "out")
		link := func(_, _ string) error { return &os.LinkError{Op: "link", Err: why} }
		if err := writeOutputs(link, output{target, []byte("complete")}); err != nil {
			t.Errorf("%v", err)
			continue
		}
		if read(t, dir, "out") != "complete" || !slices.Equal(names(t, dir), []string{"out"}) {
			t.Fatal("incomplete copy or staging files left")
		}
	}
}

func TestCopyKeepsCompetitor(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "out")
	link := func(_, _ string) error {
		write(t, dir, "out", "theirs")
		return syscall.EPERM
	}
	if err := writeOutputs(link, output{target, []byte("ours")}); !errors.Is(err, os.ErrExist) {
		t.Errorf("expected competing writer, got %v", err)
	}
	if read(t, dir, "out") != "theirs" || !slices.Equal(names(t, dir), []string{"out"}) {
		t.Fatal("changed someone else's file")
	}
	if err := writeOutputs(func(_, _ string) error { return syscall.EIO }, output{target + ".pub", nil}); !errors.Is(err, syscall.EIO) {
		t.Errorf("lost the link error: %v", err)
	}
}

func TestRollbackKeepsReplacement(t *testing.T) {
	for _, copy := range []bool{false, true} {
		dir := t.TempDir()
		key := filepath.Join(dir, "key")
		link := func(temp, path string) error {
			if path == key {
				if copy {
					return syscall.EPERM
				}
				return os.Link(temp, path)
			}
			if err := os.Rename(key, key+".moved"); err != nil {
				t.Fatal(err)
			}
			write(t, dir, "key", "replacement")
			return syscall.ENOSPC
		}
		err := writeOutputs(link, output{key, []byte("one")}, output{key + ".pub", []byte("two")})
		if !errors.Is(err, syscall.ENOSPC) {
			t.Errorf("lost disk error: %v", err)
		}
		if got, err := os.ReadFile(key); err != nil || string(got) != "replacement" {
			t.Errorf("copy=%v: rollback removed another writer's file: %v", copy, err)
		}
	}
}

func TestWriteChecksPublishedName(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out")
	link := func(temp, name string) error {
		if err := os.Link(temp, name); err != nil {
			return err
		}
		if err := os.Remove(name); err != nil {
			t.Fatal(err)
		}
		write(t, dir, "out", "replacement")
		return nil
	}
	if err := writeOutputs(link, output{path, []byte("ours")}); err == nil {
		t.Fatal("reported success for a replacement")
	}
	if read(t, dir, "out") != "replacement" {
		t.Fatal("replacement changed")
	}
}
