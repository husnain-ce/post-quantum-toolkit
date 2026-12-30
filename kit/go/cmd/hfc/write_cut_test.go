// SPDX-License-Identifier: Apache-2.0 OR MIT

//go:build unix

package main

import (
	"errors"
	"os"
	"strconv"
	"syscall"
	"testing"
)

type cutFile struct {
	outputFile
	when string
}

var diskFailures = map[string]error{"ENOSPC": syscall.ENOSPC, "EROFS": syscall.EROFS}

func (f cutFile) Write(data []byte) (int, error) {
	failure := diskFailures[f.when]
	if f.when == "prefix" || failure != nil {
		data = data[:1]
	}
	n, err := f.outputFile.Write(data)
	if err == nil && failure != nil {
		return n, failure
	}
	if err == nil && f.when != "sync" {
		err = syscall.Kill(os.Getpid(), syscall.SIGKILL)
	}
	return n, err
}

func (f cutFile) Sync() error {
	if err := f.outputFile.Sync(); err != nil {
		return err
	}
	return syscall.Kill(os.Getpid(), syscall.SIGKILL)
}

// interop/write_cuts.py starts this child in a fresh folder for each cut.
func TestWriteCutChild(t *testing.T) {
	if os.Getenv("HFC_CUT_AT") == "" {
		t.Skip("only run from write_cuts.py")
	}
	d := disk(os.Link)
	if os.Getenv("HFC_PLACEMENT") == "copy" {
		d.link = func(_, _ string) error { return syscall.ENOTSUP }
	}
	create := d.create
	count := 0
	d.create = func(name string, temporary bool) (outputFile, error) {
		file, err := create(name, temporary)
		count++
		if err == nil && strconv.Itoa(count) == os.Getenv("HFC_CUT_AT") {
			return cutFile{file, os.Getenv("HFC_CUT_WHEN")}, nil
		}
		return file, err
	}
	err := d.write(nil, output{"key", []byte("first")}, output{"key.pub", []byte("second")})
	if want := diskFailures[os.Getenv("HFC_CUT_WHEN")]; want == nil || !errors.Is(err, want) {
		t.Fatalf("missed cut: %v", err)
	}
}
