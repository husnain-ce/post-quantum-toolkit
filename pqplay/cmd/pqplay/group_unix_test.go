// SPDX-License-Identifier: Apache-2.0 OR MIT

//go:build unix

package main

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/adapters"
)

func TestTimeoutEndsTheToolsChildren(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pid")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := execute(ctx, "/bin/sh", []string{"-c", `sleep 60 & echo $! > "$1"; wait`, "sh", file})
		done <- err
	}()
	pid := 0
	for deadline := time.Now().Add(10 * time.Second); pid == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the tool did not start its child")
		}
		b, _ := os.ReadFile(file)
		pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	}
	cancel()
	if err := <-done; err == nil {
		t.Error("no error after the time limit")
	}
	for deadline := time.Now().Add(5 * time.Second); syscall.Kill(pid, 0) == nil; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			syscall.Kill(pid, syscall.SIGKILL)
			t.Fatal("the child outlived the tool")
		}
	}
}

// testssl.sh prints warnings to stderr while it writes its report.
func TestReportFile(t *testing.T) {
	for _, tc := range []struct {
		script, want string
		code         int
		err          error
	}{
		{`echo noise >&2; echo one >>"$1"; echo two >>"$1"`, "one\ntwo\n", 0, nil},
		{`test ! -e "$1" && echo "$1" >"$1"; exit 7`, "/report\n", 7, nil},
		{`echo noise >&2; exit 246`, "", 246, nil},
		{`dd if=/dev/zero of="$1" bs=1048577 count=1 2>/dev/null`, "", 0, errOutputLimit},
	} {
		out, err := execute(t.Context(), "/bin/sh", []string{"-c", tc.script, "sh", adapters.ReportFile})
		if !errors.Is(err, tc.err) || out.exitCode != tc.code || !strings.HasSuffix(string(out.stderr), tc.want) ||
			(tc.want == "") != (len(out.stderr) == 0) {
			t.Errorf("%s: %q %d %v", tc.script, out.stderr, out.exitCode, err)
		}
		if path := strings.TrimSpace(string(out.stderr)); filepath.IsAbs(path) {
			if _, err := os.Stat(filepath.Dir(path)); !errors.Is(err, fs.ErrNotExist) {
				t.Error("the temporary folder is still there")
			}
		}
	}
}
