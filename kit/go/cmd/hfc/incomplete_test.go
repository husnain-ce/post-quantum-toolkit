// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestIncompleteReports(t *testing.T) {
	dir := prepare(t, "pure-1024")
	write(t, dir, "broken.hfc", "HFC")
	write(t, dir, "bad-version", "HFCxyz")
	must(t, dir, sealArgs("@readable")...)
	expectReports(t, dir, []string{dir}, "broken.hfc", "bad-version")
	badRoot := filepath.Join(t.TempDir(), "absent")
	expectReports(t, dir, []string{badRoot, dir, dir}, "broken.hfc", "bad-version", "absent")
}

func TestUnreadableFolder(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permissions")
	}
	dir := prepare(t, "pure-1024")
	must(t, dir, sealArgs("@readable")...)
	blocked := filepath.Join(dir, "blocked")
	if err := os.Mkdir(blocked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(blocked, 0o700) })
	if _, err := os.ReadDir(blocked); err == nil {
		t.Skip("process can read mode 0000")
	}
	expectReports(t, dir, []string{dir}, "blocked")
}

func expectReports(t *testing.T, dir string, roots []string, skipped ...string) {
	t.Helper()
	for _, name := range []string{"census", "plan"} {
		args := append([]string{name}, roots...)
		if name == "plan" {
			args = append(args, "--retire", "pure-1024", "--per-night", "1MiB", "--goal", "nights")
		}
		for _, asJSON := range []bool{false, true} {
			if asJSON {
				args = append(args, "--json")
			}
			code, out, err := hfcIn(dir, args...)
			if code != 1 || !strings.Contains(out, "readable") || !strings.Contains(err, "incomplete") {
				t.Errorf("%s JSON=%t: exit %d, output %q, error %q", name, asJSON, code, out, err)
				continue
			}
			for _, path := range skipped {
				if strings.Count(out, path) != 1 {
					t.Errorf("want one occurrence of %q: %s", path, out)
				}
			}
			if !asJSON {
				if !strings.Contains(out, "incomplete") || !strings.Contains(out, "skipped") {
					t.Errorf("missing summary: %s", out)
				}
				continue
			}
			var result struct {
				Incomplete bool
				Count      int `json:"error_count"`
				Errors     []struct{ Path, Reason string }
				Total      struct{ Files int }
				NightCount int  `json:"night_count"`
				Shortest   bool `json:"shortest_proven"`
			}
			if err := json.Unmarshal([]byte(out), &result); err != nil {
				t.Fatal(err, out)
			}
			if !result.Incomplete || result.Count != len(skipped) || len(result.Errors) != len(skipped) ||
				name == "census" && result.Total.Files != 1 || name == "plan" && (result.NightCount != 1 || result.Shortest) {
				t.Error(out)
			}
			for _, issue := range result.Errors {
				if issue.Reason == "" || issue.Path == "" {
					t.Error("empty diagnostic")
				}
			}
		}
	}
}
