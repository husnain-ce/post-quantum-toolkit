// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/adapters"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func TestLibreSSLStopsBeforeFirstServer(t *testing.T) {
	for _, out := range []processOutput{
		{stdout: []byte("LibreSSL 3.3.6\n")},
		{stderr: []byte("LibreSSL 3.3.6\n")},
		{stderr: []byte("LibreSSL 3.3.6\n"), exitCode: 1},
		{stderr: []byte("LibreSSL 3.3.6 \xff\n")},
	} {
		c := cli{services: linked, list: catalogue()}
		c.start = func(context.Context, *play.Lab, []play.Scenario, int) ([]play.Target, func(), error) {
			t.Fatal("started a server")
			return nil, nil, nil
		}
		calls := 0
		c.exec = func(_ context.Context, program string, args []string) (processOutput, error) {
			calls++
			if program != "openssl" || !slices.Equal(args, []string{"version"}) {
				t.Fatal(program, args)
			}
			return out, nil
		}
		path := filepath.Join(t.TempDir(), "none")
		_, diag := invoke(t, t.Context(), c, 1, "run", "--tool", "openssl", "-o", path)
		contains(t, diag, "LibreSSL 3.3.6", "OpenSSL")
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) || calls != 1 || strings.Count(diag, "\n") != 1 {
			t.Fatal(diag, err, calls)
		}
	}
}

func TestRunDiagnostics(t *testing.T) {
	c := cli{list: catalogue()}
	c.adapter = func(string, []string) (adapters.Adapter, error) { return fakeAdapter{}, nil }
	c.start = func(_ context.Context, _ *play.Lab, items []play.Scenario, _ int) ([]play.Target, func(), error) {
		return []play.Target{{Scenario: items[0], Host: play.Host, Port: 20110}}, func() {}, nil
	}
	for _, fail := range []bool{false, true} {
		c.exec = func(_ context.Context, _ string, args []string) (processOutput, error) {
			if args[0] == "--version" {
				return processOutput{stdout: []byte("LibreSSL 3.3.6")}, nil
			}
			if fail {
				return processOutput{}, errors.New("could not run")
			}
			return processOutput{[]byte("data"), []byte("notice"), 3}, nil
		}
		status, count := 0, "0 of 2 runs failed"
		if fail {
			status, count = 1, "2 of 2 runs failed"
		}
		path := filepath.Join(t.TempDir(), "tool's answers.json")
		for _, n := range []int{1, 2} {
			run := c
			run.list = c.list[:n]
			out, diag := invoke(t, t.Context(), run, status, "run", "--tool", "fake", "--repeat", "2", "-o", path)
			if out != "" || strings.Count(diag, "Skipped") != n-1 || strings.Count(diag, "runs failed") != 1 {
				t.Fatal(out, diag)
			}
			warnings := strings.Count(diag, "On Windows a timeout stops only the tool itself.")
			if (runtime.GOOS == "windows" && warnings != 1) || (runtime.GOOS != "windows" && warnings != 0) {
				t.Fatal(diag)
			}
			lines := strings.Split(strings.TrimSpace(diag), "\n")
			if n == 2 {
				contains(t, lines[0], "Skipped 1", "smtp", "unsupported", "mail-example")
			}
			contains(t, lines[len(lines)-1], count, strconv.Quote(path), "pqplay score", "answers.json")
			if f := readOutput(t, path); f.Short != nil || len(f.Runs) != 2 || f.Version != "LibreSSL 3.3.6" {
				t.Fatal(f)
			}
		}
	}
}

func TestUpJSON(t *testing.T) {
	for _, truth := range []bool{false, true} {
		ctx, cancel := context.WithCancel(t.Context())
		c := cli{list: append(catalogue()[:1], play.Scenario{ID: "dns-secret", Protocol: play.DNS, Title: "Secret description"})}
		stopped := false
		c.start = func(_ context.Context, _ *play.Lab, items []play.Scenario, _ int) ([]play.Target, func(), error) {
			cancel()
			return []play.Target{
				{Scenario: items[0], Host: play.Host, Port: 20110},
				{Scenario: items[1], Host: play.DNSName, Port: 20700, MailPort: 44222},
			}, func() { stopped = true }, nil
		}
		args := []string{"up", "--json"}
		if truth {
			args = append(args, "--truth")
		}
		out, diag := invoke(t, ctx, c, 0, args...)
		if !stopped || strings.Count(out, "\n") != 2 {
			t.Fatal(stopped, out)
		}
		for _, word := range []string{"config-example", "Hidden title", "Secret description", "dns-secret", "facts", "A reason.", "A lesson.", "tls.1.3"} {
			if strings.Contains(out+diag, word) != truth {
				t.Fatal(word, truth, out)
			}
		}
		for i, line := range strings.Split(strings.TrimSpace(out), "\n") {
			var row map[string]any
			if err := json.Unmarshal([]byte(line), &row); err != nil {
				t.Fatal(err)
			}
			fields := 4
			if truth {
				fields++
			}
			if i == 1 {
				fields++
			}
			if len(row) != fields || row["address"] != "127.0.0.1" || row["protocol"] != string(c.list[i].Protocol) ||
				i == 0 && (row["port"] != 20110.0 || row["server_name"] != play.Host) ||
				i == 1 && (row["port"] != 20700.0 || row["server_name"] != play.DNSName || row["mail_port"] != 44222.0) {
				t.Fatal(row)
			}
		}
	}
}

func TestScoreCommand(t *testing.T) {
	for path, want := range map[string]string{
		"out.json":       "pqplay score out.json",
		"-o":             "pqplay score -- -o",
		"two words":      "pqplay score 'two words'",
		"tool's $(name)": "pqplay score 'tool'\\''s $(name)'",
		"line\nbreak":    "pqplay score $'line\\nbreak'",
	} {
		if got := (cli{}).scoreCommand(path); got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
	c := cli{invokedAs: "./local build/pqplay"}
	if got := c.scoreCommand("-answers"); got != "'./local build/pqplay' score -- -answers" {
		t.Error(got)
	}
	_, diag := invoke(t, t.Context(), c, 2, "missing")
	contains(t, diag, "See './local build/pqplay' --help.")
}

func TestSkippedStaysShort(t *testing.T) {
	var list []play.Scenario
	for i := range fewSkipped + 2 {
		list = append(list, play.Scenario{ID: fmt.Sprintf("s%d", i), Protocol: play.TLS})
	}
	for _, c := range []struct {
		selected int
		named    bool
	}{{1, false}, {2, true}} {
		var diag bytes.Buffer
		cli{list: list, errOut: &diag}.skipped(list, list, list[:c.selected])
		if strings.Contains(diag.String(), "s6") != c.named {
			t.Errorf("%d selected: %s", c.selected, diag.String())
		}
	}
}
