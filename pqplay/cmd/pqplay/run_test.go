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
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/adapters"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/answers"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

type fakeAdapter struct {
	generic bool
}

func (fakeAdapter) Name() string               { return "fake" }
func (fakeAdapter) Protocols() []play.Protocol { return []play.Protocol{play.TLS} }
func (a fakeAdapter) VersionCommand() (string, []string) {
	if a.generic {
		return "", nil
	}
	return "fake", []string{"--version"}
}
func (fakeAdapter) Command(t adapters.Target, ca string) (string, []string, []string) {
	return "fake", []string{t.Host, fmt.Sprint(t.Port), ca, "two words"}, []string{"fake", "localhost", "{port}", "{ca}", "two words"}
}
func (fakeAdapter) Parse(t adapters.Target, stdout, stderr []byte, code int) (map[play.Question]play.Answer, error) {
	if t.ID != "config-example" || code != 3 || string(stdout) != "data" || string(stderr) != "notice" {
		return nil, errors.New("could not read output")
	}
	return map[play.Question]play.Answer{play.QTLS13: play.Yes}, nil
}

func readOutput(t *testing.T, path string) answers.File {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var f answers.File
	if err := json.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestRunRepeatsAndPreservesFailures(t *testing.T) {
	c := cli{list: catalogue()}
	c.adapter = func(name string, argv []string) (adapters.Adapter, error) {
		if name != "fake" || len(argv) != 0 {
			t.Fatal(name, argv)
		}
		return fakeAdapter{}, nil
	}
	starts, stops, versions := 0, 0, 0
	active := false
	var lab *play.Lab
	c.start = func(_ context.Context, l *play.Lab, items []play.Scenario, base int) ([]play.Target, func(), error) {
		if active || len(items) != 1 || items[0].ID != "config-example" || base != 0 {
			t.Fatal(starts, stops, items, base)
		}
		starts++
		lab = l
		if starts == 2 {
			return nil, nil, errors.New("could not start")
		}
		active = true
		return []play.Target{{Scenario: items[0], Host: play.Host, Port: 12300 + starts}}, func() {
			stops++
			active = false
		}, nil
	}
	var ca string
	c.exec = func(ctx context.Context, program string, args []string) (processOutput, error) {
		d, ok := ctx.Deadline()
		if !ok || time.Until(d) > 11*time.Second || program != "fake" {
			t.Fatal("missing timeout or program", d, program)
		}
		if slices.Equal(args, []string{"--version"}) {
			versions++
			return processOutput{stderr: []byte("1.5\nmore details\n")}, nil
		}
		ca = args[2]
		checkCA(t, ca, lab)
		if !slices.Equal(args, []string{"localhost", fmt.Sprint(12300 + starts), ca, "two words"}) {
			t.Fatal(args)
		}
		switch starts {
		case 3:
			return processOutput{}, context.DeadlineExceeded
		case 4:
			return processOutput{exitCode: 2}, nil
		}
		return processOutput{[]byte("data"), []byte("notice"), 3}, nil
	}
	path := filepath.Join(t.TempDir(), "answers.json")
	_, diag := invoke(t, t.Context(), c, 1, "run", "--tool", "fake", "--repeat", "5", "--timeout", "11s", "-o", path)
	contains(t, diag, "3 of 5", "could not start", "deadline exceeded", "could not read output")
	if starts != 5 || stops != 4 || versions != 1 {
		t.Fatal(starts, stops, versions)
	}
	if _, err := os.Stat(ca); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("temporary CA still present", err)
	}
	f := readOutput(t, path)
	if f.Tool != "fake" || f.Version != "1.5" || len(f.Runs) != 5 {
		t.Fatal(f)
	}
	for i, r := range f.Runs {
		if r.Scenario != "config-example" || r.Answers == nil {
			t.Fatal(r)
		}
		if i == 0 || i == 4 {
			if r.Answers[play.QTLS13] != play.Yes || r.Error != "" {
				t.Fatal(r)
			}
		} else if r.Error == "" || len(r.Answers) != 0 {
			t.Fatal(r)
		}
	}
	var commands [][]string
	// Five runs, one command: the port and the certificate path differ on
	// every computer, so the file shows where they went and not what they were.
	want := [][]string{{"fake", "localhost", "{port}", "{ca}", "two words"}}
	if err := json.Unmarshal([]byte(f.Command), &commands); err != nil || !slices.EqualFunc(commands, want, slices.Equal) {
		t.Fatal(f.Command, err)
	}
}

func TestGeneric(t *testing.T) {
	c := cli{list: catalogue()}
	args := []string{"./made up", "--literal", "{host}:{port}", "{ca}", "$(literal)", "", "--timeout"}
	c.adapter = func(name string, argv []string) (adapters.Adapter, error) {
		if name != "generic" || !slices.Equal(argv, args) {
			t.Fatalf("generic arguments changed: %s %q", name, argv)
		}
		return fakeAdapter{generic: true}, nil
	}
	c.start = func(_ context.Context, _ *play.Lab, items []play.Scenario, base int) ([]play.Target, func(), error) {
		return []play.Target{{Scenario: items[0], Host: play.Host, Port: 23456}}, func() {}, nil
	}
	c.exec = func(_ context.Context, program string, argv []string) (processOutput, error) {
		return processOutput{[]byte("data"), []byte("notice"), 3}, nil
	}
	path := filepath.Join(t.TempDir(), "out")
	call := func(code int, options ...string) {
		argv := append([]string{"run", "--tool", "generic", "-o", path}, options...)
		invoke(t, t.Context(), c, code, append(append(argv, "--"), args...)...)
	}
	call(2, "--only", "mail-example")
	call(0)
	f := readOutput(t, path)
	if f.Tool != "made up" || f.Version != "unknown" || len(f.Runs) != 1 || f.Runs[0].Error != "" {
		t.Fatal(f)
	}
	call(0, "--family", "config", "--tool-version", "2.5")
	if f := readOutput(t, path); f.Version != "2.5" {
		t.Fatal(f)
	}
}

// This test binary is also the child. No shell, installed scanner or socket.
func TestChild(t *testing.T) {
	if os.Getenv("PQPLAY_TEST_CHILD") != "1" {
		t.Skip("only run as the child of TestExecute or TestFailedScannerProcesses")
	}
	if len(os.Args) == 4 {
		switch os.Args[3] {
		case "hang":
			time.Sleep(30 * time.Second)
		case "flood":
			// Each stream is under the limit on its own.
			os.Stdout.Write(bytes.Repeat([]byte(" "), outputLimit/2))
			os.Stderr.Write(bytes.Repeat([]byte("!"), outputLimit/2+1))
			// The size limit must stop the child before its deadline.
			time.Sleep(30 * time.Second)
		case "invalid":
			fmt.Fprint(os.Stdout, "{\"scenario\":\"config-example\",\"answers\":{},\"error\":\"\xff\"}")
		}
		os.Exit(0)
	}
	fmt.Fprint(os.Stdout, strings.Join(os.Args[3:], "|"))
	fmt.Fprint(os.Stderr, "message")
	os.Exit(7)
}

func TestFailedScannerProcesses(t *testing.T) {
	t.Setenv("PQPLAY_TEST_CHILD", "1")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ mode, timeout, reason string }{
		{"hang", "500ms", "deadline exceeded"},
		{"flood", "10s", "exceeds 1 MiB"},
		{"invalid", "10s", "UTF-8"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			c := cli{services: linked, list: catalogue()[:1], exec: execute}
			stopped := 0
			c.start = func(_ context.Context, _ *play.Lab, items []play.Scenario, _ int) ([]play.Target, func(), error) {
				return []play.Target{{Scenario: items[0], Host: play.Host, Port: 20443}}, func() { stopped++ }, nil
			}
			path := filepath.Join(t.TempDir(), "answers.json")
			_, diag := invoke(t, t.Context(), c, 1, "run", "--tool", "generic", "--timeout", tc.timeout,
				"-o", path, "--", exe, "-test.run=^TestChild$", "--", tc.mode)
			contains(t, diag, tc.reason)
			f := readOutput(t, path)
			if stopped != 1 || len(f.Runs) != 1 || len(f.Runs[0].Answers) != 0 {
				t.Fatal(stopped, f)
			}
			contains(t, f.Runs[0].Error, tc.reason)
			if tc.mode != "invalid" && f.Runs[0].Millis >= 10000 {
				t.Fatalf("child was not stopped promptly: %d ms", f.Runs[0].Millis)
			}
			score, err := answers.Score(c.list, f)
			if err != nil || score.Counts[answers.Failed] != 1 {
				t.Fatal(score.Counts, err)
			}
		})
	}
}

func TestExecute(t *testing.T) {
	t.Setenv("PQPLAY_TEST_CHILD", "1")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	argv := []string{"-test.run=^TestChild$", "--", "two words", "", "$x", "*", "a;b"}
	got, err := execute(t.Context(), exe, argv)
	if err != nil || got.exitCode != 7 || string(got.stdout) != "two words||$x|*|a;b" || string(got.stderr) != "message" {
		t.Fatal(got, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := execute(ctx, exe, argv); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := execute(t.Context(), filepath.Join(t.TempDir(), "absent"), nil); err == nil {
		t.Fatal("missing program succeeded")
	}
	var total atomic.Int64
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	a := capture{total: &total, cancel: cancel}
	b := capture{total: &total, cancel: cancel}
	if _, err := a.Write(make([]byte, outputLimit)); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Write([]byte{1}); err == nil || ctx.Err() == nil || b.buf.Len() != 0 {
		t.Fatal("output limit was ignored")
	}
}

func TestInterruptedAndMissingVersion(t *testing.T) {
	for _, interrupt := range []bool{true, false} {
		ctx, cancel := context.WithCancel(t.Context())
		c := cli{list: catalogue()}
		stops := 0
		c.adapter = func(string, []string) (adapters.Adapter, error) {
			return fakeAdapter{}, nil
		}
		c.start = func(_ context.Context, _ *play.Lab, items []play.Scenario, _ int) ([]play.Target, func(), error) {
			return []play.Target{{Scenario: items[0], Host: play.Host, Port: 20110}}, func() { stops++ }, nil
		}
		c.exec = func(_ context.Context, program string, argv []string) (processOutput, error) {
			if argv[0] == "--version" {
				return processOutput{exitCode: 1}, nil
			}
			if interrupt {
				cancel()
				return processOutput{}, context.Canceled
			}
			return processOutput{[]byte("data"), []byte("notice"), 3}, nil
		}
		path := filepath.Join(t.TempDir(), "answers.json")
		_, diag := invoke(t, ctx, c, 1, "run", "--tool", "fake", "--repeat", "2", "-o", path)
		cancel()
		f := readOutput(t, path)
		if len(f.Runs) != stops || f.Version != "unknown" {
			t.Fatal(stops, f)
		}
		if interrupt {
			contains(t, diag, "partial answers")
			if stops != 1 || f.Runs[0].Error == "" {
				t.Fatal(f)
			}
		} else {
			contains(t, diag, "version command failed")
			if stops != 2 || f.Runs[0].Error != "" {
				t.Fatal(f)
			}
		}
	}
}

func TestInvalidVersionText(t *testing.T) {
	c := cli{list: catalogue()[:1]}
	c.adapter = func(string, []string) (adapters.Adapter, error) { return fakeAdapter{}, nil }
	c.start = func(_ context.Context, _ *play.Lab, items []play.Scenario, _ int) ([]play.Target, func(), error) {
		return []play.Target{{Scenario: items[0], Host: play.Host, Port: 20110}}, func() {}, nil
	}
	c.exec = func(_ context.Context, _ string, args []string) (processOutput, error) {
		if args[0] == "--version" {
			return processOutput{stdout: []byte("fake version 1.\xff")}, nil
		}
		return processOutput{[]byte("data"), []byte("notice"), 3}, nil
	}
	path := filepath.Join(t.TempDir(), "answers.json")
	_, diag := invoke(t, t.Context(), c, 1, "run", "--tool", "fake", "-o", path)
	contains(t, diag, "version command failed", "UTF-8")
	if f := readOutput(t, path); f.Version != "unknown" || len(f.Runs) != 1 || f.Runs[0].Error != "" {
		t.Fatal(f)
	}
}

func TestFileLimit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "too-big.json")
	err := saveAnswers(path, answers.File{Tool: strings.Repeat("x", fileLimit)}, nil)
	if !errors.Is(err, errFileLimit) {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("oversize file was written")
	}
}

func TestVersionText(t *testing.T) {
	for _, tc := range []struct{ out, want string }{
		{"OpenSSL 4.1.1 1 Dec 2026 (Library: OpenSSL 4.1.1 1 Dec 2026)\n", "OpenSSL 4.1.1 1 Dec 2026 (Library: OpenSSL 4.1.1 1 Dec 2026)"},
		{"\nNmap version 7.98 ( https://nmap.org )\nPlatform: sample\nCompiled with: openssl-3.6.4\n", "Nmap version 7.98 ( https://nmap.org )"},
		{"\x1b[1m\n####\x1b[m\n  \x1b[1mtestssl.sh\x1b[m version \x1b[1m3.2.1\x1b[m from \x1b[1mhttps://testssl.sh/\x1b[m\n" +
			"\n  Using \x1b[3mOpenSSL 3.6.4 (Aug 25 2026)\x1b[m  [~96 ciphers]\n  on my-computer:/opt/bin/openssl\n  Using \x1b[3mbash 3.2.57\x1b[m\n",
			"testssl.sh version 3.2.1 from https://testssl.sh/; Using OpenSSL 3.6.4 (Aug 25 2026)  [~96 ciphers]; Using bash 3.2.57"},
		{"\n 1.5 \nmore details", "1.5"},
		{" \n\x1b[m\n", ""},
	} {
		if got := versionText([]byte(tc.out)); got != tc.want {
			t.Errorf("%q: got %q, want %q", tc.out, got, tc.want)
		}
	}
}
