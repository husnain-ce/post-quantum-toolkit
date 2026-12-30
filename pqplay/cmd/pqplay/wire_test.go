// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/adapters"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/answers"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func TestLinkedRunAndScore(t *testing.T) {
	if linked.verify == nil || outputLimit != adapters.MaxOutput || fileLimit != answers.MaxFileSize {
		t.Fatal("check linked services and limits")
	}
	c := cli{list: catalogue(), services: linked}
	c.start = func(_ context.Context, _ *play.Lab, items []play.Scenario, _ int) ([]play.Target, func(), error) {
		return []play.Target{{Scenario: items[0], Host: play.Host, Port: 20110}}, func() {}, nil
	}
	c.exec = func(_ context.Context, program string, args []string) (processOutput, error) {
		if program != "example" || !slices.Equal(args, []string{"localhost:20110", "config-example", "tls"}) {
			t.Fatal(program, args)
		}
		return processOutput{stdout: []byte(`{"scenario":"config-example","answers":{"tls.1.3":"yes"}}`)}, nil
	}
	path := filepath.Join(t.TempDir(), "answers.json")
	invoke(t, t.Context(), c, 2, "run", "--tool", "none", "-o", path)
	invoke(t, t.Context(), c, 0, "run", "--tool", "generic", "--family", "config", "-o", path, "--", "example", "{host}:{port}", "{scenario}", "{protocol}")
	out, _ := invoke(t, t.Context(), c, 0, "score", path, path, "--format", "json")
	var report struct{ Results []answers.Result }
	if err := json.Unmarshal([]byte(out), &report); err != nil || len(report.Results) != 2 || report.Results[0].Counts[answers.Right] != 1 {
		t.Fatal(out, err)
	}
}

func TestVersionThroughRunAndReports(t *testing.T) {
	c := cli{services: linked, list: catalogue()[:1]}
	c.start = func(_ context.Context, _ *play.Lab, items []play.Scenario, _ int) ([]play.Target, func(), error) {
		return []play.Target{{Scenario: items[0], Host: play.Host, Port: 20110}}, func() {}, nil
	}
	const version = "Nmap version 1 https://example.test WwW.example.test a@example.test <b> \u009b \u202e \x7f"
	c.exec = func(_ context.Context, _ string, args []string) (processOutput, error) {
		if slices.Equal(args, []string{"--version"}) {
			return processOutput{stdout: []byte(version)}, nil
		}
		return processOutput{exitCode: 1}, nil
	}
	path := filepath.Join(t.TempDir(), "answers.json")
	invoke(t, t.Context(), c, 1, "run", "--tool", "nmap", "-o", path)
	for _, format := range []string{"text", "markdown", "html", "json"} {
		out, _ := invoke(t, t.Context(), c, 0, "score", path, "--format", format)
		if strings.ContainsAny(out, "\u009b\u202e\x7f") {
			t.Errorf("%s: raw control character", format)
		}
		contains(t, out, "Nmap version 1", "failed")
		switch format {
		case "markdown":
			for _, link := range []string{"https://", "www.", "a@example.test"} {
				if strings.Contains(strings.ToLower(out), link) {
					t.Errorf("Markdown left a bare link %q", link)
				}
			}
		case "html":
			contains(t, out, "&lt;b&gt;")
		case "json":
			var report struct{ Results []answers.Result }
			if err := json.Unmarshal([]byte(out), &report); err != nil || len(report.Results) != 1 || report.Results[0].Version != version {
				t.Fatal("lost the version in JSON", err)
			}
		}
	}
}

func TestLinkedVerify(t *testing.T) {
	item := catalogue()[1]
	item.New = func(*play.Lab) (play.Handler, error) {
		return play.HandlerFunc(func(conn net.Conn) {
			io.WriteString(conn, "220 localhost ready\r\n")
			if _, err := bufio.NewReader(conn).ReadString('\n'); err == nil {
				io.WriteString(conn, "250 localhost\r\n")
			}
		}), nil
	}
	c := cli{services: linked, list: []play.Scenario{item}}
	out, _ := invoke(t, t.Context(), c, 0, "verify")
	contains(t, out, "mail-example", "ok")
	c.list[0].Facts[0].Answer = play.Yes
	out, _ = invoke(t, t.Context(), c, 1, "verify")
	contains(t, out, "starttls", "contradiction", "expected yes", "observed no")
}

func TestDocumentedAnswers(t *testing.T) {
	b, err := os.ReadFile("../../docs/answers-format.md")
	if err != nil {
		t.Fatal(err)
	}
	blocks := strings.Split(string(b), "```json\n")[1:]
	if len(blocks) != 3 {
		t.Fatalf("expected a run, a file and a schema, got %d examples", len(blocks))
	}
	for i := range blocks {
		blocks[i], _, _ = strings.Cut(blocks[i], "```")
	}
	f, err := answers.Read(strings.NewReader(blocks[1]))
	if err != nil || len(f.Runs) != 2 {
		t.Fatal(f, err)
	}
	a, err := lookup("generic", []string{"example"})
	if err != nil {
		t.Fatal(err)
	}
	target := adapters.Target{ID: f.Runs[0].Scenario, Protocol: play.TLS}
	if _, err := a.Parse(target, []byte(blocks[0]), nil, 0); err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties struct {
			Runs struct{ MinItems, MaxItems int }
		}
		Defs struct {
			Answers struct {
				PropertyNames struct{ Enum []play.Question }
			}
		} `json:"$defs"`
	}
	if err := json.Unmarshal([]byte(blocks[2]), &schema); err != nil {
		t.Fatal(err)
	}
	if runs := schema.Properties.Runs; runs.MinItems != 1 || runs.MaxItems != answers.MaxRuns {
		t.Fatalf("schema allows %d to %d runs, reader allows 1 to %d", runs.MinItems, runs.MaxItems, answers.MaxRuns)
	}
	var ids []play.Question
	for _, q := range play.Questions {
		ids = append(ids, q.ID)
	}
	if !slices.Equal(ids, schema.Defs.Answers.PropertyNames.Enum) {
		t.Fatal("update the schema's question ids")
	}
}

func TestCommandHistory(t *testing.T) {
	c := cli{services: linked, list: catalogue()[:1]}
	starts, stops := 0, 0
	c.start = func(_ context.Context, _ *play.Lab, items []play.Scenario, _ int) ([]play.Target, func(), error) {
		starts++
		return []play.Target{{Scenario: items[0], Host: play.Host, Port: 49999 + starts}}, func() { stops++ }, nil
	}
	c.exec = func(_ context.Context, program string, args []string) (processOutput, error) {
		port := strconv.Itoa(49999 + starts)
		want := []string{port + "," + port, "--limit=50000", "--baseline=config-example",
			"config-example", "localhost", "tls", "0", ""}
		if program != "tool-{port}" || !slices.Equal(args, want) {
			t.Fatal(program, args)
		}
		return processOutput{stdout: []byte(`{"scenario":"config-example","answers":{}}`)}, nil
	}
	path := filepath.Join(t.TempDir(), "answers.json")
	template := []string{"tool-{port}", "{port},{port}", "--limit=50000", "--baseline=config-example",
		"{scenario}", "{host}", "{protocol}", "{mailport}", ""}
	run := func(n, code int) {
		args := []string{"run", "--tool", "generic", "--repeat", strconv.Itoa(n), "-o", path, "--"}
		invoke(t, t.Context(), c, code, append(args, template...)...)
	}
	run(answers.MaxRuns, 0)
	run(answers.MaxRuns+1, 2)
	f, err := answers.ReadFile(path)
	if err != nil || starts != answers.MaxRuns || stops != starts || len(f.Runs) != starts {
		t.Fatal(starts, stops, len(f.Runs), err)
	}
	scored, err := answers.Score(c.list, f)
	if err != nil || scored.Counts[answers.Silent] != starts*len(c.list[0].Facts) {
		t.Fatal(scored.Counts, err)
	}
	var got [][]string
	if err := json.Unmarshal([]byte(f.Command), &got); err != nil || len(got) != 1 || !slices.Equal(got[0], template) {
		t.Fatal(f.Command, err)
	}
}
