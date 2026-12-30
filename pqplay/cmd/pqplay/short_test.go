// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/adapters"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/answers"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios"
)

func TestShortCommands(t *testing.T) {
	c := cli{services: linked, list: scenarios.All()}
	ctx := t.Context()
	out, _ := invoke(t, ctx, c, 0, "list", "--short", "--family", "dns")
	contains(t, out, "Proved smallest", "dns-failure-one", "dns-failure-two")
	invoke(t, ctx, c, 2, "list", "--protocol", "other")
	out, diag := invoke(t, ctx, c, 0, "list", "--short", "--protocol", "smtp", "--json")
	contains(t, diag, "Short selection", "Proved smallest", "A full run adds")
	var items []play.Scenario
	if err := json.Unmarshal([]byte(out), &items); err != nil {
		t.Fatal(err)
	}
	var expected, started []string
	for _, s := range items {
		if s.Protocol != play.SMTP {
			t.Fatal(s.ID)
		}
		expected = append(expected, s.ID, s.ID)
	}
	if len(items) != 4 || !slices.Contains(expected, "two-mail-a") || !slices.Contains(expected, "two-mail-b") {
		t.Fatal(expected)
	}
	path := filepath.Join(t.TempDir(), "answers.json")
	c.start = func(_ context.Context, _ *play.Lab, selected []play.Scenario, _ int) ([]play.Target, func(), error) {
		started = append(started, selected[0].ID)
		return []play.Target{{Scenario: selected[0], Host: play.Host, Port: 20110}}, func() {}, nil
	}
	c.exec = func(_ context.Context, _ string, args []string) (processOutput, error) {
		return processOutput{stdout: []byte(fmt.Sprintf(`{"scenario":%q,"answers":{}}`, args[0]))}, nil
	}
	invoke(t, ctx, c, 2, "run", "--tool", "openssl", "--short", "--only", "mail-plain", "-o", path)
	_, diag = invoke(t, ctx, c, 0, "run", "--tool", "generic", "--short", "--protocol", "smtp", "--repeat", "2", "-o", path, "--", "example", "{scenario}")
	contains(t, diag, "Short selection", "Proved smallest", "outside selection (tls)", "short selection (smtp)", "13 short selection (smtp)")
	if !slices.Equal(started, expected) {
		t.Fatalf("ran %v, listed %v", started, expected)
	}
	f, err := answers.ReadFile(path)
	if err != nil || f.Short == nil || !slices.Equal(f.Short.Protocols, []play.Protocol{play.SMTP}) {
		t.Fatal(f.Short, err)
	}
	for _, format := range []string{"text", "markdown", "html", "json"} {
		out, _ = invoke(t, ctx, c, 0, "score", path, "--format", format)
		contains(t, out, "Short selection", "Proved smallest", "A full run adds 13", "mail-slow", "smtp", "A three-second greeting delay")
		if format == "json" {
			var data struct{ Results []answers.Result }
			if err := json.Unmarshal([]byte(out), &data); err != nil || len(data.Results) != 1 || data.Results[0].Short == nil || !data.Results[0].Short.ProvedSmallest || len(data.Results[0].Short.Omitted) != 13 {
				t.Fatal("invalid selection report", err)
			}
		} else {
			contains(t, out, "What a full run would add")
		}
		if strings.Contains(out, "config-hybrid") {
			t.Error("full comparison exceeds selected protocols")
		}
	}
	// Removing a twin still scores the attempts, but loses the proof.
	f.Runs = f.Runs[:len(f.Runs)-2]
	result, err := answers.Score(c.list, f)
	if err != nil || result.Short == nil || result.Short.ProvedSmallest || !slices.ContainsFunc(result.Short.Omitted, func(s answers.OmittedScenario) bool { return s.ID == expected[len(expected)-1] }) {
		t.Fatal(result.Short, err)
	}
	f.Short.Family = "config"
	if _, err := answers.Score(c.list, f); err == nil {
		t.Error("accepted runs outside the stated scope")
	}
}

func TestShortScopeAndChangedFacts(t *testing.T) {
	c := cli{services: linked, list: catalogue()}
	another := c.list[0]
	another.Number, another.ID = 111, "config-copy"
	c.list = append(c.list, another)
	c.adapter = func(string, []string) (adapters.Adapter, error) { return fakeAdapter{generic: true}, nil }
	c.start = func(_ context.Context, _ *play.Lab, items []play.Scenario, _ int) ([]play.Target, func(), error) {
		return []play.Target{{Scenario: items[0], Host: play.Host, Port: 20110}}, func() {}, nil
	}
	c.exec = func(context.Context, string, []string) (processOutput, error) {
		return processOutput{[]byte("data"), []byte("notice"), 3}, nil
	}
	path := filepath.Join(t.TempDir(), "quick.json")
	_, diag := invoke(t, t.Context(), c, 0, "run", "--short", "--tool", "fake", "-o", path)
	contains(t, diag, "1 scenario covers 1 question and answer pair.", "A full run adds 1 scenario.", "unsupported protocol (smtp)", "short selection (tls)", "0 of 1 run failed")
	_, diag = invoke(t, t.Context(), c, 0, "run", "--short", "--family", "config", "--tool", "fake", "-o", path)
	contains(t, diag, "outside selection (smtp)")
	out, _ := invoke(t, t.Context(), c, 0, "score", path)
	contains(t, out, "family config", "Proved smallest", "config-copy")
	// If the second server starts giving a different answer, an old
	// minimum no longer covers the current facts.
	c.list[2].Facts = []play.Fact{{Question: play.QTLS13, Answer: play.No, Why: "The TLS 1.3 offer is refused."}}
	out, _ = invoke(t, t.Context(), c, 0, "score", path)
	contains(t, out, "Minimum unproved", "config-copy")
}

func TestShortScopeWithoutFacts(t *testing.T) {
	list := catalogue()
	list[1].Facts = nil
	list[0].Millis = 3
	tie := list[0]
	tie.ID, tie.Number = "config-tie", 111
	c := cli{services: linked, list: append(list, tie)}
	c.start = func(_ context.Context, _ *play.Lab, selected []play.Scenario, _ int) ([]play.Target, func(), error) {
		if len(selected) != 1 || selected[0].ID != list[0].ID {
			t.Fatal("unexpected selection", selected)
		}
		return []play.Target{{Scenario: selected[0], Host: play.Host, Port: 20110}}, func() {}, nil
	}
	c.exec = func(context.Context, string, []string) (processOutput, error) {
		return processOutput{}, fmt.Errorf("no result")
	}
	path := filepath.Join(t.TempDir(), "run.json")
	_, diag := invoke(t, t.Context(), c, 1, "run", "--short", "--tool", "generic", "-o", path, "--", "example", "{scenario}")
	contains(t, diag, "estimated time for tls", "1 short selection (smtp) [mail-example]", "1 short selection (tls) [config-tie]")
	f := readOutput(t, path)
	if f.Short == nil || !slices.Equal(f.Short.Protocols, []play.Protocol{play.TLS, play.SMTP}) {
		t.Fatal(f.Short)
	}
	for _, match := range []bool{true, false} {
		r, err := answers.Score(c.list, f)
		if err != nil || r.Short == nil || r.Short.ProvedSmallest != match || len(r.Short.Omitted) != 2 || r.Counts[answers.Failed] != 1 {
			t.Fatal(r, err)
		}
		// The scorer only vouches for the exact plan, even for a tie.
		f.Runs[0].Scenario = tie.ID
	}
}
