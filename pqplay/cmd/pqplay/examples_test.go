// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/answers"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios"
)

// Run the documented selections with a failed tool and no sockets.
// Every attempt should still reach the file that the next command reads.
func TestReadmeOpenSSL(t *testing.T) {
	c := cli{services: linked, invokedAs: "./pqplay", list: scenarios.All()}
	c.start = func(_ context.Context, _ *play.Lab, items []play.Scenario, _ int) ([]play.Target, func(), error) {
		return []play.Target{{Scenario: items[0], Host: play.Host, Port: 20101}}, func() {}, nil
	}
	c.exec = func(_ context.Context, name string, args []string) (processOutput, error) {
		if name != "openssl" {
			t.Fatal(name)
		}
		if slices.Equal(args, []string{"version"}) {
			return processOutput{stdout: []byte("OpenSSL 4.1.1")}, nil
		}
		return processOutput{exitCode: 1}, nil
	}
	for _, tc := range []struct {
		flags string
		runs  int
	}{
		{"", 97},
		{"--short", 29},
		{"--short --protocol tls", 25},
		{"--only config-hybrid,config-classical --repeat 2", 4},
	} {
		path := filepath.Join(t.TempDir(), "openssl.json")
		args := []string{"run", "--tool", "openssl", "-o", path}
		_, diag := invoke(t, t.Context(), c, 1, append(args, strings.Fields(tc.flags)...)...)
		contains(t, diag, fmt.Sprintf("%d of %d runs failed", tc.runs, tc.runs), "Run ./pqplay score ")
		out, _ := invoke(t, t.Context(), c, 0, "score", path, "--format", "html")
		contains(t, out, "Failed runs", "OpenSSL 4.1.1")
		if strings.Count(out, "openssl exited with status 1") != tc.runs {
			t.Fatalf("lost attempts for %q", tc.flags)
		}
	}
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	contains(t, strings.Join(strings.Fields(string(readme)), " "), fmt.Sprintf("up to %d IDs", fewSkipped))
}

func TestReadmeComparison(t *testing.T) {
	c := cli{services: linked, list: scenarios.All()}
	args := []string{"score", "../../examples/finch.json", "../../examples/reed.json"}
	out, _ := invoke(t, t.Context(), c, 0, args...)
	contains(t, out, "1. Finchglass", "2. Reedlamp")
	for _, row := range []string{"right 3 4", "wrong 1 0", "overclaim 1 0", "abstained 0 1", "silent 1 1", "failed 0 0"} {
		contains(t, strings.Join(strings.Fields(out), " "), row)
	}
	path := filepath.Join(t.TempDir(), "comparison.html")
	invoke(t, t.Context(), c, 0, append(args, "--format", "html", "-o", path)...)
	html, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	contains(t, string(html), "Finchglass", "Reedlamp", "two-single-version", "two-silent-a", "overclaim")
}

// The README chart keeps only a projection of the full score. Exercise
// the printed command and check that the saved data still matches it.
func TestReadmeChart(t *testing.T) {
	const dir = "../../docs/"
	extract, err := os.ReadFile(dir + "result.json")
	if err != nil {
		t.Fatal(err)
	}
	var chart struct{ Results []answers.Result }
	if err := json.Unmarshal(extract, &chart); err != nil || len(chart.Results) != 1 {
		t.Fatal("read chart data", err)
	}
	c := cli{services: linked, list: scenarios.All()}
	score := func() answers.Result {
		t.Helper()
		out, _ := invoke(t, t.Context(), c, 0, "score", dir+"scores/openssl.json", "--format", "json")
		var report struct{ Results []answers.Result }
		if err := json.Unmarshal([]byte(out), &report); err != nil || len(report.Results) != 1 {
			t.Fatal("read report", err)
		}
		return report.Results[0]
	}
	full, saved := score(), chart.Results[0]
	if full.ByQuestion == nil || full.Changes == nil || len(full.Runs) == 0 || len(full.Runs[0].Facts) == 0 {
		t.Fatal("missing score details")
	}
	if full.Tool != saved.Tool || full.Version != saved.Version || !maps.Equal(full.Counts, saved.Counts) ||
		!reflect.DeepEqual(full.ByFamily, saved.ByFamily) || len(full.Runs) != len(saved.Runs) {
		t.Errorf("refresh the chart data: %v, want %v", saved.Counts, full.Counts)
	}
	played := map[string]bool{}
	failed := 0
	for i, run := range full.Runs {
		if i >= len(saved.Runs) || run.Scenario != saved.Runs[i].Scenario {
			t.Fatalf("chart run %d differs", i+1)
		}
		played[run.Scenario] = true
		if run.Error != "" {
			failed++
		}
	}
	c.list = slices.DeleteFunc(c.list, func(s play.Scenario) bool { return !played[s.ID] })
	if subset := score(); !maps.Equal(full.Counts, subset.Counts) {
		t.Error("unplayed scenarios changed the score")
	}
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	contains(t, strings.Join(strings.Fields(string(readme)), " "), "./pqplay score docs/scores/openssl.json --format json", "chart data",
		fmt.Sprintf("%d of %d attempts", failed, len(full.Runs)), fmt.Sprintf("%d failed facts", full.Counts[answers.Failed]))
}
