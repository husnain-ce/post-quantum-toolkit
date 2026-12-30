// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/census"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/planner"
)

func TestCensusCommands(t *testing.T) {
	dir := prepare(t, hfc.HybridP384)
	must(t, dir, sealArgs("@small")...)
	write(t, dir, "in", strings.Repeat("x", 10000))
	must(t, dir, sealArgs("@big")...)
	other := t.TempDir()
	write(t, other, "duplicate", read(t, dir, "small"))
	before := names(t, dir)
	original := read(t, dir, "big")
	size := strconv.Itoa(len(read(t, dir, "small")))
	key, err := hfc.ParseEncryptionKey(read(t, dir, "me.pub"))
	if err != nil {
		t.Fatal(err)
	}
	r := key.ID().String()
	signer, err := hfc.ParseVerificationKey(read(t, dir, "signer.pub"))
	if err != nil {
		t.Fatal(err)
	}
	s := signer.ID().String()

	text := must(t, dir, "census", dir, other)
	for _, word := range []string{"unverified", "total 3 files", "recipient K1 3 files", "signer K2 3 files", "lost_if K1", "exposed_by K1", "K1       " + r, "K2       " + s} {
		if !strings.Contains(text, word) {
			t.Errorf("missing %q in %q", word, text)
		}
	}
	if strings.Count(text, r) != 1 || strings.Count(text, s) != 1 {
		t.Errorf("expected each key once in census: %s", text)
	}
	out := must(t, dir, "census", dir, other, "--json")
	if !json.Valid([]byte(out)) || !strings.Contains(out, "unverified") || strings.Contains(out, "secret-") {
		t.Fatal(out)
	}
	args := []string{"plan", dir, other, "--retire", strings.ToUpper(r), hfc.HybridP384, "--retire", s, "--per-night", size}
	text = must(t, dir, args...)
	for _, word := range []string{"unverified", "night 1", "night 2", "greedy", "upper bound", "oversized files 1", "big", "3,650", "matches K1, K2, hybrid-p384"} {
		if !strings.Contains(text, word) {
			t.Errorf("missing %q in %q", word, text)
		}
	}
	if strings.Count(text, r) != 1 || strings.Count(text, s) != 1 || strings.Index(text, "big") > strings.Index(text, "night 1") {
		t.Errorf("expected one key table and oversized files first: %s", text)
	}
	out = must(t, dir, append(args, "--json")...)
	var plan planner.Plan
	if err := json.Unmarshal([]byte(out), &plan); err != nil || !strings.Contains(out, "unverified") || len(plan.Nights) != 2 || len(plan.Oversized) != 1 ||
		plan.Oversized[0].Path != filepath.Join(dir, "big") || len(plan.Oversized[0].Matches) != 3 || plan.Nights[0].Bytes != plan.PerNight ||
		!plan.Nights[0].GreedyAsGood || plan.PerNight != int64(len(read(t, dir, "small"))) {
		t.Fatalf("plan %s, %v", out, err)
	}
	if !strings.Contains(out, `"night_count":2`) || plan.Goal != planner.Exposure || plan.LowerBound != 2 || !plan.Shortest ||
		!slices.Contains(plan.Oversized[0].Matches, r) || !slices.Contains(plan.Nights[1].Files[0].Matches, s) {
		t.Errorf("missing goal, bound or full IDs: %s", out)
	}
	out = must(t, dir, append(args, "--goal", "nights", "--json")...)
	var packed planner.Plan
	if err := json.Unmarshal([]byte(out), &packed); err != nil || packed.Goal != planner.FewestNights ||
		!strings.Contains(out, `"night_count":2`) || !packed.Shortest || packed.LowerBound != 2 || !slices.Equal(packed.Retire, plan.Retire) ||
		len(packed.Nights) != 2 || len(packed.Oversized) != 1 || !slices.Equal(packed.Oversized[0].Matches, plan.Retire) ||
		!slices.Equal(packed.Nights[0].Files[0].Matches, plan.Retire) || strings.Contains(out, "greedy") || strings.Contains(out, "rounding") {
		t.Errorf("packing JSON %s, %v", out, err)
	}
	for _, target := range []string{r, s, hfc.HybridP384} {
		out := must(t, dir, "plan", dir, "--retire", target, "--per-night", "1MiB", "--json")
		if err := json.Unmarshal([]byte(out), &plan); err != nil || plan.PerNight != 1<<20 || len(plan.Nights) != 1 || len(plan.Nights[0].Files) != 2 {
			t.Errorf("target %s: %s, %v", target, out, err)
		}
	}
	if !slices.Equal(before, names(t, dir)) || original != read(t, dir, "big") {
		t.Error("plan or census changed the files")
	}
}

func TestCensusErrorsAndEmpty(t *testing.T) {
	d := t.TempDir()
	for _, args := range [][]string{
		{"plan"}, {"census", "--json"}, {"census", d, "--retire", "pure-1024"},
		{"plan", d, "--per-night", "1"}, {"plan", d, "--retire", "pure-1024"},
		{"plan", d, "--retire", "bad", "--per-night", "123"},
		{"plan", d, "--retire", "K1", "--per-night", "123"},
		{"plan", d, "--retire", "pure-1024", "K1", "--per-night", "123", "--goal", "nights"},
		{"plan", d, "--retire", "abc12345", "--per-night", "123"},
		{"plan", d, "--retire", "pure-1024", "--per-night", "123", "--goal"},
		{"plan", d, "--retire", "pure-1024", "--per-night", "123", "--goal", "other"},
		{"plan", d, "--retire", "pure-1024", "--per-night", "123", "--goal", "exposure", "--goal", "nights"},
		{"census", d, "--goal", "nights"},
		{"plan", d, "--retire", strings.Repeat("g", 64), "--per-night", "123"},
		{"plan", d, "--retire", "--per-night", "1"}, {"plan", d, "--unknown"},
	} {
		if code, out, stderr := hfcIn(d, args...); code != 2 || out != "" || stderr == "" {
			t.Errorf("%v gave %d %q %q", args, code, out, stderr)
		}
	}
	for _, bad := range []string{"0", "-1", "+3", "2EB", "1.5MiB", "9223372036854775808", "9007199254740992KiB"} {
		if code, _, _ := hfcIn(d, "plan", d, "--retire", "pure-1024", "--per-night", bad); code != 2 {
			t.Errorf("budget %s gave %d", bad, code)
		}
	}
	for _, name := range []string{"census", "plan"} {
		if !strings.Contains(must(t, d, name, "--help"), "hfc "+name) {
			t.Fatal(name)
		}
		args := []string{name, d, "--json"}
		if name == "plan" {
			args = append(args, "--retire", "pure-1024", "--per-night", "2GB")
		}
		out := must(t, d, args...)
		if !json.Valid([]byte(out)) || !strings.Contains(out, "unverified") || strings.Contains(out, "null") {
			t.Error(out)
		}
		write(t, d, "truncated", "HFC")
		if code, out, err := hfcIn(d, args...); code != 1 || !json.Valid([]byte(out)) || !strings.Contains(out, "truncated") || !strings.Contains(err, "incomplete") {
			t.Errorf("%v: exit %d, %s %s", args, code, out, err)
		}
		if err := os.Remove(filepath.Join(d, "truncated")); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPlanWorkedExample(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.Mkdir("archive", 0o700); err != nil {
		t.Fatal(err)
	}
	must(t, dir, "keygen", "encryption", "--suite", "hybrid-p384", "--out", "key")
	must(t, dir, "policy", "--purpose", "archive", "--suite", "hybrid-p384", "--out", "policy")
	for i, size := range []int{71914, 141942, 211970, 281998, 352026, 422054} {
		name := filepath.Join("archive", strconv.Itoa(i+1))
		write(t, dir, "in", strings.Repeat("x", 70000*(i+1)))
		must(t, dir, "seal", "--policy", "policy", "--purpose", "archive", "--to", "key.pub", "--in", "in", "--out", name)
		if len(read(t, dir, name)) != size {
			t.Fatalf("unexpected file size for %s", name)
		}
	}
	census := must(t, dir, "census", "archive")
	t.Logf("census\n%s", census)
	if !strings.HasPrefix(census, "total 6 files  1,481,904 bytes") || strings.Count(census, "lost_if K1") != 6 {
		t.Error(census)
	}
	args := []string{"plan", "archive", "--retire", "hybrid-p384", "--per-night", "500000"}
	for _, goal := range []string{"exposure", "nights"} {
		out := must(t, dir, append(args, "--goal", goal)...)
		t.Logf("%s\n%s", goal, out)
		last := strings.LastIndex(out, "archive"+string(filepath.Separator))
		if !strings.Contains(out, "500,000 bytes per night") || !strings.Contains(out, "lower bound 3") ||
			last < 0 || strings.Index(out, "Method") < last {
			t.Error(out)
		}
		if goal == "nights" {
			if !strings.HasPrefix(out, "Nights 3") || !strings.Contains(out, "shortest proven") ||
				strings.Count(out, "493,968 bytes") != 3 || strings.Contains(out, "greedy") {
				t.Error(out)
			}
		} else if !strings.HasPrefix(out, "Nights 4") || !strings.Contains(out, "shortest unproven") {
			t.Error(out)
		}
	}
	if help := must(t, dir, "plan", "--help"); !strings.Contains(help, "--goal exposure (default)") || !strings.Contains(help, "--goal nights") {
		t.Errorf("missing goals: %s", help)
	}
}

func TestPlanEmptyAndLimited(t *testing.T) {
	dir := t.TempDir()
	args := []string{"plan", dir, "--retire", "pure-1024", "--per-night", "1KB", "--goal", "nights"}
	out := must(t, dir, args...)
	if !strings.HasPrefix(out, "Nights 0") || !strings.Contains(out, "No matching files") || !strings.Contains(out, "lower bound 0") {
		t.Error(out)
	}
	// A full ID from a different report is still a valid target.
	unknown := strings.Repeat("AB", 32)
	out = must(t, dir, "plan", dir, "--retire", unknown, "--per-night", "1KB")
	if !strings.Contains(out, strings.ToLower(unknown)) || !strings.Contains(out, "retire K1") {
		t.Error(out)
	}
	dir = prepare(t, hfc.Pure1024)
	must(t, dir, sealArgs("@one")...)
	args[1] = dir
	out = must(t, dir, args...)
	if !strings.Contains(out, "oversized files 1") || strings.Contains(out, "No matching files") || !strings.Contains(out, "one") {
		t.Error(out)
	}
	file := read(t, dir, "one")
	for i := range 20 {
		write(t, dir, strconv.Itoa(i), file)
	}
	args[5] = strconv.Itoa(len(file) * 5 / 2)
	out = must(t, dir, args...)
	if !strings.HasPrefix(out, "Nights 11") || !strings.Contains(out, "lower bound 9") ||
		!strings.Contains(out, "shortest unproven") || !strings.Contains(out, "20 files") {
		t.Error(out)
	}
}

func TestPlanReportsExactSearch(t *testing.T) {
	for _, tc := range []struct {
		sizes               []int64
		result, explanation string
	}{
		{[]int64{60, 50, 30, 20, 20, 20}, "Nights 2  |  lower bound 2  |  shortest proven", "proved the minimum"},
		{[]int64{34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53}, "Nights 10  |  lower bound 9  |  shortest unproven", "stopped at 100,000 placements"},
	} {
		p := planner.New(100000, []string{hfc.Pure1024}, 1)
		for i, size := range tc.sizes {
			if err := p.Add(census.File{Path: strconv.Itoa(i), Suite: hfc.Pure1024, Bytes: 1000 * size}); err != nil {
				t.Fatal(err)
			}
		}
		var out strings.Builder
		if err := writePlan(&out, p.Schedule(planner.FewestNights), false); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(out.String(), tc.result) || !strings.Contains(out.String(), tc.explanation) {
			t.Error(out.String())
		}
	}
}
