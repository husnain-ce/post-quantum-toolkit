// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"maps"
	"math/rand/v2"
	"path/filepath"
	"strconv"
	"testing"

	hfc "github.com/husnain-ce/post-quantum-toolkit/kit/go"
)

// Exercise the CLI used by rotation. Each mask is a set of files still
// waiting. Try every possible first night, including choices the planner
// would discard. O(3^n) time and O(2^n) space for at most eight files.
func TestArchivePlans(t *testing.T) {
	buildCLI(t)
	const suite = hfc.HybridX25519
	policy := must(hfc.NewPolicy("archive", suite, true))
	var keys []*hfc.EncryptionKey
	var signers []*hfc.SigningKey
	for range 5 {
		keys = append(keys, must(hfc.GenerateDecryptionKey(suite)).Public())
		signers = append(signers, must(hfc.GenerateSigningKey(suite)))
	}
	r := rand.New(rand.NewPCG(30, 21))
	for range 32 {
		dir := t.TempDir()
		budget := 14000 + r.IntN(16000)
		n := 4 + r.IntN(5)
		sizes, values := make([]int, 1<<n), make([]int, 1<<n)
		recipients, signedBy := make([]int, n), make([]int, n)
		ids := map[string]int{}
		for i := range n {
			path := filepath.Join(dir, strconv.Itoa(i))
			ids[path] = i
			recipients[i], signedBy[i] = r.IntN(len(keys)), r.IntN(len(signers))
			key := keys[recipients[i]]
			data := must(hfc.Seal(make([]byte, r.IntN(14000)), hfc.SealOptions{
				Policy: policy, Purpose: "archive", To: []*hfc.EncryptionKey{key}, Sign: signers[signedBy[i]],
			}))
			put(t, path, data)
			sizes[1<<i] = len(data)
			values[1<<i] = (len(data) + 1023) / 1024
			if recipients[i] == 0 {
				values[1<<i] *= 2
			}
		}
		checkGroups(t, dir, keys, recipients, signedBy, maps.Clone(ids))
		want := enumerate(sizes, values, n, budget)
		for _, goal := range []string{"exposure", "nights"} {
			checkPlan(t, dir, maps.Clone(ids), keys[0].ID().String(), goal, want)
		}
	}
}

func checkGroups(t *testing.T, dir string, keys []*hfc.EncryptionKey, recipients, signedBy []int, ids map[string]int) {
	t.Helper()
	n := len(ids)
	var census struct {
		Files []struct{ Path, Group string }
	}
	if err := report(&census, "census", dir, "--json"); err != nil || len(census.Files) != n {
		t.Fatal(dir, err, census)
	}
	// Propagate the least recipient ID across shared signers and
	// recipients independently of the census tree.
	group := make([]string, n)
	for i := range n {
		group[i] = keys[recipients[i]].ID().String()
	}
	for range n {
		for i := range n {
			for j := range n {
				if recipients[i] == recipients[j] || signedBy[i] == signedBy[j] {
					group[i] = min(group[i], group[j])
				}
			}
		}
	}
	for _, f := range census.Files {
		i, ok := ids[f.Path]
		if !ok || f.Group != group[i] {
			t.Fatal(dir, f)
		}
		delete(ids, f.Path)
	}
}

type exhaustive struct {
	budget, all                 int
	sizes, values, nights, best []int
}

func enumerate(sizes, values []int, n, budget int) exhaustive {
	nights := make([]int, 1<<n)
	all := 0
	for i := range n {
		if sizes[1<<i] <= budget {
			all |= 1 << i
		}
	}
	best := make([]int, 1<<n)
	for mask := 1; mask <= all; mask++ {
		low := mask & -mask
		sizes[mask] = sizes[low] + sizes[mask^low]
		values[mask] = values[low] + values[mask^low]
		nights[mask] = n + 1
		for set := mask; set > 0; set = (set - 1) & mask {
			if sizes[set] <= budget {
				nights[mask] = min(nights[mask], 1+nights[mask^set])
				best[mask] = max(best[mask], values[set])
			}
		}
	}
	return exhaustive{budget, all, sizes, values, nights, best}
}

func checkPlan(t *testing.T, dir string, ids map[string]int, retiring, goal string, want exhaustive) {
	t.Helper()
	const suite = hfc.HybridX25519
	type item struct{ Path string }
	var plan struct {
		Bound     int  `json:"lower_bound_nights"`
		Shortest  bool `json:"shortest_proven"`
		Oversized []item
		Nights    []struct {
			Files []item
			Value int
			Upper int `json:"upper_bound"`
		}
	}
	if err := report(&plan, "plan", dir, "--retire", suite, retiring, suite,
		"--per-night", strconv.Itoa(want.budget), "--goal", goal, "--json"); err != nil {
		t.Fatal(err)
	}
	minimum := want.nights[want.all]
	if plan.Bound > minimum || plan.Shortest != (plan.Bound == len(plan.Nights)) ||
		(goal == "nights" && !plan.Shortest) || (plan.Shortest && len(plan.Nights) != minimum) {
		t.Fatal(dir, goal, minimum, plan)
	}
	left := want.all
	for _, night := range plan.Nights {
		pick := 0
		for _, f := range night.Files {
			i, ok := ids[f.Path]
			if !ok || left&(1<<i) == 0 {
				t.Fatal("repeated or unexpected path", f.Path)
			}
			delete(ids, f.Path)
			pick |= 1 << i
		}
		if pick == 0 || want.sizes[pick] > want.budget || want.values[pick] != night.Value ||
			goal == "exposure" && (night.Value != want.best[left] || night.Upper < want.best[left]) {
			t.Fatal(dir, goal, want.best[left], night)
		}
		left &^= pick
	}
	for _, file := range plan.Oversized {
		i, ok := ids[file.Path]
		if !ok || want.sizes[1<<i] <= want.budget {
			t.Fatal(dir, "unexpected oversized file", file)
		}
		delete(ids, file.Path)
	}
	if left != 0 || len(ids) != 0 {
		t.Fatal(dir, "incomplete plan", goal)
	}
}
