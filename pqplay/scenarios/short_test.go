// SPDX-License-Identifier: Apache-2.0 OR MIT

package scenarios_test

import (
	"maps"
	"math"
	"math/rand/v2"
	"slices"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios"
)

// Check the definition directly on individual servers, without grouping
// twins or relying on the search's representation of a fact.
type requirement struct {
	protocol play.Protocol
	question play.Question
	answer   play.Answer
}

func requirements(items []play.Scenario) map[requirement]bool {
	pairs := map[requirement]bool{}
	for _, s := range items {
		for _, f := range s.Facts {
			pairs[requirement{s.Protocol, f.Question, f.Answer}] = true
		}
	}
	return pairs
}

func together(items []play.Scenario, twins [][2]int) bool {
	has := func(n int) bool {
		return slices.ContainsFunc(items, func(s play.Scenario) bool { return s.Number == n })
	}
	for _, pair := range twins {
		if has(pair[0]) != has(pair[1]) {
			return false
		}
	}
	return true
}

func brute(list []play.Scenario, twins [][2]int, cost func(play.Scenario) int64) int64 {
	want := requirements(list)
	best := int64(-1)
	for mask := range 1 << len(list) {
		var selected []play.Scenario
		var total int64
		for i, s := range list {
			if mask&(1<<i) != 0 {
				selected = append(selected, s)
				total += cost(s)
			}
		}
		if (best < 0 || total < best) && together(selected, twins) && maps.Equal(requirements(selected), want) {
			best = total
		}
	}
	return best
}

func unit(play.Scenario) int64 { return 1 }

func subset(numbers ...int) []play.Scenario {
	var list []play.Scenario
	for _, s := range scenarios.All() {
		if slices.Contains(numbers, s.Number) {
			list = append(list, s)
		}
	}
	return list
}

func TestCoverDefinition(t *testing.T) {
	// CAA needs both inherited answers, an absence and both failures.
	// The TLS gateway pair is linked even though its answer is no.
	// A TLS yes cannot stand in for the same answer after STARTTLS.
	for _, tc := range []struct {
		list  []play.Scenario
		twins [][2]int
		want  int64
	}{
		{subset(700, 701, 702, 703, 704), [][2]int{{703, 704}}, 4},
		{subset(608, 609), [][2]int{{608, 609}}, 2},
		{subset(400, 401, 402, 411, 612, 613), [][2]int{{612, 613}}, 4},
		{subset(400, 601, 606), nil, 2},
		{subset(300, 301, 302, 303, 315, 316), [][2]int{{300, 301}, {302, 303}, {315, 316}}, 4},
	} {
		checkMinimum(t, tc.list, tc.twins, unit)
		if got := brute(tc.list, tc.twins, unit); got != tc.want {
			t.Errorf("from %s: minimum %d, want %d", tc.list[0].ID, got, tc.want)
		}
	}
}

func checkMinimum(t *testing.T, list []play.Scenario, twins [][2]int, cost func(play.Scenario) int64) {
	t.Helper()
	got, err := play.Short(list)
	if err != nil {
		t.Fatal(err)
	}
	var price int64
	for _, s := range got.Scenarios {
		price += cost(s)
	}
	if price != brute(list, twins, cost) || !together(got.Scenarios, twins) || !maps.Equal(requirements(list), requirements(got.Scenarios)) {
		t.Fatalf("invalid or nonminimal cover for %+v: %s", list, got.Summary())
	}
}

func TestShortCatalogue(t *testing.T) {
	list := scenarios.All()
	twins := [][2]int{{300, 301}, {302, 303}, {315, 316}, {608, 609}, {610, 611}, {612, 613}, {703, 704}}
	for _, pair := range twins {
		both := subset(pair[:]...)
		if len(both) != 2 || both[0].Twin != both[1].ID || both[1].Twin != both[0].ID {
			t.Fatal("missing twin link", pair)
		}
	}
	got, err := play.Short(list)
	if err != nil {
		t.Fatal(err)
	}
	t.Log(got.Summary())
	want := requirements(list)
	if got.Pairs != len(want) || !maps.Equal(want, requirements(got.Scenarios)) || !together(got.Scenarios, twins) || len(got.Omitted) == 0 || len(got.Omitted)+len(got.Scenarios) != len(list) {
		t.Fatal("lost coverage or split twins")
	}
	slices.Reverse(list)
	for i := range list {
		list[i].Facts = slices.Clone(list[i].Facts)
		slices.Reverse(list[i].Facts)
	}
	again, err := play.Short(list)
	if err != nil || !slices.Equal(again.Omitted, got.Omitted) || !slices.EqualFunc(again.Scenarios, got.Scenarios, func(a, b play.Scenario) bool { return a.ID == b.ID }) {
		t.Fatal("input order changed selection", err)
	}
}

// The first row covers the most facts, but only the last two together
// cover all six with two servers. At a different price it can be worth
// choosing three. Check small overlapping catalogues in both regimes.
func TestShortPrices(t *testing.T) {
	build := func(sets []string) []play.Scenario {
		list := make([]play.Scenario, len(sets))
		for i, set := range sets {
			s := play.Scenario{Number: i, ID: string(rune('a' + i)), Protocol: play.TLS}
			for _, q := range set {
				s.Facts = append(s.Facts, play.Fact{Question: play.Question(q), Answer: play.Yes})
			}
			list[i] = s
		}
		return list
	}
	millis := func(s play.Scenario) int64 { return s.Millis }
	list := build([]string{"abcd", "e", "f", "abe", "cdf"})
	checkMinimum(t, list, nil, unit)
	for i, v := range []int64{1, 1, 1, 20, 20} {
		list[i].Millis = v
	}
	checkMinimum(t, list, nil, millis)
	got, err := play.Short(list)
	if err != nil || len(got.Scenarios) != 3 || !slices.Equal(got.Timed, []string{"tls"}) {
		t.Fatal(got, err)
	}
	list[2].Millis = 0
	checkMinimum(t, list, nil, unit)
	rng := rand.New(rand.NewPCG(2, 7))
	for range 100 {
		sets := make([]string, 8)
		for i := range sets {
			for _, q := range "abcdefgh" {
				if rng.IntN(3) == 0 {
					sets[i] += string(q)
				}
			}
		}
		list = build(sets)
		list[0].Twin, list[1].Twin = list[1].ID, list[0].ID
		twins := [][2]int{{0, 1}}
		checkMinimum(t, list, twins, unit)
		for i := range list {
			list[i].Millis = 1 + rng.Int64N(20)
		}
		checkMinimum(t, list, twins, millis)
	}
}

func TestShortInvalidInputs(t *testing.T) {
	for _, change := range []func([]play.Scenario){
		func(l []play.Scenario) { l[1].ID = l[0].ID },
		func(l []play.Scenario) { l[1].Twin = l[1].ID },
		func(l []play.Scenario) { l[1].Twin = "missing" },
		func(l []play.Scenario) { l[1].Protocol = play.TLS },
		func(l []play.Scenario) { l[1].Twin = ""; l[0].Twin = "" },
		func(l []play.Scenario) { l[1].Millis = -1 },
		func(l []play.Scenario) { l[0].Millis = math.MaxInt64; l[1].Millis = 1 },
	} {
		list := subset(703, 704)
		change(list)
		if _, err := play.Short(list); err == nil {
			t.Fatal("accepted invalid input", list)
		}
	}
}
