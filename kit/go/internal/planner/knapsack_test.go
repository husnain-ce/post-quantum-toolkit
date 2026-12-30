// SPDX-License-Identifier: Apache-2.0 OR MIT

package planner

import (
	"math/rand/v2"
	"slices"
	"strconv"
	"testing"
)

// Enumerate subsets in bytes and in rounded units independently. Reusing a
// file when tracing a one-row DP can give the right value and the wrong set.
func brute(items []Item, budget int64) (exact, scaled int64) {
	for mask := 0; mask < 1<<len(items); mask++ {
		var bytes, units, value int64
		for i, item := range items {
			if mask>>i&1 == 1 {
				bytes += item.Bytes
				units += (item.Bytes*min(budget, maxUnits) + budget - 1) / budget
				value += item.Value
			}
		}
		if bytes <= budget {
			exact = max(exact, value)
		}
		if units <= min(budget, maxUnits) {
			scaled = max(scaled, value)
		}
	}
	return
}

func verifyPick(t *testing.T, items []Item, picks []bool, budget int64) (bytes, value int64) {
	t.Helper()
	for i, picked := range picks {
		if picked {
			bytes += items[i].Bytes
			value += items[i].Value
		}
	}
	if bytes > budget {
		t.Fatalf("picked %d bytes for budget %d", bytes, budget)
	}
	return
}

func TestAgainstEverySubset(t *testing.T) {
	r := rand.New(rand.NewPCG(3, 17))
	for trial := range 500 {
		budget := 1 + r.Int64N(100)
		if trial%5 == 0 {
			budget = maxUnits + 1 + r.Int64N(2_000_000)
		}
		items := make([]Item, 1+r.IntN(11))
		for i := range items {
			items[i] = Item{Path: strconv.Itoa(i), Bytes: 1 + r.Int64N(budget), Value: 1 + r.Int64N(200)}
		}
		slices.SortFunc(items, byDensity)
		want, rounded := brute(items, budget)
		k := newKnapsack(budget)
		picks := make([]bool, len(items))
		k.solve(items, k.capacity, picks)
		var cost int64
		for i, picked := range picks {
			if picked {
				cost += (items[i].Bytes*int64(k.capacity) + budget - 1) / budget
			}
		}
		if cost > int64(k.capacity) {
			t.Fatalf("trial %d: cost %d exceeds rounded budget %d", trial, cost, k.capacity)
		}
		_, got := verifyPick(t, items, picks, budget)
		if got != rounded {
			t.Fatalf("trial %d: DP got %d, want %d for %v", trial, got, rounded, items)
		}
		pick, greedy, upper := k.choose(items)
		_, value := verifyPick(t, items, pick, budget)
		if value < max(rounded, greedy) || value != want || want > upper || greedy*2 < upper {
			t.Fatalf("trial %d: chose %d, rounded %d, greedy %d, exact %d, bound %d", trial, value, rounded, greedy, want, upper)
		}
	}
}

func TestGreedyMissAndRoundingMiss(t *testing.T) {
	// The best density takes space needed by the two more valuable files.
	k := newKnapsack(50)
	items := []Item{{Bytes: 10, Value: 60}, {Bytes: 20, Value: 100}, {Bytes: 30, Value: 120}}
	pick, greedy, upper := k.choose(items)
	if greedy != 160 || upper != 240 || !slices.Equal(pick, []bool{false, true, true}) {
		t.Fatalf("got %v, greedy %d, upper %d", pick, greedy, upper)
	}
	// 4000 and 6000 bytes fit exactly, but round to 3277 and 4916
	// units. The scaled DP beats greedy but the small search does better.
	k = newKnapsack(10000)
	items = []Item{{Bytes: 2000, Value: 60}, {Bytes: 4000, Value: 100}, {Bytes: 6000, Value: 120}}
	pick, greedy, upper = k.choose(items)
	exact, rounded := brute(items, k.budget)
	if exact != 220 || rounded != 180 || greedy != 160 || upper != 240 || !slices.Equal(pick, []bool{false, true, true}) {
		t.Fatalf("got %v, exact %d, rounded %d, greedy %d, upper %d", pick, exact, rounded, greedy, upper)
	}
	// With more than 16 files the bounded table still beats greedy here.
	for len(items) <= exactExposureFiles {
		items = append(items, Item{Bytes: 10000, Value: 1})
	}
	pick, greedy, upper = k.choose(items)
	if _, got := verifyPick(t, items, pick, k.budget); got != 180 || greedy != 160 || upper != 240 {
		t.Fatalf("scaled choice %v, value %d, greedy %d, upper %d", pick, got, greedy, upper)
	}
	// Here the fractional bound leaves room for improvement, but greedy
	// finds an exact fit that rounding would throw away.
	items = []Item{{Bytes: 3000, Value: 90}, {Bytes: 7500, Value: 160}, {Bytes: 7000, Value: 140}}
	pick, greedy, upper = k.choose(items)
	exact, rounded = brute(items, k.budget)
	if exact != 230 || rounded != 160 || greedy != 230 || upper != 239 || !slices.Equal(pick, []bool{true, false, true}) {
		t.Fatalf("lost feasible greedy choice %v, %d, %d", pick, greedy, upper)
	}
}

func TestTableBoundAndBestSingleton(t *testing.T) {
	k := newKnapsack(1<<63 - 1)
	if len(k.left) != maxUnits+1 || len(k.right) != maxUnits+1 || k.weight(1<<32) != 1 {
		t.Fatal("the byte budget affects the table limit")
	}
	k = newKnapsack(100)
	items := []Item{{Bytes: 1, Value: 2}, {Bytes: 100, Value: 100}}
	pick, greedy, upper := k.choose(items)
	if greedy != 100 || upper != 101 || !slices.Equal(pick, []bool{false, true}) {
		t.Fatalf("got %v, greedy %d, upper %d", pick, greedy, upper)
	}
}
