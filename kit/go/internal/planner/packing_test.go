// SPDX-License-Identifier: Apache-2.0 OR MIT

package planner

import (
	"math"
	"math/rand/v2"
	"reflect"
	"slices"
	"strconv"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/census"
)

// Enumerate subsets for the first night of every possible remaining set.
// This oracle needs neither a file order nor a trial number of nights.
func bruteNights(items []Item, budget int64) int {
	best := make([]int, 1<<len(items))
	for mask := 1; mask < len(best); mask++ {
		best[mask] = len(items)
		for set := mask; set != 0; set = (set - 1) & mask {
			var size int64
			for i, f := range items {
				if set>>i&1 != 0 {
					size += f.Bytes
				}
			}
			if size <= budget {
				best[mask] = min(best[mask], 1+best[mask^set])
			}
		}
	}
	return best[len(best)-1]
}

func TestBothGoalsAgainstBruteForce(t *testing.T) {
	r := rand.New(rand.NewPCG(9, 37))
	for trial := range 300 {
		budget := 1 + r.Int64N(30)
		if trial%2 == 0 {
			budget *= 10001
		}
		items := make([]Item, r.IntN(10))
		for i := range items {
			items[i] = Item{Path: strconv.Itoa(i), Bytes: 1 + r.Int64N(budget), Value: 1 + r.Int64N(500)}
		}
		minimum := bruteNights(items, budget)
		desc := slices.Clone(items)
		slices.SortFunc(desc, func(a, b Item) int { return int(b.Bytes - a.Bytes) })
		assignment, count := firstFit(desc, budget)
		if count < minimum || 9*count > 11*minimum+6 {
			t.Fatalf("trial %d: first fit decreasing used %d nights for an optimum of %d", trial, count, minimum)
		}
		// Check the tree against a linear scan, including ties and gaps.
		loads := make([]int64, len(desc))
		for i, f := range desc {
			want := slices.IndexFunc(loads, func(load int64) bool { return load+f.Bytes <= budget })
			if assignment[i] != want {
				t.Fatalf("trial %d: first fit picked %d, want %d", trial, assignment[i], want)
			}
			loads[want] += f.Bytes
		}
		for _, goal := range []Goal{Exposure, FewestNights} {
			p := New(budget, []string{"r"}, 1)
			p.items = slices.Clone(items)
			got := p.Schedule(goal)
			if got.Goal != goal || got.LowerBound > minimum || got.LowerBound < 0 ||
				got.Shortest != (got.LowerBound == len(got.Nights)) ||
				goal == FewestNights && (!got.Shortest || len(got.Nights) != minimum) {
				t.Fatalf("trial %d, minimum %d: %+v", trial, minimum, got)
			}
			left := slices.Clone(items)
			for i, night := range got.Nights {
				if goal == Exposure {
					want, _ := brute(left, budget)
					if night.Value != want || night.UpperBound < want || night.GreedyValue > want {
						t.Fatalf("trial %d: want %d for %v, got %+v", trial, want, left, night)
					}
				} else if night.Comparison != nil || i > 0 && got.Nights[i-1].Value < night.Value {
					t.Fatalf("trial %d: wrong comparison or order %+v", trial, got)
				}
				var size, score int64
				for _, f := range night.Files {
					j := slices.IndexFunc(left, func(it Item) bool { return reflect.DeepEqual(it, f) })
					if j < 0 {
						t.Fatalf("trial %d: file repeated or changed: %+v", trial, f)
					}
					left = slices.Delete(left, j, j+1)
					size += f.Bytes
					score += f.Value
				}
				if night.Number != i+1 || size == 0 || size > budget || size != night.Bytes || score != night.Value {
					t.Fatalf("trial %d: invalid night %+v", trial, night)
				}
			}
			if len(left) > 0 {
				t.Fatalf("trial %d: missing %v", trial, left)
			}
		}
	}
}

func TestFullSearchBudget(t *testing.T) {
	// No three files fit together. Nine nights are impossible but there
	// are many ways to try pairing the files before that becomes clear.
	p := New(100, nil, 1)
	for i := range 20 {
		p.items = append(p.items, Item{Path: strconv.Itoa(i), Bytes: int64(34 + i), Value: int64(i + 1)})
	}
	plan := p.Schedule(FewestNights)
	if plan.Search != "work_limit" || plan.Shortest || plan.LowerBound != 9 || len(plan.Nights) != 10 {
		t.Fatalf("expected the unproven first fit packing after the work limit, got %+v", plan)
	}
}

func TestSearchProofAndLimits(t *testing.T) {
	// First fit puts 6 with 3. Each must instead go with two other files.
	for _, tc := range []struct {
		sizes               []int64
		limit, count, bound int
		search              string
	}{
		{[]int64{6, 5, 3, 2, 2, 2}, maxPlacements, 2, 2, "complete"},
		{[]int64{6, 5, 3, 2, 2, 2}, 1, 3, 2, "work_limit"},
		{[]int64{4, 4, 4, 4, 4}, maxPlacements, 3, 3, "complete"},
		{[]int64{6, 6, 6}, 0, 3, 3, "not_needed"},
		{slices.Repeat([]int64{4}, maxSearchFiles+1), maxPlacements, 11, 9, "file_limit"},
	} {
		p := New(10, nil, 1)
		for i, b := range tc.sizes {
			p.items = append(p.items, Item{Path: strconv.Itoa(i), Bytes: b, Value: int64(i + 1)})
		}
		p.plan.LowerBound = lowerBound(p.items, 10)
		p.pack(tc.limit)
		if len(p.plan.Nights) != tc.count || p.plan.LowerBound != tc.bound || p.plan.Search != tc.search {
			t.Errorf("want %+v, got %+v", tc, p.plan)
		}
		var seen int
		for i, night := range p.plan.Nights {
			seen += len(night.Files)
			if night.Bytes > 10 || i > 0 && night.Value > p.plan.Nights[i-1].Value {
				t.Errorf("bad packing after search: %+v", p.plan)
			}
		}
		if seen != len(tc.sizes) {
			t.Errorf("packed %d of %d files", seen, len(tc.sizes))
		}
	}
}

func TestBoundsExcludeOversizedAndHandleLargeBudgets(t *testing.T) {
	for _, goal := range []Goal{Exposure, FewestNights} {
		for _, b := range []int64{1, 10, math.MaxInt64} {
			p := New(b, []string{"s"}, 1)
			for i, size := range []int64{7, 7, 7, 7, 11} {
				if err := p.Add(census.File{Path: strconv.Itoa(i), Suite: "s", Bytes: size}); err != nil {
					t.Fatal(err)
				}
			}
			want := map[int64]int{1: 0, 10: 4, math.MaxInt64: 1}[b]
			oversized := map[int64]int{1: 5, 10: 1, math.MaxInt64: 0}[b]
			got := p.Schedule(goal)
			if !got.Shortest || got.LowerBound != want || len(got.Nights) != want || len(got.Oversized) != oversized {
				t.Errorf("wrong bound or omitted file: %+v", got)
			}
		}
	}
}
