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

func TestSixFilesFitThreeNights(t *testing.T) {
	p := New(500000, []string{"pure-1024"}, 1)
	for i, size := range []int64{71914, 141942, 211970, 281998, 352026, 422054} {
		if err := p.Add(census.File{Path: strconv.Itoa(i + 1), Suite: "pure-1024", Time: 1, Bytes: size}); err != nil {
			t.Fatal(err)
		}
	}
	plan := p.Schedule(FewestNights)
	if len(plan.Nights) != 3 {
		t.Fatalf("got %d nights, want 3 (6+1, 5+2, 4+3)", len(plan.Nights))
	}
	if plan.LowerBound != 3 || !plan.Shortest {
		t.Errorf("the total size proves that three nights are necessary: %+v", plan)
	}
	for _, night := range plan.Nights {
		if len(night.Files) != 2 || night.Bytes != 493968 {
			t.Errorf("expected a complementary pair, got %+v", night)
		}
	}
}

func TestExposureUsesExactBytesForSmallSets(t *testing.T) {
	p := New(10000, []string{"s"}, 1)
	p.items = []Item{{Path: "a", Bytes: 2000, Value: 60}, {Path: "b", Bytes: 4000, Value: 100}, {Path: "c", Bytes: 6000, Value: 120}}
	plan := p.Schedule(Exposure)
	if first := plan.Nights[0]; first.Value != 220 || first.Bytes != 10000 || first.GreedyValue != 160 {
		t.Fatalf("want 220 from the exact fit, got %+v", first)
	}
}

func TestValueAndTargets(t *testing.T) {
	const day = 86400
	p := New(4096, []string{"one", "s", "r", "one"}, 5000*day)
	for _, f := range []census.File{
		{Path: "old", Time: 1, Suite: "one", Bytes: 1025, Recipients: []string{"r", "q"}, Signer: "s"},
		{Path: "later", Time: 6000 * day, Suite: "two", Bytes: 1024, Recipients: []string{"q"}, Signer: "s"},
		{Path: "big", Time: 4998*day + 1, Suite: "two", Bytes: 4097, Recipients: []string{"r"}, Signer: "r"},
		{Path: "other", Suite: "two", Bytes: 3000, Recipients: []string{"q"}},
	} {
		if err := p.Add(f); err != nil {
			t.Fatal(err)
		}
	}
	result := p.Schedule(Exposure)
	want := []Item{
		{Path: "old", Bytes: 1025, Matches: []string{"one", "r", "s"}, AgeDays: 4999, Value: 3656},
		{Path: "later", Bytes: 1024, Matches: []string{"s"}, Value: 1},
	}
	if !reflect.DeepEqual(result.Retire, []string{"one", "r", "s"}) || len(result.Nights) != 1 ||
		!reflect.DeepEqual(result.Nights[0].Files, want) || !result.Nights[0].GreedyAsGood {
		t.Fatalf("got %+v", result)
	}
	if !reflect.DeepEqual(result.Oversized, []Item{{Path: "big", Bytes: 4097, Matches: []string{"r"}, AgeDays: 1, Value: 6}}) {
		t.Errorf("oversized %v", result.Oversized)
	}
}

func TestEveryNightAgainstEverySubset(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 11))
	for range 150 {
		budget := r.Int64N(70) + 1
		p := New(budget, []string{"r"}, 1)
		for i := range 1 + r.IntN(10) {
			p.items = append(p.items, Item{Path: strconv.Itoa(i), Bytes: 1 + r.Int64N(budget), Value: 1 + r.Int64N(500)})
		}
		left := slices.Clone(p.items)
		result := p.Schedule(Exposure)
		for i, night := range result.Nights {
			want, _ := brute(left, budget)
			var bytes, value int64
			for _, f := range night.Files {
				j := slices.IndexFunc(left, func(it Item) bool { return it.Path == f.Path })
				if j < 0 {
					t.Fatal("repeated or unknown file", f)
				}
				left = slices.Delete(left, j, j+1)
				bytes += f.Bytes
				value += f.Value
			}
			if night.Number != i+1 || bytes > budget || bytes != night.Bytes || value != want || value != night.Value ||
				night.UpperBound < want || night.GreedyAsGood != (night.GreedyValue == value) {
				t.Fatalf("budget %d, optimum %d, night %+v", budget, want, night)
			}
		}
		if len(left) != 0 {
			t.Error("files dropped", left)
		}
	}
}

func TestTieOrderAndMaxBudget(t *testing.T) {
	for _, budget := range []int64{1, math.MaxInt64} {
		p := New(budget, []string{"r"}, 1)
		for _, path := range []string{"z", "b", "a"} {
			if err := p.Add(census.File{Path: path, Bytes: 1, Recipients: []string{"r"}}); err != nil {
				t.Fatal(err)
			}
		}
		var paths []string
		for _, night := range p.Schedule(Exposure).Nights {
			for _, f := range night.Files {
				paths = append(paths, f.Path)
			}
		}
		if !slices.Equal(paths, []string{"a", "b", "z"}) {
			t.Error(paths)
		}
	}
}
