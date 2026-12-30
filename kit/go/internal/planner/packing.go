// SPDX-License-Identifier: Apache-2.0 OR MIT

package planner

import (
	"cmp"
	"slices"
)

// First fit decreasing keeps a feasible packing while exact search tries
// smaller counts in order. Only a completely disproved count raises the
// lower bound. Sorting and first fit take O(n log n) time and O(n) space.
// For n <= 20 the search adds at most L placements across all counts,
// O(L*n²) time including symmetry checks and O(n) extra space.
const (
	maxSearchFiles = 20
	maxPlacements  = 100000
)

func lowerBound(items []Item, budget int64) int {
	var total int64
	large := 0
	for _, f := range items {
		total += f.Bytes
		if f.Bytes > budget/2 {
			large++ // No two of these files can share a night.
		}
	}
	if total == 0 {
		return 0
	}
	return max(large, int(1+(total-1)/budget))
}

func (p *Planner) pack(limit int) {
	slices.SortFunc(p.items, func(a, b Item) int {
		return cmp.Or(cmp.Compare(b.Bytes, a.Bytes), cmp.Compare(a.Path, b.Path))
	})
	plan := &p.plan
	bins, count := firstFit(p.items, plan.PerNight)
	switch {
	case count == plan.LowerBound:
		plan.Search = "not_needed"
	case len(p.items) > maxSearchFiles:
		plan.Search = "file_limit"
	default:
		plan.Search = "complete"
		trial := make([]int, len(p.items))
		for plan.LowerBound < count {
			free := make([]int64, plan.LowerBound)
			for i := range free {
				free[i] = plan.PerNight
			}
			if fits(p.items, free, trial, &limit) {
				bins, count = trial, plan.LowerBound
				break
			}
			if limit < 0 {
				plan.Search = "work_limit"
				break
			}
			plan.LowerBound++
		}
	}
	plan.Nights = make([]Night, count)
	for i, b := range bins {
		plan.Nights[b].add(p.items[i])
	}
	// Reordering complete nights cannot change feasibility or length.
	// Keep creation order on ties so that directory order never decides.
	for i := range plan.Nights {
		plan.Nights[i].Number = i + 1
	}
	slices.SortFunc(plan.Nights, func(a, b Night) int {
		return cmp.Or(cmp.Compare(b.Value, a.Value), cmp.Compare(a.Number, b.Number))
	})
	for i := range plan.Nights {
		plan.Nights[i].Number = i + 1
	}
}

// Each tree node stores the most space left in its range of nights.
// Descending left whenever possible finds the first fit in O(log n),
// even when nearly every file needs a night of its own.
func firstFit(items []Item, budget int64) ([]int, int) {
	base := 1
	for base < len(items) {
		base *= 2
	}
	free := make([]int64, 2*base)
	bins := make([]int, len(items))
	count := 0
	for i, f := range items {
		node := 1
		if free[node] < f.Bytes {
			node = base + count
			free[node] = budget
			count++
		} else {
			for node < base {
				node *= 2
				if free[node] < f.Bytes {
					node++
				}
			}
		}
		bins[i] = node - base
		free[node] -= f.Bytes
		for node /= 2; node > 0; node /= 2 {
			free[node] = max(free[node*2], free[node*2+1])
		}
	}
	return bins, count
}

// Nights with the same remaining space are interchangeable for feasibility.
// A negative allowance signals an interrupted search, never an impossibility.
func fits(items []Item, free []int64, bins []int, allowance *int) bool {
	if len(items) == 0 {
		return true
	}
	size := items[0].Bytes
	for i, space := range free {
		if space < size || slices.Contains(free[:i], space) {
			continue
		}
		*allowance--
		if *allowance < 0 {
			return false
		}
		free[i] -= size
		bins[0] = i
		if fits(items[1:], free, bins[1:], allowance) {
			return true
		}
		free[i] = space
		if *allowance < 0 {
			return false
		}
	}
	return false
}
