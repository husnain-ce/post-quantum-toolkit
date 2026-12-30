// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package planner schedules files by exposure or by number of nights.
// For exposure, solve a knapsack for one night at a time. After i files,
// row[c] is the best value of a subset of those files costing at most c
// units. Descending c keeps the source in the previous row, so each file
// can be taken only once. For B bytes and C = min(B, 8192), each weight
// rounds up by less than B/C bytes. Every answer fits. Even an exact fit
// can be lost, but any k files with k*B/C bytes to spare still fit.
//
// Reconstruct by splitting both the items and the capacity. At each level
// the capacities sum to at most C while the longest list halves. This costs
// O(n*C) time per night and O(C+n) space, with only two rows of DP cells.
// Repeating for up to n nights costs O(n²*C) in the worst case. For up to
// 16 files we can avoid rounding by trying subsets in bytes. The number of
// subsets across all such nights is at most 2^16 + 2^15 + ... + 2.
package planner

import "cmp"

const (
	maxUnits           = 8192
	exactExposureFiles = 16
)

type Item struct {
	Path    string   `json:"path"`
	Bytes   int64    `json:"bytes"`
	Matches []string `json:"matches"`
	AgeDays int64    `json:"age_days"`
	Value   int64    `json:"value"`
}

type knapsack struct {
	budget   int64
	capacity int
	left     []int64
	right    []int64
}

func newKnapsack(budget int64) *knapsack {
	c := int(min(budget, maxUnits))
	return &knapsack{budget, c, make([]int64, c+1), make([]int64, c+1)}
}

func (k *knapsack) weight(bytes int64) int {
	// Subtract before dividing so even a MaxInt64 budget works.
	return 1 + int((bytes*int64(k.capacity)-1)/k.budget)
}

func (k *knapsack) fill(row []int64, items []Item) {
	clear(row)
	for _, item := range items {
		w := k.weight(item.Bytes)
		for c := len(row) - 1; c >= w; c-- {
			row[c] = max(row[c], row[c-w]+item.Value)
		}
	}
}

func (k *knapsack) solve(items []Item, capacity int, picked []bool) {
	if capacity == 0 || len(items) == 0 {
		return
	}
	if len(items) == 1 {
		picked[0] = k.weight(items[0].Bytes) <= capacity
		return
	}
	mid := len(items) / 2
	k.fill(k.left[:capacity+1], items[:mid])
	k.fill(k.right[:capacity+1], items[mid:])
	// Every feasible subset has one of these splits. Once we know which,
	// the recursive calls can reuse both rows without losing a decision.
	best, split := int64(-1), 0
	for c := range capacity + 1 {
		if v := k.left[c] + k.right[capacity-c]; v >= best {
			best, split = v, c
		}
	}
	k.solve(items[:mid], split, picked[:mid])
	k.solve(items[mid:], capacity-split, picked[mid:])
}

// HFC sizes are below 4.3 billion bytes and scores below 280 million.
// The exact cross products and fractional value numerator fit in int64.
func byDensity(a, b Item) int {
	return cmp.Or(cmp.Compare(b.Value*a.Bytes, a.Value*b.Bytes), cmp.Compare(a.Path, b.Path))
}

// Items are in descending value per byte and each fits alone. The fractional
// optimum takes a prefix and part of the first file that does not fit. Round
// that value down for an integer upper bound. Greedy continues past that
// file and also tries the best singleton. Together the prefix and singleton
// cover the bound, so the better feasible choice is worth at least half.
func (k *knapsack) greedy(items []Item) (picked []bool, value, upper int64, optimal bool) {
	picked = make([]bool, len(items))
	left, best := k.budget, 0
	smallest, largest := items[0].Bytes, items[0].Bytes
	partial := false
	for i, item := range items {
		smallest = min(smallest, item.Bytes)
		largest = max(largest, item.Bytes)
		if item.Value > items[best].Value {
			best = i
		}
		if item.Bytes <= left {
			picked[i] = true
			value += item.Value
			left -= item.Bytes
		} else if !partial {
			upper = value + left*item.Value/item.Bytes
			partial = true
		}
	}
	if !partial {
		upper = value
	}
	if items[best].Value > value {
		clear(picked)
		picked[best] = true
		value = items[best].Value
	}
	// Equal sizes put the most valuable files first. If all sizes exceed
	// half the budget, no pair fits and the best singleton is optimal.
	optimal = value == upper || smallest == largest || smallest > k.budget/2
	return
}

func (k *knapsack) choose(items []Item) ([]bool, int64, int64) {
	picked, greedy, upper, optimal := k.greedy(items)
	if optimal {
		return picked, greedy, upper
	}
	if k.budget > maxUnits && len(items) <= exactExposureFiles {
		value, mask := bestSubset(items, k.budget)
		if value > greedy {
			for i := range picked {
				picked[i] = mask>>i&1 != 0
			}
		}
		return picked, greedy, upper
	}
	// Scaling may discard a better feasible set. Keep the stronger answer.
	dp := make([]bool, len(items))
	k.solve(items, k.capacity, dp)
	var value int64
	for i := range dp {
		if dp[i] {
			value += items[i].Value
		}
	}
	if value > greedy {
		return dp, greedy, upper
	}
	return picked, greedy, upper
}

// Bit zero records whether the first file belonged to the better branch.
func bestSubset(items []Item, left int64) (value, mask int64) {
	if len(items) == 0 {
		return 0, 0
	}
	f := items[0]
	value, mask = bestSubset(items[1:], left)
	mask <<= 1
	if f.Bytes <= left {
		v, m := bestSubset(items[1:], left-f.Bytes)
		if v+f.Value > value {
			return v + f.Value, m<<1 | 1
		}
	}
	return value, mask
}
