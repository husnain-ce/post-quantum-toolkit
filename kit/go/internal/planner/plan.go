// SPDX-License-Identifier: Apache-2.0 OR MIT

package planner

import (
	"cmp"
	"errors"
	"slices"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/census"
)

type Goal string

const (
	Exposure     Goal = "exposure"
	FewestNights Goal = "nights"
)

// Only an exposure plan compares choices for a single night.
type Comparison struct {
	GreedyValue  int64 `json:"greedy_value"`
	GreedyAsGood bool  `json:"greedy_as_good"`
	UpperBound   int64 `json:"upper_bound"`
}

type Night struct {
	Number int   `json:"night"`
	Bytes  int64 `json:"bytes"`
	Value  int64 `json:"value"`
	*Comparison
	Files []Item `json:"files"`
}

func (n *Night) add(item Item) {
	n.Files = append(n.Files, item)
	n.Bytes += item.Bytes
	n.Value += item.Value
}

type Plan struct {
	AsOf       int64    `json:"as_of_unix"`
	PerNight   int64    `json:"per_night_bytes"`
	Retire     []string `json:"retire"`
	Goal       Goal     `json:"goal"`
	LowerBound int      `json:"lower_bound_nights"`
	Shortest   bool     `json:"shortest_proven"`
	Search     string   `json:"exact_search,omitempty"`
	Units      int      `json:"units_per_night,omitempty"`
	Nights     []Night  `json:"nights"`
	Oversized  []Item   `json:"oversized"`
}

type Planner struct {
	plan    Plan
	targets map[string]bool
	items   []Item
}

// New takes a positive byte budget and a single clock reading for all files.
func New(budget int64, retire []string, now int64) *Planner {
	names := slices.Clone(retire)
	slices.Sort(names)
	p := &Planner{
		plan: Plan{
			AsOf: now, PerNight: budget, Retire: slices.Compact(names),
			Nights: []Night{}, Oversized: []Item{},
		},
		targets: make(map[string]bool),
	}
	for _, name := range p.plan.Retire {
		p.targets[name] = true
	}
	return p
}

// Add retains only matches. Each distinct retiring dependency contributes the
// file size in started KiB. Age breaks many ties, with a cap so a forged date
// cannot contribute more than 3650 points. A future claim contributes no age.
func (p *Planner) Add(f census.File) error {
	var matches []string
	for _, id := range f.Recipients {
		if p.targets[id] {
			matches = append(matches, id)
		}
	}
	if p.targets[f.Signer] && !slices.Contains(matches, f.Signer) {
		matches = append(matches, f.Signer)
	}
	if p.targets[f.Suite] {
		matches = append(matches, f.Suite)
	}
	if len(matches) == 0 {
		return nil
	}
	// This also bounds the sum of the scores and sizes well below 2^63.
	if len(p.items)+len(p.plan.Oversized) >= 1<<20 {
		return errors.New("more than 1048576 matching files. Plan smaller sets of folders")
	}
	slices.Sort(matches)
	days := max(0, p.plan.AsOf-int64(f.Time)) / 86400
	value := (f.Bytes+1023)/1024*int64(len(matches)) + min(days, 3650)
	item := Item{Path: f.Path, Bytes: f.Bytes, AgeDays: days, Matches: matches, Value: value}
	if f.Bytes > p.plan.PerNight {
		p.plan.Oversized = append(p.plan.Oversized, item)
	} else {
		p.items = append(p.items, item)
	}
	return nil
}

// Schedule consumes the candidates. Only files that can move count toward
// the lower bound. Reaching it proves the length even in exposure mode.
func (p *Planner) Schedule(goal Goal) Plan {
	slices.SortFunc(p.plan.Oversized, func(a, b Item) int { return cmp.Compare(a.Path, b.Path) })
	p.plan.Goal = goal
	p.plan.LowerBound = lowerBound(p.items, p.plan.PerNight)
	if goal == FewestNights {
		p.pack(maxPlacements)
	} else {
		p.byExposure()
	}
	p.items = nil
	p.plan.Shortest = len(p.plan.Nights) == p.plan.LowerBound
	return p.plan
}

// Removing selected files in place keeps the density order for the next night.
func (p *Planner) byExposure() {
	slices.SortFunc(p.items, byDensity)
	k := newKnapsack(p.plan.PerNight)
	p.plan.Units = k.capacity
	for len(p.items) != 0 {
		picked, greedy, upper := k.choose(p.items)
		night := Night{Number: len(p.plan.Nights) + 1, Comparison: &Comparison{GreedyValue: greedy, UpperBound: upper}}
		left := p.items[:0]
		for i, item := range p.items {
			if picked[i] {
				night.add(item)
			} else {
				left = append(left, item)
			}
		}
		night.GreedyAsGood = night.Value == greedy
		p.plan.Nights = append(p.plan.Nights, night)
		p.items = left
	}
}
