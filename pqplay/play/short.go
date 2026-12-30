// SPDX-License-Identifier: Apache-2.0 OR MIT

package play

import (
	"cmp"
	"fmt"
	"math"
	"slices"
	"strings"
)

// ShortSelection covers every distinct (protocol, question, answer) in
// the input. Pairs counts unknown too. Timed names the protocols where
// all scenarios have comparable times, so the price is in milliseconds.
type ShortSelection struct {
	Scenarios []Scenario
	Omitted   []string
	Pairs     int
	Timed     []string
}

func (s ShortSelection) Summary() string {
	basis := "scenario count"
	if len(s.Timed) > 0 {
		basis = "total estimated time for " + strings.Join(s.Timed, ", ") + " and scenario count for other protocols"
	}
	return fmt.Sprintf("Short selection of %s covers %s. Proved smallest by %s. A full run adds %s.",
		counted(len(s.Scenarios), "scenario"), counted(s.Pairs, "question and answer pair"), basis, counted(len(s.Omitted), "scenario"))
}

func counted(n int, noun string) string {
	if n != 1 {
		noun += "s"
	}
	return fmt.Sprintf("%d %s", n, noun)
}

// Short solves each protocol independently. A TLS answer cannot replace
// the same answer after STARTTLS. Number order breaks ties reproducibly.
func Short(list []Scenario) (ShortSelection, error) {
	items := slices.Clone(list)
	slices.SortFunc(items, func(a, b Scenario) int {
		return cmp.Or(cmp.Compare(a.Number, b.Number), cmp.Compare(a.ID, b.ID))
	})
	var protocols []Protocol
	byProtocol := map[Protocol][]Scenario{}
	seen := map[string]bool{}
	for _, s := range items {
		if s.ID == "" || seen[s.ID] {
			return ShortSelection{}, fmt.Errorf("empty or repeated scenario id %q", s.ID)
		}
		seen[s.ID] = true
		if byProtocol[s.Protocol] == nil {
			protocols = append(protocols, s.Protocol)
		}
		byProtocol[s.Protocol] = append(byProtocol[s.Protocol], s)
	}
	result := ShortSelection{Scenarios: []Scenario{}}
	keep := map[string]bool{}
	for _, p := range protocols {
		group := byProtocol[p]
		timed := !slices.ContainsFunc(group, func(s Scenario) bool { return s.Millis == 0 })
		if timed {
			result.Timed = append(result.Timed, string(p))
		}
		c, err := buildCover(group, timed)
		if err != nil {
			return ShortSelection{}, err
		}
		result.Pairs += len(c.choices)
		for _, order := range c.components() {
			// Share the scratch space. Each search restores hits and
			// exclusions, but needs its own minimum and result.
			part := *c
			part.order = order
			part.search(nil, 0)
			for _, i := range part.best {
				for _, id := range part.units[i].ids {
					keep[id] = true
				}
			}
		}
	}
	for _, s := range items {
		if keep[s.ID] {
			result.Scenarios = append(result.Scenarios, s)
		} else {
			result.Omitted = append(result.Omitted, s.ID)
		}
	}
	return result, nil
}

type unit struct {
	ids   []string
	pairs []int
	price int64
}

type cover struct {
	units    []unit
	choices  [][]int // pair to units, in permanent number order
	order    []int   // rarest pair first
	hits     []int
	excluded []int  // depth that ruled out this unit
	used     []bool // scratch for the lower bound
	best     []int
	minimum  int64
}

func buildCover(group []Scenario, timed bool) (*cover, error) {
	type pair struct {
		q Question
		a Answer
	}
	byID := make(map[string]Scenario, len(group))
	for _, s := range group {
		byID[s.ID] = s
	}
	c := &cover{}
	index := map[pair]int{}
	var keys []pair
	assigned := map[string]bool{}
	var total int64
	for _, s := range group {
		if assigned[s.ID] {
			continue
		}
		u := unit{ids: []string{s.ID}}
		if s.Twin != "" {
			if s.Twin == s.ID || byID[s.Twin].Twin != s.ID {
				return nil, fmt.Errorf("%s needs its reciprocal twin %q in the same protocol and selection", s.ID, s.Twin)
			}
			u.ids = append(u.ids, s.Twin)
		}
		for _, id := range u.ids {
			item := byID[id]
			assigned[id] = true
			price := int64(1)
			if timed {
				price = item.Millis
			}
			if item.Millis < 0 || price > math.MaxInt64-total {
				return nil, fmt.Errorf("%s: invalid scenario time or total", id)
			}
			total += price
			u.price += price
			for _, f := range item.Facts {
				if f.Answer == Unknown && item.Twin == "" {
					return nil, fmt.Errorf("%s: unknown %s needs a twin", id, f.Question)
				}
				k := pair{f.Question, f.Answer}
				j, ok := index[k]
				if !ok {
					j = len(index)
					index[k] = j
					keys = append(keys, k)
					c.order = append(c.order, j)
					c.choices = append(c.choices, nil)
				}
				// Both twins may state the same fact.
				v := c.choices[j]
				if len(v) == 0 || v[len(v)-1] != len(c.units) {
					c.choices[j] = append(v, len(c.units))
					u.pairs = append(u.pairs, j)
				}
			}
		}
		c.units = append(c.units, u)
	}
	// Factories can assemble their facts in any order.
	slices.SortFunc(c.order, func(a, b int) int {
		return cmp.Or(cmp.Compare(len(c.choices[a]), len(c.choices[b])),
			cmp.Compare(keys[a].q, keys[b].q), cmp.Compare(keys[a].a, keys[b].a))
	})
	c.hits = make([]int, len(index))
	c.excluded = make([]int, len(c.units))
	c.used = make([]bool, len(c.units))
	return c, nil
}

// Pairs linked through a unit must stay in the same search. Walk each
// incidence in both directions once, then filter the original order so
// ties break as before. O(n+f) time and space.
func (c *cover) components() [][]int {
	group := make([]int, len(c.order))
	seen := make([]bool, len(c.units))
	var orders [][]int
	var queue []int
	for _, start := range c.order {
		if group[start] != 0 {
			continue
		}
		orders = append(orders, nil)
		group[start] = len(orders)
		queue = append(queue[:0], start)
		for head := 0; head < len(queue); head++ {
			for _, i := range c.choices[queue[head]] {
				if seen[i] {
					continue
				}
				seen[i] = true
				for _, j := range c.units[i].pairs {
					if group[j] == 0 {
						group[j] = len(orders)
						queue = append(queue, j)
					}
				}
			}
		}
	}
	for _, j := range c.order {
		k := group[j] - 1
		orders[k] = append(orders[k], j)
	}
	return orders
}

// hits counts exactly the units on the current path. Every completion
// must take a unit for the first uncovered pair. Partition by the first
// such unit taken, excluding earlier alternatives in later branches.
// With n units and f facts, at most 2^n subsets, O(n+f) work per node
// and O(n+f) space including the path and both incidence lists.
func (c *cover) search(path []int, price int64) {
	next := -1
	clear(c.used)
	bound := price
	for _, j := range c.order {
		if c.hits[j] != 0 {
			continue
		}
		if next < 0 {
			next = j
		}
		// Only sum minima for pairs with disjoint available units.
		// Otherwise one choice could pay for two pairs at once.
		var cheapest int64
		overlap := false
		for _, i := range c.choices[j] {
			if c.excluded[i] != 0 {
				continue
			}
			if c.used[i] {
				overlap = true
				break
			}
			if cheapest == 0 || c.units[i].price < cheapest {
				cheapest = c.units[i].price
			}
		}
		if overlap {
			continue
		}
		if cheapest == 0 {
			return
		}
		bound += cheapest
		for _, i := range c.choices[j] {
			c.used[i] = true
		}
	}
	if c.best != nil && bound >= c.minimum {
		return
	}
	if next < 0 {
		c.minimum, c.best = price, slices.Clone(path)
		return
	}
	depth := len(path) + 1
	for _, i := range c.choices[next] {
		if c.excluded[i] != 0 {
			continue
		}
		u := c.units[i]
		for _, j := range u.pairs {
			c.hits[j]++
		}
		c.search(append(path, i), price+u.price)
		for _, j := range u.pairs {
			c.hits[j]--
		}
		c.excluded[i] = depth
	}
	for _, i := range c.choices[next] {
		if c.excluded[i] == depth {
			c.excluded[i] = 0
		}
	}
}
