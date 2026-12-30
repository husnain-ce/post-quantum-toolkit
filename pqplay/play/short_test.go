// SPDX-License-Identifier: Apache-2.0 OR MIT

package play

import (
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"testing"
)

// For one protocol, dp[mask] is the cheapest way to cover exactly mask
// with offers seen so far. Either twin offers both, so taking a pair twice
// cannot improve a price. For n scenarios and p pairs this costs O(n*2^p)
// time and O(n+2^p) space. Keep p small in generated catalogues.
func minimumByMask(list []Scenario, chosen map[string]bool, timed bool) (int, int, int) {
	type fact struct {
		q Question
		a Answer
	}
	bits := map[fact]int{}
	mask, cost := map[string]int{}, map[string]int{}
	for _, s := range list {
		cost[s.ID] = 1
		if timed {
			cost[s.ID] = int(s.Millis)
		}
		for _, f := range s.Facts {
			k := fact{f.Question, f.Answer}
			if bits[k] == 0 {
				bits[k] = 1 << len(bits)
			}
			mask[s.ID] |= bits[k]
		}
	}
	dp := make([]int, 1<<len(bits))
	for m := 1; m < len(dp); m++ {
		dp[m] = math.MaxInt
	}
	got, covered := 0, 0
	for _, s := range list {
		if chosen[s.ID] {
			got += cost[s.ID]
			covered |= mask[s.ID]
		}
		offer := mask[s.ID] | mask[s.Twin]
		for m := len(dp) - 1; m >= 0; m-- {
			if dp[m] != math.MaxInt {
				dp[m|offer] = min(dp[m|offer], dp[m]+cost[s.ID]+cost[s.Twin])
			}
		}
	}
	if covered != len(dp)-1 {
		got = -1
	}
	return len(bits), dp[len(dp)-1], got
}

func TestShortAgainstCoveredSets(t *testing.T) {
	r := rand.New(rand.NewPCG(21, 30))
	for trial := range 5000 {
		var list []Scenario
		groups := map[Protocol][]Scenario{}
		for _, p := range []Protocol{TLS, SMTP} {
			n := 1 + r.IntN(13)
			missing := r.IntN(n + 1)
			for i := range n {
				s := Scenario{ID: fmt.Sprint(p, i), Number: len(list), Protocol: p, Millis: 1 + r.Int64N(4)}
				if i == missing && trial%2 == 0 {
					s.Millis = 0
				}
				if i%2 == 0 && i+1 < n && r.IntN(3) == 0 {
					s.Twin = fmt.Sprint(p, i+1)
				} else if i > 0 && list[len(list)-1].Twin == s.ID {
					s.Twin = list[len(list)-1].ID
				}
				for _, q := range []Question{QTLS10, QTLS11, QTLS12, QTLS13} {
					if r.IntN(2) == 0 || (trial%7 == 0 && p == SMTP) {
						continue
					}
					answers := []Answer{Yes, No}
					if s.Twin != "" {
						answers = append(answers, Unknown)
					}
					s.Facts = append(s.Facts, Fact{Question: q, Answer: answers[r.IntN(len(answers))]})
				}
				list = append(list, s)
				groups[p] = append(groups[p], s)
			}
		}
		r.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
		result, err := Short(list)
		if err != nil {
			t.Fatalf("trial %d: %v", trial, err)
		}
		chosen := map[string]bool{}
		for _, s := range result.Scenarios {
			chosen[s.ID] = true
		}
		for _, s := range list {
			if chosen[s.ID] == slices.Contains(result.Omitted, s.ID) || (s.Twin != "" && chosen[s.Twin] != chosen[s.ID]) {
				t.Fatalf("trial %d: lost, repeated or split %s", trial, s.ID)
			}
		}
		pairs := 0
		for p, group := range groups {
			timed := !slices.ContainsFunc(group, func(s Scenario) bool { return s.Millis == 0 })
			count, want, got := minimumByMask(group, chosen, timed)
			if got != want || timed != slices.Contains(result.Timed, string(p)) {
				t.Fatalf("trial %d %s: cost %d, want %d, timed %t: %+v", trial, p, got, want, timed, group)
			}
			pairs += count
		}
		slices.Reverse(list)
		again, err := Short(list)
		if pairs != result.Pairs || err != nil || !slices.Equal(result.Omitted, again.Omitted) {
			t.Fatalf("trial %d: wrong pair count or unstable tie: %v %v %v", trial, result, again, err)
		}
	}
}

// Each triangle needs two servers, but disjoint sources only prove one.
// A search that treats them as one problem revisits the same choices.
func triangles(n int) []Scenario {
	var list []Scenario
	for i := range n {
		for j := range 3 {
			s := Scenario{ID: fmt.Sprint(len(list)), Number: len(list), Protocol: TLS}
			for _, k := range []int{j, (j + 1) % 3} {
				s.Facts = append(s.Facts, Fact{Question: Question(fmt.Sprint(3*i + k)), Answer: Yes})
			}
			list = append(list, s)
		}
	}
	return list
}

func BenchmarkShortTriangles(b *testing.B) {
	for _, n := range []int{7, 10, 12} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			list := triangles(n)
			b.ResetTimer()
			for b.Loop() {
				got, err := Short(list)
				if err != nil || len(got.Scenarios) != 2*n {
					b.Fatal(got, err)
				}
			}
		})
	}
}

func TestShortIndependentGroups(t *testing.T) {
	list := triangles(12)
	// A twin couples two triangles even when they have no facts in common.
	list[0].Twin, list[3].Twin = list[3].ID, list[0].ID
	c, err := buildCover(list, false)
	if err != nil {
		t.Fatal(err)
	}
	if groups := c.components(); len(groups) != 11 || len(groups[0]) != 6 {
		t.Fatal("wrong partition", groups)
	}
	c.search(nil, 0)
	got, err := Short(list)
	if err != nil || len(got.Scenarios) != 24 {
		t.Fatal(got, err)
	}
	for _, i := range c.best {
		for _, id := range c.units[i].ids {
			if slices.Contains(got.Omitted, id) {
				t.Fatalf("splitting changed the first minimum at %s", id)
			}
		}
	}
}
