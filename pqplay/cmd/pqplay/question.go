// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"slices"
	"strings"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

type questionRow struct {
	play.Scenario
	Question play.Question `json:"question"`
	Truth    play.Answer   `json:"truth"`
}

// Keep the complete rows for display. Give Short only the matching fact
// so unrelated questions cannot change the minimum. Each scenario has at
// most one fact per question. O(facts + scenarios) time, O(matches) space.
func selectQuestion(items []play.Scenario, id play.Question) ([]play.Scenario, map[string]questionRow, error) {
	const limit = 128
	if len(id) > limit {
		return nil, nil, usage("question id exceeds %d bytes", limit)
	}
	if _, ok := play.Lookup(id); !ok {
		return nil, nil, usage("unknown question %q, nearest ids: %s", id, nearestQuestions(string(id)))
	}
	rows := make(map[string]questionRow)
	var matches []play.Scenario
	for _, s := range items {
		for i, f := range s.Facts {
			if f.Question == id {
				rows[s.ID] = questionRow{s, id, f.Answer}
				s.Facts = s.Facts[i : i+1]
				matches = append(matches, s)
				break
			}
		}
	}
	return matches, rows, nil
}

func nearestQuestions(input string) string {
	var ids []string
	best := -1
	for _, q := range play.Questions {
		d := editDistance(input, string(q.ID))
		if best < 0 || d < best {
			best, ids = d, ids[:0]
		}
		if d == best {
			ids = append(ids, string(q.ID))
		}
	}
	slices.Sort(ids)
	return strings.Join(ids, ", ")
}

// After each input rune, row[j] is the minimum cost to turn that prefix
// into the first j runes of the candidate. Insertion, deletion and
// substitution each cost one. O(m*n) time and O(n) space for lengths m,n.
func editDistance(input, candidate string) int {
	target := []rune(candidate)
	row := make([]int, len(target)+1)
	for j := range row {
		row[j] = j
	}
	for _, r := range input {
		diagonal := row[0]
		row[0]++
		for j, want := range target {
			change := diagonal
			if r != want {
				change++
			}
			diagonal, row[j+1] = row[j+1], min(row[j]+1, row[j+1]+1, change)
		}
	}
	return row[len(target)]
}
