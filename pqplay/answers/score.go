// SPDX-License-Identifier: Apache-2.0 OR MIT

package answers

import (
	"fmt"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// Counts includes all six verdicts, even those with a count of zero.
type Counts map[Verdict]int

func zeroCounts() Counts {
	return Counts{Right: 0, Wrong: 0, Overclaim: 0, Abstained: 0, Silent: 0, Failed: 0}
}

// Result describes one answer file. Runs follow file order. Only families
// and questions with at least one scored fact occur in the breakdowns.
type Result struct {
	Tool       string                   `json:"tool"`
	Version    string                   `json:"version"`
	Command    string                   `json:"command,omitempty"`
	Short      *ShortReport             `json:"short_selection,omitempty"`
	Counts     Counts                   `json:"counts"`
	ByFamily   map[string]Counts        `json:"by_family"`
	ByQuestion map[play.Question]Counts `json:"by_question"`
	Runs       []ScoredRun              `json:"runs"`
	Changes    []Change                 `json:"changes"`
}

// ScoredRun numbers runs from 1 separately for each scenario. Even on
// failure there is a verdict for every fact, in play.Questions order.
type ScoredRun struct {
	Scenario string       `json:"scenario"`
	Family   string       `json:"family"`
	Run      int          `json:"run"`
	Error    string       `json:"error,omitempty"`
	Millis   int64        `json:"millis,omitempty"`
	Facts    []ScoredFact `json:"facts"`
}

// ScoredFact includes the reason for the truth. Answer is absent for a
// silent or failed result. An explicit "unknown" is always an answer.
type ScoredFact struct {
	Question play.Question `json:"question"`
	Truth    play.Answer   `json:"truth"`
	Why      string        `json:"why"`
	Answer   play.Answer   `json:"answer,omitempty"`
	Verdict  Verdict       `json:"verdict"`
}

// Change lists all observations of a question whose answer varied. Entry
// i describes run i+1: yes, no, unknown, silent or failed.
type Change struct {
	Scenario string        `json:"scenario"`
	Question play.Question `json:"question"`
	Answers  []string      `json:"answers"`
}

func (f ScoredFact) observation() string {
	if f.Answer == "" {
		return string(f.Verdict)
	}
	return string(f.Answer)
}

// Score counts each fact once per recorded run of its scenario. A known
// question without a fact is outside the comparison. An unrecognised ID
// or answer is an error, even on a failed run.
func Score(list []play.Scenario, f File) (Result, error) {
	scenarios, err := indexTruth(list)
	if err != nil {
		return Result{}, err
	}
	result := Result{
		Tool: f.Tool, Version: f.Version, Command: f.Command, Counts: zeroCounts(),
		ByFamily: make(map[string]Counts), ByQuestion: make(map[play.Question]Counts),
		Runs: make([]ScoredRun, 0, len(f.Runs)), Changes: []Change{},
	}
	// Keep positions in file order so that interleaved repeats stay apart.
	positions := make(map[string][]int)
	for i, input := range f.Runs {
		s, ok := scenarios[input.Scenario]
		if !ok {
			return Result{}, fmt.Errorf("run %d: unknown scenario %.96q", i+1, input.Scenario)
		}
		if err := validateRun(input); err != nil {
			return Result{}, fmt.Errorf("run %d (%s): %w", i+1, s.ID, err)
		}
		positions[s.ID] = append(positions[s.ID], i)
		run := ScoredRun{
			Scenario: s.ID, Family: s.Family, Run: len(positions[s.ID]),
			Error: input.Error, Millis: input.Millis, Facts: make([]ScoredFact, 0, len(s.Facts)),
		}
		for _, fact := range s.Facts {
			row := compare(fact, input)
			run.Facts = append(run.Facts, row)
			result.Counts[row.Verdict]++
			if result.ByFamily[s.Family] == nil {
				result.ByFamily[s.Family] = zeroCounts()
			}
			result.ByFamily[s.Family][row.Verdict]++
			if result.ByQuestion[fact.Question] == nil {
				result.ByQuestion[fact.Question] = zeroCounts()
			}
			result.ByQuestion[fact.Question][row.Verdict]++
		}
		result.Runs = append(result.Runs, run)
	}
	for _, s := range list {
		indices := positions[s.ID]
		if len(indices) < 2 {
			continue
		}
		for j, fact := range scenarios[s.ID].Facts {
			answers := make([]string, len(indices))
			changed := false
			for i, pos := range indices {
				answers[i] = result.Runs[pos].Facts[j].observation()
				if answers[i] != answers[0] {
					changed = true
				}
			}
			if changed {
				result.Changes = append(result.Changes, Change{s.ID, fact.Question, answers})
			}
		}
	}
	if f.Short != nil {
		result.Short, err = f.Short.report(list, positions)
		if err != nil {
			return Result{}, err
		}
	}
	return result, nil
}

func compare(fact play.Fact, run Run) ScoredFact {
	row := ScoredFact{Question: fact.Question, Truth: fact.Answer, Why: fact.Why}
	if run.Error != "" {
		row.Verdict = Failed
		return row
	}
	row.Answer = run.Answers[fact.Question]
	switch {
	case row.Answer == "":
		row.Verdict = Silent
	case row.Answer == row.Truth:
		row.Verdict = Right
	case row.Truth == play.Unknown:
		row.Verdict = Overclaim
	case row.Answer == play.Unknown:
		row.Verdict = Abstained
	default:
		row.Verdict = Wrong
	}
	return row
}

// Only check the parts of a scenario needed for scoring. In particular,
// scoring a saved catalogue does not require a live handler.
func indexTruth(list []play.Scenario) (map[string]play.Scenario, error) {
	out := make(map[string]play.Scenario, len(list))
	for _, s := range list {
		if _, seen := out[s.ID]; seen || s.ID == "" {
			return nil, fmt.Errorf("empty or repeated scenario ID %q", s.ID)
		}
		facts := make(map[play.Question]play.Fact, len(s.Facts))
		for _, fact := range s.Facts {
			if _, seen := facts[fact.Question]; seen {
				return nil, fmt.Errorf("%s: repeated fact for %q", s.ID, fact.Question)
			}
			if err := validateAnswer(fact.Question, fact.Answer); err != nil {
				return nil, fmt.Errorf("%s truth: %w", s.ID, err)
			}
			facts[fact.Question] = fact
		}
		s.Facts = make([]play.Fact, 0, len(facts))
		for _, q := range play.Questions {
			if fact, ok := facts[q.ID]; ok {
				s.Facts = append(s.Facts, fact)
			}
		}
		out[s.ID] = s
	}
	return out, nil
}

func validateRun(run Run) error {
	if run.Millis < 0 {
		return fmt.Errorf("millis must be non-negative")
	}
	for q, a := range run.Answers {
		if err := validateAnswer(q, a); err != nil {
			return err
		}
	}
	return nil
}

func validateAnswer(q play.Question, a play.Answer) error {
	if _, ok := play.Lookup(q); !ok {
		return fmt.Errorf("unknown question %.96q", q)
	}
	if a != play.Yes && a != play.No && a != play.Unknown {
		return fmt.Errorf("question %q: expected yes, no or unknown, got %.96q", q, a)
	}
	return nil
}
