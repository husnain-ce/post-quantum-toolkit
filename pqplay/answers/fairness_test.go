// SPDX-License-Identifier: Apache-2.0 OR MIT

package answers

import (
	"maps"
	"math/rand/v2"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// Each stated fact occupies one slot per attempt. Check the slots and
// sums independently of compare, in time and space linear in the slots.
var marks = map[play.Answer]map[play.Answer]Verdict{
	play.Yes:     {"": Silent, play.Yes: Right, play.No: Wrong, play.Unknown: Abstained},
	play.No:      {"": Silent, play.Yes: Wrong, play.No: Right, play.Unknown: Abstained},
	play.Unknown: {"": Silent, play.Yes: Overclaim, play.No: Overclaim, play.Unknown: Right},
}

func checkMarks(t *testing.T, s play.Scenario, runs []Run) Counts {
	t.Helper()
	got, err := Score([]play.Scenario{s}, File{Runs: runs})
	if err != nil || len(got.Runs) != len(runs) {
		t.Fatalf("got %d of %d runs, err %v", len(got.Runs), len(runs), err)
	}
	total := Counts{Right: 0, Wrong: 0, Overclaim: 0, Silent: 0, Abstained: 0, Failed: 0}
	byQuestion := map[play.Question]Counts{}
	for _, f := range s.Facts {
		byQuestion[f.Question] = maps.Clone(total)
	}
	for i, run := range runs {
		row := got.Runs[i]
		if row.Run != i+1 || len(row.Facts) != len(s.Facts) {
			t.Fatalf("attempt %d: %+v", i+1, row)
		}
		for j, f := range s.Facts {
			a := run.Answers[f.Question]
			want := marks[f.Answer][a]
			if run.Error != "" {
				a, want = "", Failed
			}
			if r := row.Facts[j]; r.Question != f.Question || r.Answer != a || r.Verdict != want {
				t.Fatalf("attempt %d, %s: got %+v, want %q (%s)", i+1, f.Question, r, a, want)
			}
			total[want]++
			byQuestion[f.Question][want]++
		}
	}
	if !maps.Equal(got.Counts, total) || !maps.EqualFunc(got.ByQuestion, byQuestion, maps.Equal[Counts, Counts]) {
		t.Fatalf("totals %v, want %v, questions %v, want %v", got.Counts, total, got.ByQuestion, byQuestion)
	}
	if len(s.Facts) > 0 && !maps.Equal(got.ByFamily[s.Family], total) {
		t.Fatalf("family %v, want %v", got.ByFamily, total)
	}
	return got.Counts
}

// Empty truth means ungraded, empty answer means omitted. Pair every
// possible response, including failures with partial output, for each
// two-question truth. No ordering between silence and abstention is needed.
func TestEveryPairOfAnswers(t *testing.T) {
	values := []play.Answer{"", play.Yes, play.No, play.Unknown}
	var runs []Run
	for _, a := range values {
		for _, b := range values {
			answers := map[play.Question]play.Answer{play.QTLS13: a, play.QPQ: b}
			maps.DeleteFunc(answers, func(_ play.Question, v play.Answer) bool { return v == "" })
			for _, failure := range []string{"", "interrupted"} {
				runs = append(runs, Run{Scenario: "config-example", Answers: answers, Error: failure})
			}
		}
	}
	for _, x := range values {
		for _, y := range values {
			s := play.Scenario{ID: "config-example", Family: "config"}
			if x != "" {
				s.Facts = append(s.Facts, play.Fact{Question: play.QTLS13, Answer: x})
			}
			if y != "" {
				s.Facts = append(s.Facts, play.Fact{Question: play.QPQ, Answer: y})
			}
			checkMarks(t, s, runs)
			right := make([]int, len(runs))
			for i, r := range runs {
				right[i] = checkMarks(t, s, []Run{r})[Right]
			}
			for i, a := range runs {
				for j, b := range runs {
					gain := 0
					for _, f := range s.Facts {
						if b.Error == "" && b.Answers[f.Question] == f.Answer {
							gain++
						}
						if a.Error == "" && a.Answers[f.Question] == f.Answer {
							gain--
						}
					}
					if right[j]-right[i] != gain {
						t.Fatalf("truth %v: %v to %v, want gain %d", s.Facts, a, b, gain)
					}
				}
			}
		}
	}
}

func TestCorrectingAnswersAcrossRuns(t *testing.T) {
	rng := rand.New(rand.NewPCG(24, 30))
	values := []play.Answer{play.Yes, play.No, play.Unknown}
	for trial := range 100 {
		s := play.Scenario{ID: "config-example", Family: "config"}
		before := make([]Run, 1+rng.IntN(12))
		after := make([]Run, len(before))
		for _, q := range play.Questions {
			s.Facts = append(s.Facts, play.Fact{Question: q.ID, Answer: values[rng.IntN(3)]})
		}
		gain := 0
		for i := range before {
			a := Run{Scenario: s.ID, Answers: map[play.Question]play.Answer{}}
			b := Run{Scenario: s.ID, Answers: map[play.Question]play.Answer{}}
			if rng.IntN(5) == 0 {
				a.Error = "interrupted"
			}
			for _, f := range s.Facts {
				if rng.IntN(4) != 0 {
					v := values[rng.IntN(3)]
					a.Answers[f.Question], b.Answers[f.Question] = v, v
				}
				if a.Error != "" || rng.IntN(2) == 0 && a.Answers[f.Question] != f.Answer {
					b.Answers[f.Question] = f.Answer
					gain++
				}
			}
			before[i], after[i] = a, b
		}
		a, b := checkMarks(t, s, before), checkMarks(t, s, after)
		for v := range a {
			if v == Right && b[v]-a[v] != gain || v != Right && b[v] > a[v] {
				t.Fatalf("trial %d: %v to %v, want %d corrections", trial, a, b, gain)
			}
		}
	}
}
