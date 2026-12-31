// SPDX-License-Identifier: Apache-2.0 OR MIT

package answers

import (
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// These are scoring fixtures. They need no handler or network.
func examples() []play.Scenario {
	return []play.Scenario{
		{ID: "config-example", Family: "config", Facts: []play.Fact{
			{Question: play.QPQ, Answer: play.No, Why: "It accepts only classical groups."},
			{Question: play.QTLS13, Answer: play.Yes, Why: "A TLS 1.3 client completes the handshake."},
		}},
		{ID: "net-example", Family: "net", Facts: []play.Fact{
			{Question: play.QPQ, Answer: play.Unknown, Why: "It closes every connection, just like net-twin."},
		}},
	}
}

func TestVerdicts(t *testing.T) {
	for _, tc := range []struct {
		truth play.Answer
		want  []Verdict
	}{
		{play.Yes, []Verdict{Right, Wrong, Abstained, Silent, Failed}},
		{play.No, []Verdict{Wrong, Right, Abstained, Silent, Failed}},
		{play.Unknown, []Verdict{Overclaim, Overclaim, Right, Silent, Failed}},
	} {
		list := examples()[1:]
		list[0].Facts[0].Answer = tc.truth
		f := File{Tool: "Ash", Version: "2", Command: "ash localhost"}
		for _, a := range []play.Answer{play.Yes, play.No, play.Unknown} {
			f.Runs = append(f.Runs, Run{Scenario: "net-example", Answers: map[play.Question]play.Answer{play.QPQ: a}})
		}
		f.Runs = append(f.Runs, Run{Scenario: "net-example"}, Run{
			Scenario: "net-example", Error: "interrupted", Millis: 3,
			Answers: map[play.Question]play.Answer{play.QPQ: play.Yes},
		})
		got, err := Score(list, f)
		if err != nil {
			t.Fatal(err)
		}
		if got.Tool != f.Tool || got.Version != f.Version || got.Command != f.Command || len(got.Runs) != len(f.Runs) {
			t.Fatalf("lost tool or runs: %+v", got)
		}
		for i, want := range tc.want {
			r := got.Runs[i]
			if r.Run != i+1 || r.Scenario != f.Runs[i].Scenario || r.Family != "net" || r.Error != f.Runs[i].Error || r.Millis != f.Runs[i].Millis || len(r.Facts) != 1 {
				t.Fatalf("run %d: %+v", i+1, r)
			}
			row := r.Facts[0]
			if row.Question != play.QPQ || row.Truth != tc.truth || row.Why != list[0].Facts[0].Why || row.Verdict != want {
				t.Errorf("truth %s, run %d: got %+v, want %s", tc.truth, i+1, row, want)
			}
			if (want == Failed || want == Silent) && row.Answer != "" {
				t.Errorf("unexpected answer %q", row.Answer)
			}
		}
	}
}

func TestCountsAndChanges(t *testing.T) {
	list := examples()
	f := File{Tool: "Ash", Version: "2", Runs: []Run{
		{Scenario: "config-example", Answers: map[play.Question]play.Answer{play.QTLS13: play.Yes, play.QPQ: play.No, play.QTLS10: play.No}},
		{Scenario: "net-example", Answers: map[play.Question]play.Answer{play.QPQ: play.Yes}},
		{Scenario: "config-example", Answers: map[play.Question]play.Answer{play.QTLS13: play.Yes}},
		{Scenario: "net-example", Answers: map[play.Question]play.Answer{play.QPQ: play.No}},
		{Scenario: "config-example", Answers: map[play.Question]play.Answer{play.QTLS13: play.Yes, play.QPQ: play.Unknown}},
		{Scenario: "net-example", Error: "interrupted"},
	}}
	r, err := Score(list, f)
	if err != nil {
		t.Fatal(err)
	}
	want := Counts{Right: 4, Wrong: 0, Overclaim: 2, Abstained: 1, Silent: 1, Failed: 1}
	if !reflect.DeepEqual(r.Counts, want) || len(r.ByFamily) != 2 || len(r.ByQuestion) != 2 ||
		r.ByFamily["config"][Right] != 4 || r.ByFamily["net"][Overclaim] != 2 ||
		r.ByQuestion[play.QPQ][Right] != 1 || r.ByQuestion[play.QTLS13][Right] != 3 {
		t.Fatalf("counts: %+v, %+v, %+v", r.Counts, r.ByFamily, r.ByQuestion)
	}
	// A change can leave the verdict unchanged, or involve a missing answer.
	changes := []Change{
		{Scenario: "config-example", Question: play.QPQ, Answers: []string{"no", "silent", "unknown"}},
		{Scenario: "net-example", Question: play.QPQ, Answers: []string{"yes", "no", "failed"}},
	}
	if !reflect.DeepEqual(r.Changes, changes) {
		t.Fatalf("changes: got %+v, want %+v", r.Changes, changes)
	}
	for i, run := range r.Runs {
		if run.Scenario != f.Runs[i].Scenario || run.Run != i/2+1 {
			t.Errorf("at %d: %+v", i, run)
		}
	}
	if r.Runs[0].Facts[0].Question != play.QTLS13 || list[0].Facts[0].Question != play.QPQ {
		t.Error("expected question catalogue order without changing the input")
	}
}

func TestInvalidRuns(t *testing.T) {
	for _, tc := range []struct {
		run  Run
		want string
	}{
		{Run{Scenario: "no-such-id"}, "unknown scenario \"no-such-id\""},
		{Run{Scenario: "config-example", Answers: map[play.Question]play.Answer{"maybe": play.No}, Error: "oops"}, "unknown question \"maybe\""},
		{Run{Scenario: "config-example", Answers: map[play.Question]play.Answer{play.QTLS13: ""}}, "tls.1.3"},
		{Run{Scenario: "config-example", Answers: map[play.Question]play.Answer{play.QTLS10: "YES"}}, "YES"},
		{Run{Scenario: "config-example", Millis: -1}, "millis"},
	} {
		got, err := Score(examples(), File{Runs: []Run{{Scenario: "config-example"}, tc.run}})
		if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "run 2") || !reflect.DeepEqual(got, Result{}) {
			t.Errorf("want no partial result and run 2 with %q, got %+v, %v", tc.want, got, err)
		}
	}
}

func TestInvalidTruth(t *testing.T) {
	for _, change := range []func([]play.Scenario){
		func(l []play.Scenario) { l[0].ID = l[1].ID },
		func(l []play.Scenario) { l[0].Facts[0].Question = "not-a-question" },
		func(l []play.Scenario) { l[0].Facts[0].Answer = "perhaps" },
		func(l []play.Scenario) { l[0].Facts[0].Question = l[0].Facts[1].Question },
	} {
		l := examples()
		change(l)
		if _, err := Score(l, File{Runs: []Run{{Scenario: "net-example"}}}); err == nil {
			t.Errorf("accepted invalid truth: %+v", l)
		}
	}
}

// Vary the number of facts, repeats and omissions independently, including
// scenarios with no recorded run. Each partition must count each fact once.
func TestCountConservation(t *testing.T) {
	rng := rand.New(rand.NewPCG(17, 29))
	values := []play.Answer{play.Yes, play.No, play.Unknown}
	for trial := range 200 {
		list := examples()
		f := File{Tool: "Birch", Version: "2"}
		want := 0
		for i := range list {
			s := &list[i]
			s.Facts = nil
			for _, q := range play.Questions[:1+rng.IntN(len(play.Questions))] {
				s.Facts = append(s.Facts, play.Fact{Question: q.ID, Answer: values[rng.IntN(3)], Why: "Example."})
			}
			n := rng.IntN(9)
			want += len(s.Facts) * n
			for range n {
				run := Run{Scenario: s.ID, Answers: make(map[play.Question]play.Answer)}
				if rng.IntN(5) == 0 {
					run.Error = "stopped"
				} else {
					for _, fact := range s.Facts {
						if rng.IntN(4) != 0 {
							run.Answers[fact.Question] = values[rng.IntN(3)]
						}
					}
				}
				f.Runs = append(f.Runs, run)
			}
		}
		r, err := Score(list, f)
		if err != nil {
			t.Fatal(err)
		}
		total := 0
		for _, v := range []Verdict{Right, Wrong, Overclaim, Abstained, Silent, Failed} {
			families, questions := 0, 0
			for _, counts := range r.ByFamily {
				families += counts[v]
			}
			for _, counts := range r.ByQuestion {
				questions += counts[v]
			}
			if r.Counts[v] != families || families != questions {
				t.Fatalf("trial %d, %s: %d overall, %d by family, %d by question", trial, v, r.Counts[v], families, questions)
			}
			total += r.Counts[v]
		}
		if total != want {
			t.Fatalf("trial %d: counted %d, want %d", trial, total, want)
		}
	}
}
