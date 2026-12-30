// SPDX-License-Identifier: Apache-2.0 OR MIT

package answers

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func TestReadFile(t *testing.T) {
	got, err := ReadFile("testdata/ash.json")
	if err != nil {
		t.Fatal(err)
	}
	want := File{
		Tool: "Ash", Version: "1.2", Command: "ash --check localhost",
		Runs: []Run{
			{Scenario: "config-example", Answers: map[play.Question]play.Answer{play.QTLS13: play.No, play.QPQ: play.Unknown}, Millis: 17},
			{Scenario: "net-example", Answers: map[play.Question]play.Answer{play.QPQ: play.Yes}},
			{Scenario: "config-example", Answers: map[play.Question]play.Answer{play.QTLS13: play.Yes}},
			{Scenario: "net-example", Error: "timed out"},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	// A failed command may leave out the map entirely. Its scenario is
	// checked against the catalogue later, when the file is scored.
	input := `{"tool":"Ash","version":"1","runs":[{"scenario":"absent","error":"stopped"}]}`
	f, err := Read(strings.NewReader(input))
	if err != nil || len(f.Runs) != 1 || f.Runs[0].Error != "stopped" {
		t.Fatalf("failed command: %+v, %v", f, err)
	}
	if _, err := Score(examples(), f); err == nil || !strings.Contains(err.Error(), "absent") {
		t.Errorf("wanted unknown scenario, got %v", err)
	}
	if _, err := ReadFile("testdata/absent.json"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("open error: %v", err)
	}
	if _, err := ReadFile("score.go"); err == nil || !strings.Contains(err.Error(), "score.go") {
		t.Errorf("missing path: %v", err)
	}
}

const minimal = `{"tool":"Ash","version":"1","runs":[{"scenario":"net-example","answers":{}}]}`

func TestReadStrict(t *testing.T) {
	for _, tc := range []struct{ old, replacement, want string }{
		{minimal, "", "empty answer file"},
		{minimal, " \n\t", "empty answer file"},
		{minimal, "[]", "object"},
		{minimal, "null", "object"},
		{minimal, "{", "answer file"},
		{minimal, `{"tool":"Ash","version":"1","runs":null}`, "array"},
		{minimal, `{"tool":"Ash","version":"1","runs":[]}`, "runs"},
		{minimal, `{"tool":"Ash","version":"1","runs":[}`, "runs"},
		{minimal, `{"tool":"Ash","version":"1","runs":[{"scenario":"x","answers":{}},]}`, "runs"},
		{minimal, `{"tool":"Ash","version":"1","runs":[{"scenario":"x","answers":{},}]}`, "runs"},
		{minimal, minimal + " {}", "trailing"},
		{minimal, minimal + " stray", "trailing"},
		{"Ash", "\xff", "UTF-8"},
		{"Ash", "\\ud800", "surrogate"},
		{"Ash", "\\udc00", "surrogate"},
		{"Ash", "  ", "tool"},
		{`"version":"1",`, "", "version"},
		{`"version":"1"`, `"version":null`, "version"},
		{`"tool"`, `"Tool"`, "Tool"},
		{`"tool"`, `"tool":"x","t\u006fol"`, "duplicate"},
		{`"runs"`, `"extra":0,"runs"`, "extra"},
		{`"runs"`, `"runs":[],"runs"`, "duplicate"},
		{`"runs":[`, `"runs":[null,`, "run 1"},
		{`"runs":[`, `"runs":[{},`, "scenario"},
		{`"runs":[`, `"runs":[{"scenario":"x"},`, "answers"},
		{`"runs":[`, `"runs":[{"scenario":"x","answers":null},`, "answers"},
		{`"scenario"`, `"extra":1,"scenario"`, "extra"},
		{`"scenario"`, `"scenario":"x","scenario"`, "duplicate"},
		{`"scenario"`, `"millis":-2,"scenario"`, "millis"},
		{`"scenario"`, `"millis":2.1,"scenario"`, "millis"},
		{`"scenario"`, `"error":true,"scenario"`, "error"},
		{`"scenario"`, `"scenario":null,"id"`, "scenario"},
		{`"scenario"`, `"Scenario"`, "Scenario"},
		{"{}", "[]", "object"},
		{"{}", `{"a":"yes"}`, "unknown question"},
		{"{}", `{"pq.supported":null}`, "pq.supported"},
		{"{}", `{"pq.supported":"no","pq.supported":"yes"}`, "duplicate"},
		{"{}", `{"pq.supported":"maybe"}`, "maybe"},
	} {
		input := strings.Replace(minimal, tc.old, tc.replacement, 1)
		got, err := Read(strings.NewReader(input))
		if err == nil || !strings.Contains(err.Error(), tc.want) || !reflect.DeepEqual(got, File{}) {
			t.Errorf("%q: want %q and no partial file, got %v, %+v", input, tc.want, err, got)
		}
	}
}

func TestReadLimitAndRoundTrip(t *testing.T) {
	input := minimal + strings.Repeat(" ", MaxFileSize-len(minimal))
	if _, err := Read(strings.NewReader(input)); err != nil {
		t.Fatal(err)
	}
	src := strings.NewReader(input + "  ")
	if _, err := Read(src); err == nil || !strings.Contains(err.Error(), "bytes") || src.Len() != 1 {
		t.Errorf("limit: %v, %d unread", err, src.Len())
	}
	if _, err := Read(io.MultiReader(strings.NewReader(minimal), brokenReader{})); !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("lost input error: %v", err)
	}
	input = strings.Replace(minimal, "Ash", "Ash \\ud83c\\udf42 \\\\ud800", 1)
	f, err := Read(strings.NewReader(input))
	if err != nil || f.Tool != "Ash \U0001f342 \\ud800" {
		t.Fatalf("valid escapes: %v, %q", err, f.Tool)
	}
	f.Runs = append(f.Runs, Run{Scenario: "net-example", Error: "stopped"})
	b, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Read(strings.NewReader(string(b)))
	if err != nil || !reflect.DeepEqual(f, got) {
		t.Errorf("round trip: %v, %+v", err, got)
	}
}

type brokenReader struct{}

func (brokenReader) Read([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestReadLimitsRuns(t *testing.T) {
	file := func(n int) string {
		run := `{"scenario":"a","answers":{}}`
		return `{"tool":"t","version":"1","runs":[` + strings.TrimSuffix(strings.Repeat(run+",", n), ",") + `]}`
	}
	if f, err := Read(strings.NewReader(file(MaxRuns))); err != nil || len(f.Runs) != MaxRuns {
		t.Errorf("%d runs, %v", len(f.Runs), err)
	}
	if _, err := Read(strings.NewReader(file(MaxRuns + 1))); err == nil {
		t.Error("one run too many was accepted")
	}
}

func TestReadOne(t *testing.T) {
	const run = `{"scenario":"config-example","answers":{},"millis":null}`
	for _, input := range []string{run, `{"tool":"t","version":"1","runs":[` + run + `]}`} {
		if _, err := ReadOne(strings.NewReader(input)); err == nil || !strings.Contains(err.Error(), "millis") {
			t.Errorf("missing field name for %s: %v", input, err)
		}
	}
	for _, mixed := range []string{
		`{"scenario":"config-example","answers":{},"tool":"other"}`,
		`{"tool":"other","scenario":"config-example","answers":{}}`,
		`{"answers":{},"scenario":"config-example"} {}`,
	} {
		if _, err := ReadOne(strings.NewReader(mixed)); err == nil {
			t.Errorf("accepted %s", mixed)
		}
	}
}
