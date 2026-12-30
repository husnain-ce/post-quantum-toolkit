// SPDX-License-Identifier: Apache-2.0 OR MIT

package answers

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// Equal totals can hide a missing scenario when a different one was
// repeated. Keep failures and silent attempts in the comparison too.
func TestCoverageWarning(t *testing.T) {
	a := Run{Scenario: "config-example", Answers: map[play.Question]play.Answer{}}
	b := Run{Scenario: "net-example", Error: "timed out"}
	score := func(runs ...Run) Result {
		r, err := Score(examples(), File{Tool: "test", Version: "1", Runs: runs})
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	left := score(a, b)
	for _, tc := range []struct {
		name  string
		files []Result
		warn  bool
	}{
		{"one", []Result{left}, false},
		{"reordered", []Result{left, score(b, a)}, false},
		{"missing", []Result{left, score(a)}, true},
		{"same total", []Result{left, score(a, a)}, true},
		{"different repeats", []Result{left, left, score(b, a, b)}, true},
		{"different counts per ID", []Result{score(a, b, a), score(b, a, b)}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, format := range []string{"text", "markdown", "html"} {
				report := render(t, tc.files, format)
				before, _, ok := strings.Cut(report, "Verdicts by tool")
				if !ok || strings.Contains(before, "Coverage differs") != tc.warn {
					t.Errorf("%s: expected coverage warning = %t before totals", format, tc.warn)
				}
				if !strings.Contains(report, "net-example") || !strings.Contains(report, "timed out") {
					t.Errorf("%s dropped a failed attempt", format)
				}
			}
			var got struct {
				Warning string `json:"coverage_warning"`
				Results []Result
			}
			if err := json.Unmarshal([]byte(render(t, tc.files, "json")), &got); err != nil || (got.Warning != "") != tc.warn || len(got.Results) != len(tc.files) {
				t.Fatal(err, got.Warning)
			}
			for i, r := range got.Results {
				if len(r.Runs) != len(tc.files[i].Runs) {
					t.Errorf("lost runs from file %d", i+1)
				}
			}
		})
	}
}
