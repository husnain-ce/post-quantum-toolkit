// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/answers"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios"
)

// Every number about another project's program is recomputed here from its
// recorded answers, so a changed fact cannot leave an old claim standing.
func TestPublishedScores(t *testing.T) {
	const dir = "../../docs/"
	page, err := os.ReadFile(dir + "scores.md")
	if err != nil {
		t.Fatal(err)
	}
	c := cli{services: linked, list: scenarios.All()}
	files, err := os.ReadDir(dir + "scores")
	if err != nil {
		t.Fatal(err)
	}
	rows := 0
	for _, f := range files {
		out, _ := invoke(t, t.Context(), c, 0, "score", dir+"scores/"+f.Name(), "--format", "json")
		var report struct{ Results []answers.Result }
		if err := json.Unmarshal([]byte(out), &report); err != nil || len(report.Results) != 1 {
			t.Fatal("read report", err)
		}
		r := report.Results[0]
		failed := 0
		for _, run := range r.Runs {
			if run.Error != "" {
				failed++
			}
			for _, fact := range run.Facts {
				if v := fact.Verdict; v == answers.Wrong || v == answers.Overclaim {
					contains(t, string(page), "`"+run.Scenario+"`", "`"+string(fact.Question)+"`")
				}
			}
		}
		n := r.Counts
		contains(t, string(page), fmt.Sprintf("](scores/%s) | %d | %d | %d | %d | %d | %d | %d of %d |\n", f.Name(),
			n[answers.Right], n[answers.Wrong], n[answers.Overclaim], n[answers.Abstained], n[answers.Silent], n[answers.Failed], failed, len(r.Runs)))
		rows++
	}
	if got := strings.Count(string(page), "](scores/") - strings.Count(string(page), "](scores/)"); got != rows || rows == 0 {
		t.Errorf("%d rows for %d files", got, rows)
	}
}
