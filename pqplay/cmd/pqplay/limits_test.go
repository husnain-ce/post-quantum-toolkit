// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios"
)

// The README's table of known limits lists exactly the questions for which
// no scenario has yes as the truth.
func TestKnownLimitsTable(t *testing.T) {
	yes := map[play.Question]bool{}
	for _, s := range scenarios.All() {
		for _, f := range s.Facts {
			if f.Answer == play.Yes {
				yes[f.Question] = true
			}
		}
	}
	var want []string
	for _, q := range play.Questions {
		if !yes[q.ID] {
			want = append(want, string(q.ID))
		}
	}
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(readme), "### Known limits")
	if !found {
		t.Fatal("no Known limits section")
	}
	section, _, _ = strings.Cut(section, "\n## ")
	var listed []string
	for line := range strings.SplitSeq(section, "\n") {
		if rest, ok := strings.CutPrefix(line, "| `"); ok {
			id, _, _ := strings.Cut(rest, "`")
			listed = append(listed, id)
		}
	}
	slices.Sort(want)
	slices.Sort(listed)
	if !slices.Equal(want, listed) {
		t.Errorf("questions without a yes: %v, the table lists %v", want, listed)
	}
}
