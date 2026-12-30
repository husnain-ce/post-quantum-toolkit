// SPDX-License-Identifier: Apache-2.0 OR MIT

package dns_test

import (
	"slices"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios/dns"
)

func TestCatalogue(t *testing.T) {
	registered := make(map[string]int)
	for _, s := range scenarios.All() {
		if s.Protocol == play.DNS {
			registered[s.ID] = s.Number
		}
	}
	seen := make(map[play.Question]map[play.Answer]bool)
	for _, s := range dns.All() {
		if s.Family != "dns" || registered[s.ID] != s.Number {
			t.Errorf("missing DNS scenario %s", s.ID)
		}
		for _, f := range s.Facts {
			if seen[f.Question] == nil {
				seen[f.Question] = make(map[play.Answer]bool)
			}
			seen[f.Question][f.Answer] = true
		}
	}
	if len(registered) != 24 || len(seen) != 13 {
		t.Errorf("got %d scenarios and %d questions", len(registered), len(seen))
	}
	for _, q := range play.Questions {
		if !slices.Contains(q.Protocols, play.DNS) {
			continue
		}
		if len(q.Protocols) != 1 || !seen[q.ID][play.Yes] || !seen[q.ID][play.No] {
			t.Errorf("%s needs both DNS answers", q.ID)
		}
	}
}
