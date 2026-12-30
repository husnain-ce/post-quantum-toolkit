// SPDX-License-Identifier: Apache-2.0 OR MIT

package verify

import (
	"math/rand/v2"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios"
)

// Reuse the same factories and lab, as a long session would. The answer
// to each stated question must survive changes of order and clock. Keep
// only the first pass and current observations, in space linear in facts
// and observations. Certificates and timings can differ between passes.
func TestCatalogueOrder(t *testing.T) {
	if os.Getenv("PQPLAY_VERIFY") != "1" {
		t.Skip("set PQPLAY_VERIFY=1 to repeat the catalogue")
	}
	synctest.Test(t, func(t *testing.T) {
		lab, list := labFor(t), scenarios.All()
		first := map[exception]Answer{}
		rng := rand.New(rand.NewPCG(24, 20261230))
		for pass := range 4 {
			if pass > 0 {
				time.Sleep(24 * time.Hour)
				rng.Shuffle(len(list), func(i, j int) { list[i], list[j] = list[j], list[i] })
			}
			seen := map[string]Observations{}
			for _, s := range list {
				o, err := ObserveLocal(t.Context(), lab, s.Protocol, s.New)
				if err != nil {
					t.Fatalf("pass %d, %s: %v", pass, s.ID, err)
				}
				seen[s.ID] = o
				for _, f := range s.Facts {
					key, a := exception{s.ID, f.Question}, o[f.Question].Answer
					if pass == 0 {
						first[key] = a
					} else if first[key] != a {
						t.Errorf("pass %d, %s %s: %q became %q", pass, s.ID, f.Question, first[key], a)
					}
				}
			}
			for id, differences := range CompareAll(list, seen) {
				for _, d := range differences {
					if d.Kind != Inconclusive || d.Got != NoAnswer || d.Want != play.No || unavailable[exception{id, d.Question}] == "" {
						t.Errorf("pass %d, %s: %+v", pass, id, d)
					}
				}
			}
			t.Logf("pass %d: %d scenarios, %d facts", pass, len(seen), len(first))
		}
	})
}
