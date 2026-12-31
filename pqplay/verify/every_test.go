// SPDX-License-Identifier: Apache-2.0 OR MIT

package verify

import (
	"bytes"
	"fmt"
	"maps"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"text/tabwriter"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios"
)

type exception struct {
	id string
	q  play.Question
}

// x/crypto/ssh cannot negotiate either spelling of sntrup. Require the
// actual advertisement in each case, so a lost reply cannot use this list.
// The withdrawn Kyber group needs no exception: the catalogue asks about
// refusals and retry requests, both visible without completing the draft.
var unavailable = map[exception]string{
	{"ssh-sntrup", play.QSSHSntrup}:          "no client exchange for sntrup761x25519-sha512",
	{"ssh-sntrup", play.QSSHPQ}:              "the only post-quantum choice is the registered sntrup name",
	{"ssh-sntrup", play.QSSHPQFirst}:         "OpenSSH would select the registered sntrup name",
	{"ssh-sntrup-openssh", play.QSSHSntrup}:  "no client exchange for sntrup761x25519-sha512@openssh.com",
	{"ssh-sntrup-openssh", play.QSSHPQ}:      "the only post-quantum choice is the OpenSSH spelling",
	{"ssh-sntrup-openssh", play.QSSHPQFirst}: "OpenSSH would select its older sntrup spelling",
}

func TestEveryScenario(t *testing.T) {
	if os.Getenv("PQPLAY_VERIFY") != "1" {
		t.Skip("set PQPLAY_VERIFY=1 to check every scenario")
	}
	list := scenarios.All()
	results := make([]Observations, len(list))
	t.Run("observe", func(t *testing.T) {
		for i, s := range list {
			t.Run(s.ID, func(t *testing.T) {
				t.Parallel()
				// Advance the test clock only when all goroutines are blocked.
				// This keeps real offers, retry pauses, windows, server delays
				// and the five-minute budget intact, even for silent handlers.
				synctest.Test(t, func(t *testing.T) {
					var err error
					results[i], err = ObserveLocal(t.Context(), labFor(t), s.Protocol, s.New)
					if err != nil {
						t.Error(err)
					}
				})
			})
		}
	})
	seen := make(map[string]Observations, len(list))
	for i, s := range list {
		seen[s.ID] = results[i]
	}
	diffs := CompareAll(list, seen)
	left := maps.Clone(unavailable)
	var buf bytes.Buffer
	table := tabwriter.NewWriter(&buf, 0, 4, 2, ' ', 0)
	fmt.Fprintln(table, "Scenario\tAgreed\tContradictions\tInconclusive")
	for _, s := range list {
		var contradictions int
		for _, d := range diffs[s.ID] {
			key := exception{s.ID, d.Question}
			trace := strings.Join(d.Trace, ", ")
			if d.Kind == Contradiction {
				contradictions++
			} else if reason, ok := left[key]; ok && d.Got == NoAnswer && strings.Contains(trace, "sntrup") {
				t.Logf("%s %s inconclusive: %s", s.ID, d.Question, reason)
				delete(left, key)
				continue
			}
			t.Errorf("%s %s %s, want %s, got %s (%s) %s", s.ID, d.Question, d.Kind, d.Want, d.Got, d.Why, trace)
		}
		n := len(diffs[s.ID])
		fmt.Fprintf(table, "%s\t%d\t%d\t%d\n", s.ID, len(s.Facts)-n, contradictions, n-contradictions)
	}
	for key := range left {
		t.Errorf("unused exception for %s %s", key.id, key.q)
	}
	table.Flush()
	t.Logf("%d scenarios\n%s", len(list), buf.String())
}
