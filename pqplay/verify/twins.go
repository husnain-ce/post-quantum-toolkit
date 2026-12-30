// SPDX-License-Identifier: Apache-2.0 OR MIT

package verify

import (
	"fmt"
	"slices"
	"strings"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// CompareAll compares a catalogue after all observations have finished.
// The reason supplies the twin's ID, never an input to the client.
func CompareAll(list []play.Scenario, seen map[string]Observations) map[string][]Difference {
	out := make(map[string][]Difference, len(list))
	for _, s := range list {
		out[s.ID] = compare(s, seen[s.ID], seen)
	}
	return out
}

func checkTwin(s play.Scenario, f play.Fact, o Observations, seen map[string]Observations) string {
	var twin string
	for _, word := range strings.FieldsFunc(f.Why, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-')
	}) {
		if _, ok := seen[word]; ok && word != s.ID {
			if twin != "" && twin != word {
				return "reason names more than one twin"
			}
			twin = word
		}
	}
	if twin == "" {
		return "missing observations for a named twin"
	}
	// A different partner in the short run would invalidate the lesson.
	if s.Twin != "" && twin != s.Twin {
		return "reason and catalogue name different twins"
	}
	// A failed mail upgrade can itself explain an unseen TLS service.
	// Compare the upgrade as well whenever either side recorded it.
	questions := []play.Question{f.Question}
	upgrade := o[play.QStartTLS]
	if f.Question != play.QStartTLS && (s.Protocol == play.SMTP || upgrade.Answer != "" || seen[twin][play.QStartTLS].Answer != "") {
		questions = append(questions, play.QStartTLS)
	}
	for _, q := range questions {
		a, b := o[q], seen[twin][q]
		// Two missing packets cannot establish that both zones replied
		// with the same explicit failure.
		if q == play.QCAA && !slices.ContainsFunc(a.Trace, func(line string) bool {
			return strings.HasSuffix(line, errServfail.Error())
		}) {
			return "no SERVFAIL reply to compare with " + twin
		}
		// A refused upgrade prevents a TLS attempt. Otherwise, matching
		// initial entries only show that the client skipped the question.
		blocked := s.Protocol == play.SMTP && q != play.QStartTLS && upgrade.Answer == No && upgrade.No > 0
		if a.Missing+a.Yes+a.No == 0 && !blocked {
			return fmt.Sprintf("no attempt to compare %s with %s", q, twin)
		}
		if a.Answer == "" || b.Answer == "" || a.Answer != b.Answer || a.Refused != b.Refused ||
			a.Yes != b.Yes || a.No != b.No || a.Missing != b.Missing ||
			!slices.Equal(outcomes(a), outcomes(b)) {
			return fmt.Sprintf("%s differs on %s (%s, %d yes, %d no, %d missing): %s",
				twin, q, b.Answer, b.Yes, b.No, b.Missing, strings.Join(b.Trace, ", "))
		}
	}
	return ""
}

// Compare outcomes of the same offer, independent of arrival order. The
// no-name control describes a different virtual host.
func outcomes(v Observation) []string {
	lines := slices.DeleteFunc(slices.Clone(v.Trace), func(line string) bool {
		return strings.HasPrefix(line, "without server name (control)")
	})
	slices.Sort(lines)
	return lines
}
