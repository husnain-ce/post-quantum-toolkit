// SPDX-License-Identifier: Apache-2.0 OR MIT

package verify

import (
	"net"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios"
)

func TestCompareTwins(t *testing.T) {
	pair := []play.Scenario{
		{ID: "test-one", Facts: []play.Fact{{Question: play.QTLS12, Answer: play.Unknown, Why: "As on test-two."}}},
		{ID: "test-two", Facts: []play.Fact{{Question: play.QTLS12, Answer: play.Unknown, Why: "As on test-one."}}},
	}
	a, b := Observations{}, Observations{}
	seen := map[string]Observations{"test-one": a, "test-two": b}
	check := func(want int) {
		t.Helper()
		diffs := CompareAll(pair, seen)
		for _, s := range pair {
			if d := diffs[s.ID]; len(d) != want || want != 0 && d[0].Kind != Contradiction {
				t.Fatalf("%s: expected %d contradictions, got %+v", s.ID, want, d)
			}
		}
	}
	// The verifier creates empty entries before the first connection.
	// A check skipped on both sides supplies no evidence about either.
	a[play.QTLS12] = Observation{Answer: NoAnswer}
	b[play.QTLS12] = a[play.QTLS12]
	check(1)
	a.add(play.QTLS12, NoAnswer, "internal error")
	b.add(play.QTLS12, NoAnswer, "internal error")
	check(0)
	pair[0].Twin, pair[1].Twin = "other-one", "other-two"
	check(1)
	pair[0].Twin, pair[1].Twin = "test-two", "test-one"
	check(0)
	b[play.QTLS12] = Observation{Answer: NoAnswer, Missing: 1, Trace: []string{"timeout"}}
	check(1)
	a[play.QTLS12] = b[play.QTLS12]
	check(0)
	delete(b, play.QTLS12)
	check(1)
	b.add(play.QTLS12, NoAnswer, "EOF")
	check(1)
	a.add(play.QTLS12, Yes, "completed")
	b[play.QTLS12] = a[play.QTLS12]
	check(1) // Even matching twins cannot hide a completed handshake.
	pair[0].Facts[0].Question = play.QPQDefault
	pair[1].Facts[0].Question = play.QPQDefault
	a.add(play.QPQDefault, No, "X25519")
	a.add(play.QPQDefault, Yes, "hybrid")
	b.add(play.QPQDefault, Yes, "hybrid")
	b.add(play.QPQDefault, No, "X25519")
	check(1) // A changing choice is visible on both sides.
	a[play.QPQDefault] = Observation{Answer: NoAnswer, Missing: 1}
	b[play.QPQDefault] = Observation{Answer: NoAnswer, Missing: 2}
	check(1)
	b.add(play.QStartTLS, No, "refused")
	a.add(play.QStartTLS, NoAnswer, "no reply")
	a[play.QPQDefault] = b[play.QPQDefault]
	check(1)
	delete(a, play.QStartTLS)
	delete(b, play.QStartTLS)
	for i := range pair {
		pair[i].Protocol = play.SMTP
	}
	check(1) // Only SMTP requires evidence of the upgrade.
	for i := range pair {
		pair[i].Facts[0].Question = play.QStartTLS
	}
	check(1) // Both missing the very question we want to check.
	a.add(play.QStartTLS, NoAnswer, "no reply")
	b.add(play.QStartTLS, NoAnswer, "no reply")
	check(0)
	pair[0].Facts[0].Why = "As on test-two-other."
	pair[1].Facts[0].Why = "As on test-two."
	check(1)
}

func TestQuestionSemantics(t *testing.T) {
	for _, q := range play.Questions {
		o := Observations{}
		o.add(q.ID, Yes, "positive")
		o.add(q.ID, No, "negative")
		wantAnswer := Yes
		// Conflicting DNS data cannot establish one policy or key.
		if slices.Contains(q.Protocols, play.DNS) {
			wantAnswer = Mixed
		}
		switch q.ID {
		case play.QPQDefault, play.QSSHPQFirst, play.QPQRetry, play.QCertName, play.QCertWeakKey, play.QCertExpired, play.QCertPQ,
			play.QPreferRSA, play.QEMS, play.QCertExpiresSoon, play.QCertIssuerSent, play.QOCSPStapled:
			wantAnswer = Mixed
		case play.QPQOnly:
			wantAnswer = No
		}
		want(t, o, wantAnswer, q.ID)
		before := slices.Clone(o[q.ID].Trace)
		for _, stated := range []play.Answer{play.Yes, play.No, play.Unknown} {
			d := Compare(play.Scenario{Facts: []play.Fact{{Question: q.ID, Answer: stated}}}, o)
			if len(d) > 0 && d[0].Got != wantAnswer || !slices.Equal(before, o[q.ID].Trace) {
				t.Errorf("comparison changed %s evidence for %s", q.ID, stated)
			}
		}
	}
}

// Change only the label. A matching gateway cannot hide the refusal at
// the address the client actually reached.
func TestVersionRefusalTwins(t *testing.T) {
	var pair []play.Scenario
	for _, s := range scenarios.All() {
		if s.ID == "two-alert-a" || s.ID == "two-alert-b" {
			pair = append(pair, s)
		}
	}
	if len(pair) != 2 {
		t.Fatal("missing version gates")
	}
	for _, label := range []play.Answer{play.No, play.Unknown} {
		for i := range pair {
			for j, f := range pair[i].Facts {
				if f.Question == play.QTLS12 {
					pair[i].Facts[j].Answer = label
				}
			}
		}
		results, err := CheckAll(t.Context(), pair)
		if err != nil {
			t.Fatal(err)
		}
		for i, r := range results {
			d := r.Differences
			if r.Err != nil || label == play.No && len(d) != 0 || label == play.Unknown &&
				(len(d) != 1 || d[0].Question != play.QTLS12 || d[0].Kind != Contradiction || d[0].Got != No) {
				t.Errorf("%s with %s: %+v", pair[i].ID, label, r)
			}
		}
	}
}

// A lost reply is not a second refusal. An internal error does not
// address the requested version at all.
func TestUnresolvedVersion(t *testing.T) {
	lab := labFor(t)
	for _, first := range []byte{70, 80} {
		var calls atomic.Int32
		dial := serve(t, play.HandlerFunc(func(c net.Conn) {
			// Wait for the offer before closing, or the client could see
			// a closed pipe instead of the intended alert.
			if _, err := handshakeRecord(c); err != nil {
				t.Error(err)
				return
			}
			if calls.Add(1) == 1 || first == 80 {
				c.Write([]byte{21, 3, 3, 0, 2, 2, first})
			}
		}))
		checks, _ := tlsChecks(play.TLS, lab.Pool())
		o := Observations{}
		r := run{remaining: 4, dial: dial, o: o, refusals: make(map[play.Question][]string)}
		for _, c := range checks {
			if c.q == play.QTLS13 {
				for range 4 {
					a, detail := r.exchange(t.Context(), c)
					r.record(c.q, a, detail)
				}
				break
			}
		}
		r.resolveRefusals()
		want(t, o, NoAnswer, play.QTLS13)
		v := o[play.QTLS13]
		if v.Missing != 4 || (first == 70 && len(r.refusals[play.QTLS13]) != 1) {
			t.Fatal(v, r.refusals)
		}
		s := play.Scenario{Facts: []play.Fact{{Question: play.QTLS13, Answer: play.Unknown}}}
		if d := Compare(s, o); len(d) != 0 {
			t.Error(d)
		}
	}
}
