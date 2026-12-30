// SPDX-License-Identifier: Apache-2.0 OR MIT

package network

import (
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

type evidence struct {
	tls12, x, p, hybrid, pq, listed reply
	browsers                        []reply
}

// Give the window time to reopen. Repeat a lost connection, but never
// turn a close into a negative TLS answer.
func observe(t *testing.T, s play.Scenario) evidence {
	c := start(t, s)
	begin := time.Now()
	attempts := 0
	try := func(o offer) reply {
		for range 2 {
			attempts++
			time.Sleep(time.Second)
			if got := c.connect(o); got != closed {
				return got
			}
		}
		return closed
	}
	var e evidence
	n := 1
	if s.Number >= 312 && s.Number <= 314 {
		n = 32 // include a complete turn of the slower pool
	}
	for range n {
		e.browsers = append(e.browsers, try(browser))
	}
	e.tls12, e.x, e.p = try(tls12), try(xOnly), try(pOnly)
	e.hybrid, e.pq = try(hybridOnly), try(pqOnly)
	if n > 1 {
		// Check a hybrid-only offer on both machines, without inferring
		// support from a list or from the browser's choice.
		for range n - 1 {
			if got := try(hybridOnly); got == h {
				e.hybrid = got
			}
		}
	} else {
		for range 2 {
			attempts++
			time.Sleep(time.Second)
			e.listed = c.listed(0)
			if e.listed != closed {
				break
			}
		}
	}
	if attempts > 200 || time.Since(begin) > 5*time.Minute {
		t.Fatalf("%d connections in %s exceeds the observation budget", attempts, time.Since(begin))
	}
	return e
}

func checkFacts(t *testing.T, s play.Scenario, e evidence) {
	t.Helper()
	want := map[play.Question]play.Answer{}
	if e.x == x && e.p == p && e.tls12 == x {
		want[play.QTLS12], want[play.QTLS13] = play.Yes, play.Yes
		want[play.QX25519], want[play.QP256] = play.Yes, play.Yes
		want[play.QCertName], want[play.QPQOnly] = play.Yes, play.No
	} else if e.x != internal || e.p != internal || e.tls12 != internal {
		t.Fatalf("inconsistent classical handshakes: %+v", e)
	}
	switch {
	case e.hybrid == h:
		want[play.QPQ], want[play.QX25519MLKEM] = play.Yes, play.Yes
	case e.hybrid == refusal && e.pq == refusal:
		want[play.QPQ], want[play.QX25519MLKEM] = play.No, play.No
	case e.hybrid == e.pq && (e.hybrid == closed || e.hybrid == internal):
		want[play.QPQ], want[play.QX25519MLKEM] = play.Unknown, play.Unknown
	default:
		t.Fatalf("inconsistent hybrid handshakes: %+v", e)
	}
	switch e.listed {
	case x:
		want[play.QPQRetry] = play.No
	case retry:
		want[play.QPQRetry] = play.Yes
	case internal:
		want[play.QPQRetry] = play.Unknown
	}
	switch {
	case slices.Contains(e.browsers, h) && slices.Contains(e.browsers, x):
		// Both choices are visible. Neither is a single default.
	case e.browsers[0] == h:
		want[play.QPQDefault] = play.Yes
	case e.browsers[0] == x:
		want[play.QPQDefault] = play.No
	default:
		want[play.QPQDefault] = play.Unknown
	}
	for _, f := range s.Facts {
		if want[f.Question] != f.Answer {
			t.Errorf("%s: claimed %s, observed %s from %+v", f.Question, f.Answer, want[f.Question], e)
		}
		delete(want, f.Question)
	}
	if len(want) != 0 {
		t.Errorf("facts missing: %v", want)
	}
}

func TestFacts(t *testing.T) {
	all := All()
	if len(all) != 17 {
		t.Fatalf("got %d scenarios", len(all))
	}
	for _, s := range all {
		t.Run(s.ID, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				e := observe(t, s)
				checkFacts(t, s, e)
			})
		})
	}
}

func TestTwins(t *testing.T) {
	for _, pair := range [][2]string{
		{"net-drop-hybrid", "net-drop-classical"},
		{"net-cut-hybrid", "net-cut-classical"},
		{"net-busy-hybrid", "net-busy-classical"},
	} {
		t.Run(pair[0], func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var observations [2]evidence
				for i, id := range pair {
					s := byID(t, id)
					for _, f := range s.Facts {
						if f.Answer == play.Unknown && !strings.Contains(f.Why, pair[1-i]) {
							t.Errorf("%s %s: missing twin in %q", id, f.Question, f.Why)
						}
					}
					observations[i] = observe(t, s)
				}
				a, b := observations[0], observations[1]
				if !slices.Equal(a.browsers, b.browsers) || a.x != b.x || a.p != b.p ||
					a.tls12 != b.tls12 || a.hybrid != b.hybrid || a.pq != b.pq || a.listed != b.listed {
					t.Fatalf("different observations: %+v vs %+v", a, b)
				}
			})
		})
	}
}

func byID(t *testing.T, id string) play.Scenario {
	t.Helper()
	for _, s := range All() {
		if s.ID == id {
			return s
		}
	}
	t.Fatalf("scenario %q missing", id)
	return play.Scenario{}
}
