// SPDX-License-Identifier: Apache-2.0 OR MIT

package verify

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios"
)

// Keep the permanent numbers, names, and both sides of each question
// independent of the factories. Compare every published fact on each side.
func TestTLSPairs(t *testing.T) {
	lab := labFor(t)
	byNumber := make(map[int]play.Scenario)
	for _, s := range scenarios.All() {
		byNumber[s.Number] = s
	}
	for _, tc := range []struct {
		number   int
		id       string
		question play.Question
		answer   play.Answer
	}{
		{123, "config-prefer-rsa", "kex.prefer-static-rsa", play.Yes},
		{124, "config-prefer-ecdhe", "kex.prefer-static-rsa", play.No},
		{216, "wire-sha1-signature", "tls.1.2.sha1-signature", play.Yes},
		{217, "wire-refuse-sha1", "tls.1.2.sha1-signature", play.No},
		{218, "wire-p224", "tls.1.2.signed-secp224r1", play.Yes},
		{219, "wire-refuse-p224", "tls.1.2.signed-secp224r1", play.No},
		{220, "wire-ems", "tls.1.2.ems", play.Yes},
		{221, "wire-no-ems", "tls.1.2.ems", play.No},
		{125, "config-stapled", "cert.ocsp-stapled", play.Yes},
		{126, "config-no-staple", "cert.ocsp-stapled", play.No},
		{127, "config-expires-10-days", "cert.expires-within-30-days", play.Yes},
		{128, "config-expires-90-days", "cert.expires-within-30-days", play.No},
		{129, "config-complete-chain", "cert.issuer-sent", play.Yes},
		{130, "config-incomplete-chain", "cert.issuer-sent", play.No},
		{131, "config-mldsa", "cert.post-quantum", play.Yes},
	} {
		t.Run(tc.id, func(t *testing.T) {
			s := byNumber[tc.number]
			if s.ID != tc.id {
				t.Fatalf("scenario %d = %q, want %q", tc.number, s.ID, tc.id)
			}
			h, err := s.New(lab)
			if err != nil {
				t.Fatal(err)
			}
			o := observe(t, lab, play.TLS, h.Serve)
			if diff := Compare(s, o); len(diff) != 0 {
				t.Error(diff)
			}
			for _, fact := range s.Facts {
				if fact.Question == tc.question && fact.Answer == tc.answer {
					return
				}
			}
			t.Errorf("missing %s = %s", tc.question, tc.answer)
		})
	}
}

func TestLeafExpiryWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		lab := labFor(t)
		const month = 30 * 24 * time.Hour
		for _, tc := range []struct {
			left time.Duration
			want Answer
		}{{-time.Second, No}, {time.Second, Yes}, {month, Yes}, {month + time.Second, No}} {
			cfg := config(t, lab, play.CertSpec{NotAfter: time.Now().Add(tc.left)})
			o := observe(t, lab, play.TLS, server(cfg))
			want(t, o, tc.want, play.QCertExpiresSoon)
		}
	})
}
