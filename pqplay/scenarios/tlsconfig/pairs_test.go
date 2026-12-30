// SPDX-License-Identifier: Apache-2.0 OR MIT

package tlsconfig_test

import (
	"slices"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios/tlsconfig"
)

// Each row names its comparison server and exactly which answers change.
// For 101 the list gives all the yes answers. Some certificate changes
// don't affect any scored answer, so we also check the actual leaf.
func TestPairs(t *testing.T) {
	pairs := []struct {
		number int
		id     string
		from   int
		change []play.Question
	}{
		{101, "config-hybrid", 0, []play.Question{
			play.QTLS12, play.QTLS13, play.QPQ, play.QPQDefault, play.QPQRetry,
			play.QX25519MLKEM, play.QP256MLKEM, play.QP384MLKEM, play.QX25519, play.QP256, play.QCertName,
		}},
		{102, "config-tls13", 101, []play.Question{play.QTLS12}},
		{103, "config-classical", 101, []play.Question{
			play.QPQ, play.QPQDefault, play.QPQRetry, play.QX25519MLKEM, play.QP256MLKEM, play.QP384MLKEM,
		}},
		{104, "config-tls12", 101, []play.Question{
			play.QTLS13, play.QPQ, play.QPQDefault, play.QPQRetry, play.QX25519MLKEM, play.QP256MLKEM, play.QP384MLKEM,
		}},
		{105, "config-tls11-enabled", 101, []play.Question{play.QTLS11}},
		{106, "config-tls10-enabled", 105, []play.Question{play.QTLS10}},

		{107, "config-hybrid-required", 102, []play.Question{play.QPQOnly, play.QX25519, play.QP256}},
		{108, "config-x25519mlkem768", 107, []play.Question{play.QP256MLKEM, play.QP384MLKEM}},
		{109, "config-p256mlkem768", 107, []play.Question{play.QX25519MLKEM, play.QP384MLKEM, play.QPQDefault}},
		{110, "config-p384mlkem1024", 107, []play.Question{play.QX25519MLKEM, play.QP256MLKEM, play.QPQDefault}},

		{111, "config-rsa2048", 101, nil},
		{112, "config-rsa-transport", 111, []play.Question{play.QStaticRSA}},
		{113, "config-rsa-transport-tls12", 112, []play.Question{
			play.QTLS13, play.QPQ, play.QPQDefault, play.QPQRetry, play.QX25519MLKEM, play.QP256MLKEM, play.QP384MLKEM,
		}},
		{114, "config-rsa-only", 113, []play.Question{play.QX25519, play.QP256}},
		{115, "config-3des", 111, []play.Question{play.Q3DES}},

		{116, "config-expired", 101, []play.Question{play.QCertExpired}},
		{117, "config-future", 101, nil},
		{118, "config-self-signed", 101, nil},
		{119, "config-wrong-name", 101, []play.Question{play.QCertName}},
		{120, "config-rsa1024", 111, []play.Question{play.QCertWeakKey}},
		{121, "config-ed25519", 101, nil},
		{122, "config-p384", 101, nil},
		{123, "config-prefer-rsa", 113, []play.Question{play.QPreferRSA}},
		{124, "config-prefer-ecdhe", 123, []play.Question{play.QPreferRSA}},
		{125, "config-stapled", 101, []play.Question{play.QOCSPStapled}},
		{126, "config-no-staple", 125, []play.Question{play.QOCSPStapled}},
		{127, "config-expires-10-days", 101, []play.Question{play.QCertExpiresSoon}},
		{128, "config-expires-90-days", 127, []play.Question{play.QCertExpiresSoon}},
		{129, "config-complete-chain", 101, []play.Question{play.QCertIssuerSent}},
		{130, "config-incomplete-chain", 129, []play.Question{play.QCertIssuerSent}},
		{131, "config-mldsa", 129, []play.Question{play.QCertPQ}},
	}

	list := tlsconfig.All()
	if errs := play.Check(list); len(errs) != 0 {
		t.Fatal(errs)
	}
	if len(list) != len(pairs) {
		t.Fatalf("got %d scenarios, want %d", len(list), len(pairs))
	}
	answers := make(map[int]map[play.Question]play.Answer)
	for i, pair := range pairs {
		s := list[i]
		if s.Number != pair.number || s.ID != pair.id {
			t.Fatalf("got %d %s, want %d %s", s.Number, s.ID, pair.number, pair.id)
		}
		if s.Family != "config" || s.Protocol != play.TLS {
			t.Errorf("%s: got family %q and protocol %q", s.ID, s.Family, s.Protocol)
		}
		answers[s.Number] = make(map[play.Question]play.Answer)
		for _, f := range s.Facts {
			answers[s.Number][f.Question] = f.Answer
			yes := answers[pair.from][f.Question] == play.Yes
			if slices.Contains(pair.change, f.Question) {
				yes = !yes
			}
			if f.Answer != answer(yes) {
				t.Errorf("%s compared with %d: %s = %s, want %s", s.ID, pair.from, f.Question, f.Answer, answer(yes))
			}
		}
	}
}
