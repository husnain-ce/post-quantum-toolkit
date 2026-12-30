// SPDX-License-Identifier: Apache-2.0 OR MIT

package tlsconfig_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios/tlsconfig"
)

// Trust each temporary root explicitly. Otherwise both chains fail for
// the same reason before the client can distinguish the signatures.
func TestCertificateSignatures(t *testing.T) {
	lab, err := play.NewLab()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id        string
		signature x509.SignatureAlgorithm
	}{
		{"config-complete-chain", x509.ECDSAWithSHA256},
		{"config-mldsa", x509.MLDSA65},
	} {
		t.Run(tc.id, func(t *testing.T) {
			var scenario play.Scenario
			for _, s := range tlsconfig.All() {
				if s.ID == tc.id {
					scenario = s
				}
			}
			if scenario.New == nil {
				t.Fatal("missing scenario")
			}
			h, err := scenario.New(lab)
			if err != nil {
				t.Fatal(err)
			}
			m := play.NewMemory()
			ctx, cancel := context.WithCancel(t.Context())
			done := make(chan struct{})
			go func() {
				defer close(done)
				play.ServeListener(ctx, m, h)
			}()
			defer func() { cancel(); <-done }()
			c := client{t, m}
			cs := c.handshake(&tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}})
			chain := cs.PeerCertificates
			if len(chain) != 3 || chain[0].PublicKeyAlgorithm != x509.ECDSA || chain[0].SignatureAlgorithm != tc.signature || chain[1].SignatureAlgorithm != x509.ECDSAWithSHA256 {
				t.Fatal("expected a P-256 leaf with the selected issuer signature and an ECDSA root")
			}
			roots := x509.NewCertPool()
			roots.AddCert(chain[2])
			raw := c.dial()
			defer raw.Close()
			conn := tls.Client(raw, &tls.Config{ServerName: play.Host, RootCAs: roots, MinVersion: tls.VersionTLS13})
			if err := conn.HandshakeContext(ctx); err != nil {
				t.Fatal(err)
			}
			if len(conn.ConnectionState().VerifiedChains) == 0 {
				t.Fatal("no verified path")
			}
			// Model the view of a verifier that recognises only the
			// classical signature. Do not change the received certificate.
			leaf := *chain[0]
			if leaf.SignatureAlgorithm != x509.ECDSAWithSHA256 {
				leaf.SignatureAlgorithm = x509.UnknownSignatureAlgorithm
			}
			err = leaf.CheckSignatureFrom(chain[1])
			if tc.signature == x509.MLDSA65 && !errors.Is(err, x509.ErrUnsupportedAlgorithm) || tc.signature == x509.ECDSAWithSHA256 && err != nil {
				t.Fatalf("classical verifier got %v", err)
			}
		})
	}
}
