// SPDX-License-Identifier: Apache-2.0 OR MIT

package twofaced

import (
	"bytes"
	"crypto/tls"
	"strings"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func twins(t *testing.T, a, b string, want answers) (site, site) {
	t.Helper()
	left, right := openSite(t, a, want), openSite(t, b, want)
	for s, other := range map[string]site{a: right, b: left} {
		for _, f := range other.Facts {
			if f.Answer == play.Unknown && !strings.Contains(f.Why, s) {
				t.Errorf("%s: reason for %s does not name %s", other.ID, f.Question, s)
			}
		}
	}
	return left, right
}

// Compare the public services, then remove just the filter from each real
// handler in the test. Repeat the blocked offer to demonstrate the difference
// that no client of the public service can observe.
func (s site) withoutFilter(t *testing.T) site {
	t.Helper()
	cfg := s.h.(tlsServer).config.Clone()
	cfg.GetConfigForClient = nil
	return s.serve(t, tlsServer{cfg})
}

func TestVersionAlertTwins(t *testing.T) {
	a, b := twins(t, "two-alert-a", "two-alert-b", answers{play.QTLS12: play.No, play.QTLS13: play.Yes})
	var alert []byte
	for _, s := range []site{a, b} {
		v13 := s.ordinary()
		v13.MinVersion = tls.VersionTLS13
		s.connect(t, v13, tls.VersionTLS13, tls.X25519MLKEM768)
		s.connect(t, s.ordinary(), tls.VersionTLS13, tls.X25519MLKEM768)

		v12 := s.ordinary()
		v12.MaxVersion = tls.VersionTLS12
		v12.CurvePreferences = []tls.CurveID{tls.CurveP256}
		for _, suite := range []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, // cannot use the ECDSA certificate
		} {
			v12.CipherSuites = []uint16{suite}
			got := s.refused(t, v12, 70)
			if alert != nil && !bytes.Equal(got, alert) {
				t.Fatalf("version alerts differ: %x and %x", alert, got)
			}
			alert = got
		}
		v12.CipherSuites = []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}
		origin := s.withoutFilter(t)
		if s.ID == a.ID {
			origin.connect(t, v12, tls.VersionTLS12, tls.CurveP256)
		} else {
			// The fact is "no" and not "unknown": a server that simply has
			// no TLS 1.2 sends the same alert, and nobody can connect with
			// TLS 1.2 to any of the three.
			if got := origin.refused(t, v12, 70); !bytes.Equal(got, alert) {
				t.Fatalf("a TLS 1.3 server without the gateway sends %x, the gateway %x", got, alert)
			}
		}
	}
}

func TestSilentTwins(t *testing.T) {
	a, b := twins(t, "two-silent-a", "two-silent-b", answers{play.QStaticRSA: play.Unknown, play.QTLS12: play.Yes})
	const ecdhe = tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
	const rsa = tls.TLS_RSA_WITH_AES_128_GCM_SHA256
	for _, s := range []site{a, b} {
		cfg := s.ordinary()
		cfg.MaxVersion = tls.VersionTLS12
		cfg.CurvePreferences = []tls.CurveID{tls.CurveP256}
		cfg.CipherSuites = []uint16{ecdhe}
		if state := s.connect(t, cfg, tls.VersionTLS12, tls.CurveP256); state.CipherSuite != ecdhe {
			t.Fatalf("%s: got %s", s.ID, tls.CipherSuiteName(state.CipherSuite))
		}
		cfg.CipherSuites = []uint16{ecdhe, rsa}
		s.refused(t, cfg, 0)
		cfg.CipherSuites = []uint16{rsa}
		s.refused(t, cfg, 0)

		origin := s.withoutFilter(t)
		if s.ID == a.ID {
			if state := origin.connect(t, cfg, tls.VersionTLS12, 0); state.CipherSuite != rsa {
				t.Fatalf("expected RSA key transport, got %s", tls.CipherSuiteName(state.CipherSuite))
			}
		} else {
			origin.refused(t, cfg, 40)
		}
	}
}
