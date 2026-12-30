// SPDX-License-Identifier: Apache-2.0 OR MIT

package tlsconfig_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ocsp"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios/tlsconfig"
)

func TestFacts(t *testing.T) {
	lab, err := play.NewLab()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range tlsconfig.All() {
		t.Run(s.ID, func(t *testing.T) {
			h, err := s.New(lab)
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
			t.Cleanup(func() {
				cancel()
				<-done
			})

			c := client{t, m}
			got := make(map[play.Question]bool)
			cs := c.versions(got)
			c.groups(got)
			c.ciphers(got)
			if s.Number == 123 || s.Number == 124 {
				rsa, ec := uint16(tls.TLS_RSA_WITH_AES_128_GCM_SHA256), uint16(tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
				for _, suites := range [][]uint16{{rsa}, {ec}, {ec, rsa}} {
					cs := c.handshake(&tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12, CipherSuites: suites})
					if !cs.HandshakeComplete || !slices.Contains(suites, cs.CipherSuite) {
						t.Fatalf("failed to negotiate from %x", suites)
					}
					if len(suites) == 2 {
						got[play.QPreferRSA] = cs.CipherSuite == rsa
					}
				}
			}
			c.browser(s.ID, got)
			c.listedGroups(got)
			checkCertificate(t, lab, s.ID, cs, got)
			for _, f := range s.Facts {
				yes, ok := got[f.Question]
				if !ok {
					t.Errorf("no client check for %s", f.Question)
				} else if answer(yes) != f.Answer {
					t.Errorf("%s: client got %s, scenario says %s (%s)", f.Question, answer(yes), f.Answer, f.Why)
				}
				delete(got, f.Question)
			}
			for q := range got {
				t.Errorf("missing fact for %s", q)
			}
		})
	}
}

func answer(yes bool) play.Answer {
	if yes {
		return play.Yes
	}
	return play.No
}

type client struct {
	t *testing.T
	m *play.Memory
}

func (c client) dial() net.Conn {
	c.t.Helper()
	conn, err := c.m.Dial()
	if err != nil {
		c.t.Fatal(err)
	}
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		c.t.Fatal(err)
	}
	return conn
}

// A refusal must be an explicit TLS alert. Local configuration errors,
// timeouts and dropped connections cannot establish a negative answer.
func (c client) handshake(cfg *tls.Config) tls.ConnectionState {
	c.t.Helper()
	raw := c.dial()
	defer raw.Close()
	cfg.ServerName = play.Host
	cfg.InsecureSkipVerify = true // check the presented certificate separately, including the invalid cases
	conn := tls.Client(raw, cfg)
	if err := conn.Handshake(); err != nil {
		var op *net.OpError
		if !errors.As(err, &op) || op.Op != "remote error" ||
			(op.Err.Error() != tls.AlertError(40).Error() && op.Err.Error() != tls.AlertError(70).Error()) {
			c.t.Fatalf("handshake with versions %#x–%#x, groups %v, suites %x: %v",
				cfg.MinVersion, cfg.MaxVersion, cfg.CurvePreferences, cfg.CipherSuites, err)
		}
		return tls.ConnectionState{}
	}
	return conn.ConnectionState()
}

func (c client) versions(got map[play.Question]bool) tls.ConnectionState {
	var last tls.ConnectionState
	for _, v := range []struct {
		id uint16
		q  play.Question
	}{
		{tls.VersionTLS10, play.QTLS10}, {tls.VersionTLS11, play.QTLS11},
		{tls.VersionTLS12, play.QTLS12}, {tls.VersionTLS13, play.QTLS13},
	} {
		cs := c.handshake(&tls.Config{
			MinVersion: v.id, MaxVersion: v.id,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,
				tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
			CipherSuites: []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_RSA_WITH_AES_128_CBC_SHA},
		})
		got[v.q] = cs.HandshakeComplete
		if cs.HandshakeComplete {
			if cs.Version != v.id || len(cs.PeerCertificates) == 0 {
				c.t.Fatalf("expected %s with a certificate", tls.VersionName(v.id))
			}
			if last.HandshakeComplete && (!last.PeerCertificates[0].Equal(cs.PeerCertificates[0]) || !slices.Equal(last.OCSPResponse, cs.OCSPResponse)) {
				c.t.Fatal("certificate changed between versions")
			}
			last = cs
		}
	}
	if !last.HandshakeComplete {
		c.t.Fatal("no supported version")
	}
	return last
}

func (c client) groups(got map[play.Question]bool) {
	// Offer each group on its own. Never count a static RSA handshake
	// as evidence for the client's advertised curve.
	accepts := func(version uint16, group tls.CurveID) bool {
		cs := c.handshake(&tls.Config{
			MinVersion: version, MaxVersion: version,
			CurvePreferences: []tls.CurveID{group},
			CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256},
		})
		if cs.HandshakeComplete && cs.CurveID != group {
			c.t.Fatalf("offered %s alone, negotiated %s", group, cs.CurveID)
		}
		return cs.HandshakeComplete
	}
	got[play.QX25519MLKEM] = accepts(tls.VersionTLS13, tls.X25519MLKEM768)
	got[play.QP256MLKEM] = accepts(tls.VersionTLS13, tls.SecP256r1MLKEM768)
	got[play.QP384MLKEM] = accepts(tls.VersionTLS13, tls.SecP384r1MLKEM1024)
	got[play.QPQ] = got[play.QX25519MLKEM] || got[play.QP256MLKEM] || got[play.QP384MLKEM]

	for _, g := range []struct {
		id tls.CurveID
		q  play.Question
	}{{tls.X25519, play.QX25519}, {tls.CurveP256, play.QP256}} {
		on12 := accepts(tls.VersionTLS12, g.id)
		on13 := accepts(tls.VersionTLS13, g.id)
		got[g.q] = on12 || on13
	}
	classical := c.handshake(&tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
	})
	got[play.QPQOnly] = !classical.HandshakeComplete && !got[play.QTLS10] && !got[play.QTLS11] && !got[play.QTLS12]
}

func (c client) ciphers(got map[play.Question]bool) {
	var staticGCM, staticCBC, tripleDES bool
	for _, suite := range tls.InsecureCipherSuites() {
		rsa := strings.HasPrefix(suite.Name, "TLS_RSA_WITH_")
		des := strings.Contains(suite.Name, "_3DES_")
		if !rsa && !des {
			continue
		}
		cs := c.handshake(&tls.Config{
			MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12,
			CipherSuites: []uint16{suite.ID},
		})
		if cs.HandshakeComplete {
			if cs.CipherSuite != suite.ID || (cs.CurveID == 0) != rsa {
				c.t.Fatalf("offered %s alone, got %s with %s", suite.Name, tls.CipherSuiteName(cs.CipherSuite), cs.CurveID)
			}
			switch cs.CipherSuite {
			case tls.TLS_RSA_WITH_AES_128_GCM_SHA256:
				staticGCM = true
			case tls.TLS_RSA_WITH_AES_128_CBC_SHA:
				staticCBC = true
			case tls.TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA:
				tripleDES = true
			default:
				c.t.Errorf("unexpected acceptance of %s", suite.Name)
			}
		}
	}
	if staticGCM != staticCBC {
		c.t.Error("only one of the two RSA key transport suites worked")
	}
	got[play.QStaticRSA], got[play.Q3DES] = staticGCM, tripleDES
}

func (c client) browser(id string, got map[play.Question]bool) {
	// With this explicit set Go sends X25519MLKEM768 and its X25519
	// component as shares, and lists the two remaining curves.
	cs := c.handshake(&tls.Config{
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384},
	})
	refused := slices.Contains([]string{"config-p256mlkem768", "config-p384mlkem1024", "config-rsa-only"}, id)
	if cs.HandshakeComplete == refused {
		c.t.Errorf("browser handshake completed = %t, want %t", cs.HandshakeComplete, !refused)
	}
	got[play.QPQDefault] = cs.HandshakeComplete && cs.CurveID == tls.X25519MLKEM768
}

func checkCertificate(t *testing.T, lab *play.Lab, id string, cs tls.ConnectionState, got map[play.Question]bool) {
	leaf := cs.PeerCertificates[0]
	now := time.Now()
	got[play.QCertName] = leaf.VerifyHostname(play.Host) == nil
	got[play.QCertExpired] = now.After(leaf.NotAfter)
	switch leaf.SignatureAlgorithm {
	case x509.MLDSA65:
		got[play.QCertPQ] = true
	case x509.ECDSAWithSHA256:
		got[play.QCertPQ] = false
	default:
		t.Fatalf("unexpected certificate signature algorithm %s", leaf.SignatureAlgorithm)
	}
	key, rsaKey := leaf.PublicKey.(*rsa.PublicKey)
	got[play.QCertWeakKey] = rsaKey && key.N.BitLen() < 2048

	switch id {
	case "config-rsa1024":
		if !rsaKey || key.N.BitLen() != 1024 {
			t.Error("expected an RSA-1024 key")
		}
	case "config-prefer-rsa", "config-prefer-ecdhe", "config-rsa2048", "config-rsa-transport", "config-rsa-transport-tls12", "config-rsa-only", "config-3des":
		if !rsaKey || key.N.BitLen() != 2048 {
			t.Error("expected an RSA-2048 key")
		}
	case "config-ed25519":
		if _, ok := leaf.PublicKey.(ed25519.PublicKey); !ok {
			t.Error("expected an Ed25519 key")
		}
	default:
		curve := elliptic.P256()
		if id == "config-p384" {
			curve = elliptic.P384()
		}
		if k, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || k.Curve != curve {
			t.Errorf("expected an ECDSA key on %s", curve.Params().Name)
		}
	}

	// Check the ordinary trust decision and then change just the input
	// that explains a failure. This also verifies the leaf signature.
	opts := x509.VerifyOptions{Roots: lab.Pool(), DNSName: play.Host, CurrentTime: now}
	if id == "config-expires-10-days" || id == "config-expires-90-days" {
		days := 10
		if id == "config-expires-90-days" {
			days = 90
		}
		if leaf.NotAfter.Sub(leaf.NotBefore) != time.Duration(days)*24*time.Hour+time.Hour || !leaf.NotAfter.After(now) {
			t.Fatalf("unexpected leaf dates %s to %s", leaf.NotBefore, leaf.NotAfter)
		}
		got[play.QCertExpiresSoon] = leaf.NotAfter.Sub(now) <= 30*24*time.Hour
	}
	complete := id == "config-complete-chain" || id == "config-mldsa"
	if id == "config-stapled" || id == "config-no-staple" || complete {
		if len(cs.PeerCertificates) != 3 {
			t.Fatal("missing test issuer or root")
		}
		issuer := cs.PeerCertificates[1]
		opts.Roots = x509.NewCertPool()
		opts.Roots.AddCert(cs.PeerCertificates[2])
		if _, err := leaf.Verify(opts); err == nil {
			t.Fatal("test root alone unexpectedly verified the leaf")
		}
		opts.Intermediates = x509.NewCertPool()
		opts.Intermediates.AddCert(issuer)
		if complete {
			got[play.QCertIssuerSent] = leaf.CheckSignatureFrom(issuer) == nil
		} else {
			got[play.QOCSPStapled] = len(cs.OCSPResponse) > 0
		}
		if len(cs.OCSPResponse) > 0 {
			status, err := ocsp.ParseResponseForCert(cs.OCSPResponse, leaf, issuer)
			if err != nil {
				t.Fatal(err)
			}
			if status.Status != ocsp.Good || status.ThisUpdate.After(now) || !status.NextUpdate.After(now) {
				t.Fatal("expected a current good status for this leaf")
			}
		}
	}
	_, err := leaf.Verify(opts)
	switch id {
	case "config-incomplete-chain":
		var untrusted x509.UnknownAuthorityError
		if !errors.As(err, &untrusted) || len(cs.PeerCertificates) != 1 || slices.Equal(leaf.RawIssuer, leaf.RawSubject) {
			t.Fatalf("expected a leaf without its issuer: %v", err)
		}
		got[play.QCertIssuerSent] = false
		return
	case "config-expired", "config-future":
		var invalid x509.CertificateInvalidError
		if !errors.As(err, &invalid) || invalid.Reason != x509.Expired || (id == "config-future") != now.Before(leaf.NotBefore) {
			t.Fatalf("unexpected validity result: %v", err)
		}
		opts.CurrentTime = leaf.NotBefore
	case "config-self-signed":
		var untrusted x509.UnknownAuthorityError
		if !errors.As(err, &untrusted) || !slices.Equal(leaf.RawIssuer, leaf.RawSubject) {
			t.Fatalf("expected an untrusted self-signed certificate: %v", err)
		}
		if err := leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature); err != nil {
			t.Fatal(err)
		}
		opts.Roots = x509.NewCertPool()
		opts.Roots.AddCert(leaf)
	case "config-wrong-name":
		var mismatch x509.HostnameError
		if !errors.As(err, &mismatch) {
			t.Fatalf("expected a name mismatch: %v", err)
		}
		opts.DNSName = "other.invalid"
	default:
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	if _, err := leaf.Verify(opts); err != nil {
		t.Fatalf("certificate still fails after allowing the intended difference: %v", err)
	}
}
