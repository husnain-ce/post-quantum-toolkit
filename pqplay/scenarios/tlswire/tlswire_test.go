// SPDX-License-Identifier: Apache-2.0 OR MIT

package tlswire_test

import (
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"go/version"
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios/tlswire"
)

const (
	h = tls.X25519MLKEM768
	x = tls.X25519
	p = tls.CurveP256
	// crypto/tls gained this group in Go 1.27. Keep the other tests
	// buildable with the module's minimum toolchain.
	pure     = tls.CurveID(514)
	oldDraft = tls.CurveID(0x6399)
)

func newLab(t *testing.T) *play.Lab {
	t.Helper()
	lab, err := play.NewLab()
	if err != nil {
		t.Fatal(err)
	}
	return lab
}

type fixture struct {
	m   *play.Memory
	lab *play.Lab
}

func start(t *testing.T, lab *play.Lab, number int, wrap func(net.Conn) net.Conn) fixture {
	t.Helper()
	var handler play.Handler
	for _, s := range tlswire.All() {
		if s.Number == number {
			var err error
			handler, err = s.New(lab)
			if err != nil {
				t.Fatal(err)
			}
			break
		}
	}
	if handler == nil {
		t.Fatalf("no scenario %d", number)
	}
	if wrap != nil {
		inner := handler
		handler = play.HandlerFunc(func(c net.Conn) { inner.Serve(wrap(c)) })
	}
	m := play.NewMemory()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		play.ServeListener(ctx, m, handler)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return fixture{m, lab}
}

func (f fixture) dial(t *testing.T) net.Conn {
	t.Helper()
	c, err := f.m.Dial()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return c
}

type trace struct {
	net.Conn
	sent, received bytes.Buffer
}

func (c *trace) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.received.Write(b[:n])
	return n, err
}

func (c *trace) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.sent.Write(b[:n])
	return n, err
}

type result struct {
	tls.ConnectionState
	sent, received []byte
}

// A negative result requires an explicit refusal from the server. EOF,
// timeouts, errors checking the certificate and local errors fail the test.
func (f fixture) connect(t *testing.T, cfg *tls.Config) result {
	t.Helper()
	conn := &trace{Conn: f.dial(t)}
	defer conn.Close()
	c := tls.Client(conn, cfg)
	if err := c.Handshake(); err != nil {
		refused := bytes.Equal(conn.received.Bytes(), []byte{21, 3, 3, 0, 2, 2, 40})
		if cfg.MaxVersion == tls.VersionTLS12 {
			refused = refused || bytes.Equal(conn.received.Bytes(), []byte{21, 3, 1, 0, 2, 2, 70})
		}
		if !refused {
			t.Fatalf("offer %v: %v (received %x)", cfg.CurvePreferences, err, prefix(conn.received.Bytes(), 16))
		}
	} else {
		// Consume any ticket before opening another connection.
		if _, err := io.Copy(io.Discard, c); err != nil {
			t.Fatal(err)
		}
	}
	return result{c.ConnectionState(), conn.sent.Bytes(), conn.received.Bytes()}
}

func prefix(b []byte, n int) []byte { return b[:min(len(b), n)] }

func (f fixture) client(groups ...tls.CurveID) *tls.Config {
	return &tls.Config{
		RootCAs: f.lab.Pool(), ServerName: play.Host, CurvePreferences: groups,
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13,
	}
}

func (f fixture) ordinary() *tls.Config {
	return f.client(h, x, p, tls.CurveP384)
}

func (r result) require(t *testing.T, group tls.CurveID, retry bool) {
	t.Helper()
	if r.HandshakeComplete != (group != 0) || r.CurveID != group || r.HelloRetryRequest != retry {
		t.Fatalf("complete %v, group %v, retry %v; want group %v, retry %v", r.HandshakeComplete, r.CurveID, r.HelloRetryRequest, group, retry)
	}
}

func TestFacts(t *testing.T) {
	lab := newLab(t)
	list := tlswire.All()
	if errs := play.Check(list); len(errs) != 0 {
		t.Fatal(errs)
	}
	groups := []tls.CurveID{h, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, x, p, tls.CurveP384, tls.CurveP521}
	count := 14
	if version.Compare(runtime.Version(), "go1.27") >= 0 {
		count += 2
		groups = append(groups, pure)
	}
	if len(list) != count+6 {
		t.Fatalf("got %d scenarios, want %d", len(list), count+6)
	}
	// The TLS 1.2 pairs have separate offers and checks.
	list = list[:count]
	for i, s := range list {
		if s.Number != 200+i {
			t.Fatalf("unexpected number %d for %s", s.Number, s.ID)
		}
		t.Run(s.ID, func(t *testing.T) {
			f := start(t, lab, s.Number, nil)
			ordinary := f.connect(t, f.ordinary())
			checkOffer(t, ordinary.sent)
			want := h
			switch s.Number {
			case 200, 204, 205, 214:
				want = x
			case 203:
				want = p
			case 215:
				want = 0 // no group in common
			}
			ordinary.require(t, want, s.Number == 203)

			// Offer each implemented group in isolation. A handshake that
			// negotiated something else cannot establish acceptance.
			accepts := make(map[tls.CurveID]bool)
			for _, group := range groups {
				cfg := f.client(group)
				cfg.MinVersion = tls.VersionTLS13
				r := f.connect(t, cfg)
				if r.HandshakeComplete {
					r.require(t, group, false)
					accepts[group] = true
				}
			}
			if len(accepts) == 0 {
				t.Fatal("no working handshake")
			}
			if accepts[tls.SecP256r1MLKEM768] || accepts[tls.SecP384r1MLKEM1024] || accepts[tls.CurveP384] || accepts[tls.CurveP521] {
				t.Fatalf("unexpected groups: %v", accepts)
			}
			classical := f.client(x, p, tls.CurveP384, tls.CurveP521)
			bothVersions := f.connect(t, classical)
			classical.MaxVersion = tls.VersionTLS12
			tls12 := f.connect(t, classical)
			if tls12.HandshakeComplete != (s.Number == 209 || s.Number == 212) {
				t.Errorf("unexpected TLS 1.2 result: %v", tls12.HandshakeComplete)
			}
			retry := checkRetry(t, f, s.Number)
			seen := map[play.Question]bool{
				play.QPQ:          accepts[h] || accepts[pure],
				play.QPQDefault:   ordinary.HandshakeComplete && ordinary.CurveID == h,
				play.QPQRetry:     retry == h || retry == pure || retry == oldDraft,
				play.QPQOnly:      !accepts[x] && !accepts[p] && !bothVersions.HandshakeComplete && !tls12.HandshakeComplete,
				play.QX25519MLKEM: accepts[h],
				play.QMLKEM1024:   accepts[pure],
				play.QX25519:      accepts[x],
				play.QP256:        accepts[p],
			}
			switch s.Number {
			case 209:
				checkSignatures(t, f, seen)
			case 211:
				chain := ordinary.PeerCertificates
				if len(chain) != 2 || len(chain[0].Raw)+len(chain[1].Raw) <= 48<<10 || len(ordinary.VerifiedChains) == 0 {
					t.Fatal("expected a verified chain over 48 KiB")
				}
				seen[play.QCertName] = chain[0].VerifyHostname(play.Host) == nil
			case 212:
				checkTicket(t, f, seen)
			}
			for _, fact := range s.Facts {
				got, ok := seen[fact.Question]
				if !ok || (got && fact.Answer != play.Yes) || (!got && fact.Answer != play.No) {
					t.Errorf("%s: observed %v (checked %v), published %s", fact.Question, got, ok, fact.Answer)
				}
				delete(seen, fact.Question)
			}
			for _, q := range []play.Question{play.QPQ, play.QPQDefault, play.QPQRetry, play.QPQOnly} {
				if _, missing := seen[q]; missing {
					t.Errorf("missing fact for %s", q)
				}
			}
		})
	}
}

func checkSignatures(t *testing.T, f fixture, seen map[play.Question]bool) {
	t.Helper()
	for _, tc := range []struct {
		suite uint16
		key   x509.PublicKeyAlgorithm
	}{
		{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, x509.ECDSA},
		{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, x509.RSA},
	} {
		cfg := f.client(p)
		cfg.MaxVersion = tls.VersionTLS12
		cfg.CipherSuites = []uint16{tc.suite}
		r := f.connect(t, cfg)
		r.require(t, p, false)
		leaf := r.PeerCertificates[0]
		if r.Version != tls.VersionTLS12 || r.CipherSuite != tc.suite || leaf.PublicKeyAlgorithm != tc.key {
			t.Fatalf("suite %x: got TLS %x, suite %x, key %v", tc.suite, r.Version, r.CipherSuite, leaf.PublicKeyAlgorithm)
		}
		seen[play.QTLS12] = true
		if leaf.SignatureAlgorithm != x509.ECDSAWithSHA256 {
			t.Fatalf("unexpected certificate signature %v", leaf.SignatureAlgorithm)
		}
		seen[play.QCertPQ] = false
		if key, ok := leaf.PublicKey.(*rsa.PublicKey); ok {
			seen[play.QCertWeakKey] = key.N.BitLen() < 2048
		}
	}
}

func checkTicket(t *testing.T, f fixture, seen map[play.Question]bool) {
	t.Helper()
	for _, version := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
		cfg := f.ordinary()
		cfg.MinVersion, cfg.MaxVersion = version, version
		cfg.ClientSessionCache = tls.NewLRUClientSessionCache(2)
		full, resumed := f.connect(t, cfg), f.connect(t, cfg)
		if !full.HandshakeComplete || !resumed.HandshakeComplete || full.DidResume || !resumed.DidResume ||
			full.Version != version || resumed.Version != version {
			t.Fatalf("TLS %x: expected a full handshake followed by resumption", version)
		}
		if version == tls.VersionTLS12 {
			if !hasServerKeyExchange(t, full.received) || hasServerKeyExchange(t, resumed.received) {
				t.Fatal("expected ServerKeyExchange only on the full TLS 1.2 handshake")
			}
			seen[play.QTLS12] = true
		} else {
			full.require(t, h, false)
			resumed.require(t, h, false)
		}
		// Tickets belong to this handler, not to subsequent runs.
		fresh := start(t, f.lab, 212, nil).connect(t, cfg)
		if !fresh.HandshakeComplete || fresh.DidResume {
			t.Fatal("expected fresh ticket keys")
		}
	}
}
