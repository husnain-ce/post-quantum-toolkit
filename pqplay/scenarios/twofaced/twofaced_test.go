// SPDX-License-Identifier: Apache-2.0 OR MIT

package twofaced

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"maps"
	"net"
	"testing"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

type answers map[play.Question]play.Answer

type site struct {
	play.Scenario
	lab *play.Lab
	h   play.Handler
	ln  *play.Memory
}

func openSite(t *testing.T, id string, want answers) site {
	t.Helper()
	for _, scenario := range All() {
		if scenario.ID != id {
			continue
		}
		got := answers{}
		for _, f := range scenario.Facts {
			got[f.Question] = f.Answer
		}
		if !maps.Equal(got, want) {
			t.Fatalf("%s facts = %v, want %v", id, got, want)
		}
		lab, err := play.NewLab()
		if err != nil {
			t.Fatal(err)
		}
		return site{Scenario: scenario, lab: lab}.fresh(t)
	}
	t.Fatalf("missing scenario %s", id)
	return site{}
}

func (s site) fresh(t *testing.T) site {
	t.Helper()
	h, err := s.New(s.lab)
	if err != nil {
		t.Fatal(err)
	}
	return s.serve(t, h)
}

func (s site) serve(t *testing.T, h play.Handler) site {
	t.Helper()
	ln := play.NewMemory()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		play.ServeListener(ctx, ln, h)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	s.ln, s.h = ln, h
	return s
}

func (s site) dial(t *testing.T) net.Conn {
	t.Helper()
	raw, err := s.ln.Dial()
	if err != nil {
		t.Fatal(err)
	}
	if err := raw.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return raw
}

func (s site) ordinary() *tls.Config {
	return &tls.Config{
		RootCAs: s.lab.Pool(), ServerName: play.Host,
		MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13,
		// Explicit preferences give both the hybrid and X25519 shares.
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384},
	}
}

func (s site) only(group tls.CurveID) *tls.Config {
	cfg := s.ordinary()
	cfg.MinVersion = tls.VersionTLS13
	cfg.CurvePreferences = []tls.CurveID{group}
	return cfg
}

func (s site) connect(t *testing.T, cfg *tls.Config, version uint16, group tls.CurveID) tls.ConnectionState {
	t.Helper()
	raw := s.dial(t)
	defer raw.Close()
	client := tls.Client(raw, cfg)
	if err := client.Handshake(); err != nil {
		t.Fatalf("%s: %v", s.ID, err)
	}
	state := client.ConnectionState()
	if !state.HandshakeComplete || state.Version != version || state.CurveID != group || state.HelloRetryRequest {
		t.Fatalf("%s: got %s, %v, retry %v, want %s, %v without retry",
			s.ID, tls.VersionName(state.Version), state.CurveID, state.HelloRetryRequest, tls.VersionName(version), group)
	}
	return state
}

// Capture the actual response so a local client error, timeout or unrelated
// TLS alert cannot pass for a deliberate refusal.
type recordingConn struct {
	net.Conn
	reply bytes.Buffer
}

func (c *recordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.reply.Write(p[:n])
	return n, err
}

func (s site) refused(t *testing.T, cfg *tls.Config, alert byte) []byte {
	t.Helper()
	raw := &recordingConn{Conn: s.dial(t)}
	defer raw.Close()
	err := tls.Client(raw, cfg).Handshake()
	got := raw.reply.Bytes()
	if alert == 0 {
		if err != io.EOF || len(got) != 0 {
			t.Fatalf("%s: expected a silent close, got %x, %v", s.ID, got, err)
		}
	} else if err == nil || len(got) != 7 || got[0] != 21 || !bytes.Equal(got[3:], []byte{0, 2, 2, alert}) {
		t.Fatalf("%s: expected fatal alert %d, got %x, %v", s.ID, alert, got, err)
	}
	return got
}

func TestCatalogue(t *testing.T) {
	all := All()
	if errs := play.Check(all); len(errs) != 0 {
		t.Fatal(errs)
	}
	ids := []string{
		"two-legacy-list", "two-named-host", "two-single-version", "two-four-connections",
		"two-alternating-tls", "two-alternating-ssh", "two-mail-name", "two-retry-close",
		"two-alert-a", "two-alert-b", "two-silent-a", "two-silent-b", "two-mail-a", "two-mail-b",
	}
	if len(all) != len(ids) {
		t.Fatalf("got %d scenarios, want %d", len(all), len(ids))
	}
	for i, s := range all {
		if s.Family != "two" || s.Number != 600+i || s.ID != ids[i] {
			t.Errorf("unexpected scenario %s %d %s at index %d", s.Family, s.Number, s.ID, i)
		}
	}
}

func TestLegacyCipherList(t *testing.T) {
	s := openSite(t, "two-legacy-list", answers{play.QTLS10: play.Yes, play.QTLS11: play.Yes, play.QPQDefault: play.Yes})
	s.connect(t, s.ordinary(), tls.VersionTLS13, tls.X25519MLKEM768)
	for _, version := range []uint16{tls.VersionTLS10, tls.VersionTLS11} {
		client := s.ordinary()
		client.MinVersion, client.MaxVersion = version, version
		client.CurvePreferences = []tls.CurveID{tls.CurveP256}
		both := []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA, tls.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA}
		for _, suite := range both {
			client.CipherSuites = []uint16{suite}
			s.refused(t, client, 70) // protocol_version
		}
		client.CipherSuites = both
		s.connect(t, client, version, tls.CurveP256)
	}
}

func TestNamedHost(t *testing.T) {
	s := openSite(t, "two-named-host", answers{
		play.QPQDefault: play.Yes, play.QPQ: play.Yes, play.QX25519MLKEM: play.Yes, play.QPQOnly: play.No,
	})
	s.connect(t, s.ordinary(), tls.VersionTLS13, tls.X25519MLKEM768)
	s.connect(t, s.only(tls.X25519MLKEM768), tls.VersionTLS13, tls.X25519MLKEM768)
	s.connect(t, s.only(tls.X25519), tls.VersionTLS13, tls.X25519)
	unnamed := s.ordinary()
	unnamed.ServerName = "127.0.0.1" // verified against the lab certificate, omitted from SNI
	s.connect(t, unnamed, tls.VersionTLS13, tls.X25519)
	unnamed.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	s.refused(t, unnamed, 40) // handshake_failure
}

func TestSingleVersion(t *testing.T) {
	s := openSite(t, "two-single-version", answers{
		play.QPQDefault: play.No, play.QPQ: play.Yes, play.QX25519MLKEM: play.Yes, play.QPQOnly: play.No,
	})
	s.connect(t, s.ordinary(), tls.VersionTLS13, tls.X25519)
	one := s.ordinary()
	one.MinVersion = tls.VersionTLS13
	s.connect(t, one, tls.VersionTLS13, tls.X25519MLKEM768)
	s.connect(t, s.only(tls.X25519MLKEM768), tls.VersionTLS13, tls.X25519MLKEM768)
	s.connect(t, s.only(tls.X25519), tls.VersionTLS13, tls.X25519)
}

func TestChangingTLS(t *testing.T) {
	const hybrid, x = tls.X25519MLKEM768, tls.X25519
	for id, groups := range map[string][]tls.CurveID{
		"two-four-connections": {hybrid, hybrid, hybrid, hybrid, x, x, x},
		"two-alternating-tls":  {hybrid, x, hybrid, x, hybrid},
	} {
		t.Run(id, func(t *testing.T) {
			s := openSite(t, id, answers{play.QPQ: play.Yes, play.QX25519MLKEM: play.Yes, play.QPQOnly: play.No})
			for _, group := range groups {
				s.connect(t, s.ordinary(), tls.VersionTLS13, group)
			}
			// A fresh handler resets the sequence, including after failed offers.
			s = s.fresh(t)
			for _, group := range groups {
				if group == hybrid {
					s.connect(t, s.only(hybrid), tls.VersionTLS13, hybrid)
				} else {
					s.refused(t, s.only(hybrid), 40)
				}
			}
			for range 2 {
				s.connect(t, s.only(x), tls.VersionTLS13, x)
			}
		})
	}
}

func TestConcurrentTLS(t *testing.T) {
	// The order in which handlers start is unspecified for simultaneous
	// connections, but none must take the same turn twice.
	const clients = 12
	for id, wantHybrid := range map[string]int{"two-four-connections": 4, "two-alternating-tls": clients / 2} {
		t.Run(id, func(t *testing.T) {
			s := openSite(t, id, answers{play.QPQ: play.Yes, play.QX25519MLKEM: play.Yes, play.QPQOnly: play.No})
			cfg := s.ordinary()
			groups := make(chan tls.CurveID, clients)
			for range clients {
				go func(raw net.Conn) {
					defer raw.Close()
					client := tls.Client(raw, cfg)
					if err := client.Handshake(); err != nil {
						t.Error(err)
					}
					groups <- client.ConnectionState().CurveID
				}(s.dial(t))
			}
			counts := map[tls.CurveID]int{}
			for range clients {
				counts[<-groups]++
			}
			if counts[tls.X25519MLKEM768] != wantHybrid || counts[tls.X25519] != clients-wantHybrid {
				t.Errorf("got %v, want %d hybrid exchanges out of %d", counts, wantHybrid, clients)
			}
		})
	}
}
