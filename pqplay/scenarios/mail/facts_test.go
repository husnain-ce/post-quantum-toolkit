// SPDX-License-Identifier: Apache-2.0 OR MIT

package mail

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/textproto"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func TestFacts(t *testing.T) {
	ids := []string{
		"mail-hybrid", "mail-classical", "mail-tls12", "mail-plain", "mail-454",
		"mail-handshake-fails", "mail-multiline", "mail-slow", "mail-lowercase",
		"mail-offer-again", "mail-421", "mail-other-name", "mail-ehlo-name", "mail-no-retry",
	}
	list := All()
	if len(list) != len(ids) {
		t.Fatalf("got %d scenarios, want %d", len(list), len(ids))
	}
	for i, s := range list {
		if s.ID != ids[i] || s.Number != 400+i || s.Protocol != play.SMTP || s.Family != "mail" {
			t.Fatalf("unexpected scenario %d %s %s %s", s.Number, s.ID, s.Protocol, s.Family)
		}
		t.Run(s.ID, func(t *testing.T) {
			// Use a virtual clock for the delayed banner and read deadlines.
			synctest.Test(t, func(t *testing.T) {
				m, lab := serve(t, s.ID)
				observed := observe(t, s.ID, m, lab)
				for _, f := range s.Facts {
					got, ok := observed[f.Question]
					if !ok || got != f.Answer {
						t.Errorf("%s: observed %q, listed %q", f.Question, got, f.Answer)
					}
					delete(observed, f.Question)
				}
				for q := range observed {
					t.Errorf("missing fact %s", q)
				}
			})
		})
	}
}

func upgrade(t *testing.T, m *play.Memory) *client {
	t.Helper()
	c := dial(t, m)
	c.command(t, "", 220)
	c.hello(t, "sender.test", true)
	c.command(t, "STARTTLS", 220)
	return c
}

// A refusal must be the expected peer alert. A timeout or a local setup
// error would not establish a negative fact.
func expectAlert(t *testing.T, c *tls.Conn, alert string) {
	t.Helper()
	if err := c.Handshake(); err == nil || !strings.Contains(err.Error(), "remote error: tls: "+alert) {
		t.Fatalf("expected remote %q alert, got %v", alert, err)
	}
}

func observe(t *testing.T, id string, m *play.Memory, lab *play.Lab) map[play.Question]play.Answer {
	t.Helper()
	switch id {
	case "mail-plain", "mail-454":
		for range 2 {
			c := dial(t, m)
			c.command(t, "", 220)
			c.hello(t, "sender.test", id == "mail-454")
			if id == "mail-454" {
				c.command(t, "STARTTLS", 454)
			} else {
				c.command(t, "STARTTLS", 502)
			}
			c.command(t, "NOOP", 250)
			c.command(t, "MAIL FROM:<>", 550)
			c.command(t, "QUIT", 221)
		}
		return map[play.Question]play.Answer{play.QStartTLS: play.No}
	case "mail-handshake-fails":
		for _, v := range []uint16{tls.VersionTLS12, tls.VersionTLS13} {
			c := upgrade(t, m)
			expectAlert(t, tls.Client(c.raw, &tls.Config{
				ServerName: play.Host, RootCAs: lab.Pool(), MinVersion: v, MaxVersion: v,
			}), "internal error")
			c.closed(t)
		}
		return map[play.Question]play.Answer{play.QStartTLS: play.No}
	case "mail-421":
		c := dial(t, m)
		c.command(t, "", 421)
		c.closed(t)
	}

	name := play.Host
	if id == "mail-other-name" {
		c := upgrade(t, m)
		err := tls.Client(c.raw, &tls.Config{ServerName: name, RootCAs: lab.Pool()}).Handshake()
		var mismatch x509.HostnameError
		if !errors.As(err, &mismatch) {
			t.Fatalf("expected name mismatch, got %v", err)
		}
		name = "mx.other.test"
	}

	// Each offer starts from a separate greeting and includes an EHLO
	// inside TLS so that even a client-side handshake alone is insufficient.
	handshake := func(min, max uint16, groups ...tls.CurveID) tls.ConnectionState {
		t.Helper()
		c := upgrade(t, m)
		secure := tls.Client(c.raw, &tls.Config{
			ServerName: name, RootCAs: lab.Pool(),
			MinVersion: min, MaxVersion: max, CurvePreferences: groups,
		})
		if err := secure.Handshake(); err != nil {
			t.Fatalf("%x-%x %v: %v", min, max, groups, err)
		}
		c.smtp = textproto.NewConn(secure)
		c.hello(t, "sender.test", id == "mail-offer-again")
		c.command(t, "MAIL FROM:<>", 550)
		c.command(t, "QUIT", 221)
		return secure.ConnectionState()
	}
	const v12, v13 = tls.VersionTLS12, tls.VersionTLS13
	ordinary := handshake(v12, v13, tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384)
	classic := handshake(v12, v12, tls.X25519)
	p256 := handshake(v12, v12, tls.CurveP256)
	if classic.CurveID != tls.X25519 || p256.CurveID != tls.CurveP256 || classic.Version != v12 {
		t.Fatal("expected X25519 and P-256 with TLS 1.2")
	}
	reject := func(version uint16, group tls.CurveID, alert string) {
		t.Helper()
		c := upgrade(t, m)
		expectAlert(t, tls.Client(c.raw, &tls.Config{
			ServerName: name, RootCAs: lab.Pool(), MinVersion: version, MaxVersion: version,
			CurvePreferences: []tls.CurveID{group},
		}), alert)
	}
	reject(tls.VersionTLS10, tls.CurveP256, "protocol version not supported")
	reject(tls.VersionTLS11, tls.CurveP256, "protocol version not supported")
	tls13 := id != "mail-tls12"
	supportsHybrid := tls13 && id != "mail-classical"
	switch {
	case !tls13:
		reject(v13, tls.X25519, "protocol version not supported")
		reject(v13, tls.X25519MLKEM768, "protocol version not supported")
	case !supportsHybrid:
		handshake(v13, v13, tls.X25519)
		for _, group := range []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024} {
			reject(v13, group, "handshake failure")
		}
	default:
		if got := handshake(v13, v13, tls.X25519MLKEM768); got.CurveID != tls.X25519MLKEM768 || got.Version != v13 {
			t.Fatal("expected hybrid-only handshake to complete on TLS 1.3")
		}
	}
	retry := asksForHybrid(t, upgrade(t, m))
	if retry != (supportsHybrid && id != "mail-no-retry") {
		t.Fatalf("unexpected hybrid retry = %v", retry)
	}
	if (ordinary.CurveID == tls.X25519MLKEM768) != supportsHybrid || (ordinary.Version == v13) != tls13 {
		t.Fatalf("ordinary sender got %v with version %x", ordinary.CurveID, ordinary.Version)
	}
	return map[play.Question]play.Answer{
		play.QStartTLS: play.Yes, play.QTLS10: play.No, play.QTLS11: play.No,
		play.QTLS12: play.Yes, play.QTLS13: answer(tls13),
		play.QX25519: play.Yes, play.QP256: play.Yes, play.QPQOnly: play.No,
		play.QX25519MLKEM: answer(supportsHybrid), play.QPQ: answer(supportsHybrid),
		play.QPQDefault: answer(ordinary.CurveID == tls.X25519MLKEM768),
		play.QPQRetry:   answer(retry),
		play.QCertName:  answer(ordinary.PeerCertificates[0].VerifyHostname(play.Host) == nil),
	}
}

func answer(yes bool) play.Answer {
	if yes {
		return play.Yes
	}
	return play.No
}
