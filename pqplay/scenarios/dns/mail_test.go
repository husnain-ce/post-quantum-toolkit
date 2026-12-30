// SPDX-License-Identifier: Apache-2.0 OR MIT

package dns_test

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"net/smtp"
	"strings"
	"testing"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios/dns"
)

func (c client) exchange() (uint16, string) {
	c.t.Helper()
	r := c.ask(shop, 15)
	if len(r.answer) != 1 || r.answer[0].typ != 15 || r.answer[0].host != shop {
		c.t.Fatal("expected a single MX", r)
	}
	b := bytes.NewBuffer(r.answer[0].data)
	pref := binary.BigEndian.Uint16(take(c.t, b, 2))
	host := readName(c.t, b)
	if b.Len() != 0 {
		c.t.Fatal("extra MX data")
	}
	return pref, host
}

func TestTLSA(t *testing.T) {
	for _, s := range dns.All() {
		if s.Number < 720 || s.Number >= 730 {
			continue
		}
		t.Run(s.ID, func(t *testing.T) {
			c := open(t, s)
			pref, host := c.exchange()
			if pref != 10 || host != "MX."+shop || c.mail == nil {
				t.Fatal("expected mixed case mail host with STARTTLS", host)
			}
			addr := c.ask(host, 1)
			if len(addr.answer) != 1 || !bytes.Equal(addr.answer[0].data, []byte{127, 0, 0, 1}) {
				t.Fatal(addr)
			}
			conn, err := c.mail()
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(5 * time.Second))
			m, err := smtp.NewClient(conn, host)
			if err != nil {
				t.Fatal(err)
			}
			if ok, _ := m.Extension("STARTTLS"); !ok {
				t.Fatal("STARTTLS missing")
			}
			if err := m.StartTLS(&tls.Config{ServerName: host, RootCAs: c.lab.Pool()}); err != nil {
				t.Fatal(err)
			}
			state, ok := m.TLSConnectionState()
			if !ok || len(state.VerifiedChains) == 0 {
				t.Fatal("expected verified leaf")
			}
			sum := sha256.Sum256(state.PeerCertificates[0].Raw)
			if err := m.Quit(); err != nil {
				t.Fatal(err)
			}
			target := "_25._tcp." + host
			r := c.ask(target, 52)
			got := map[play.Question]bool{play.QTLSA: len(r.answer) > 0}
			if len(r.answer) > 0 {
				a := r.answer[0]
				if len(r.answer) != 1 || !strings.EqualFold(a.host, target) || a.typ != 52 || len(a.data) != 35 || !bytes.Equal(a.data[:3], []byte{3, 0, 1}) {
					t.Fatal(a)
				}
				got[play.QTLSAMatch] = bytes.Equal(a.data[3:], sum[:])
			}
			c.check(s, got)
		})
	}
}

func TestMX(t *testing.T) {
	for _, s := range dns.All() {
		if s.Number < 750 || s.Number >= 760 {
			continue
		}
		t.Run(s.ID, func(t *testing.T) {
			c := open(t, s)
			pref, host := c.exchange()
			got := map[play.Question]bool{play.QNullMX: pref == 0 && host == ""}
			if host != "" {
				if pref != 10 || !strings.EqualFold(host, "mx."+shop) {
					t.Fatal("wrong MX", pref, host)
				}
				v4, v6 := c.ask(host, 1), c.ask(host, 28)
				missing := s.ID == "dns-mx-missing"
				if (v4.code == 3) != missing || (v6.code == 3) != missing {
					t.Fatal("wrong name status", v4, v6)
				}
				if s.ID == "dns-mx-no-address" {
					if value, _, _ := c.txt(host); value != "mail host" {
						t.Fatal("expected existing host")
					}
				}
				check := func(r response, typ uint16, expected []byte, want bool) {
					t.Helper()
					if !want {
						if len(r.answer) != 0 {
							t.Fatal("unexpected address", r)
						}
						return
					}
					if len(r.answer) != 1 || !strings.EqualFold(r.answer[0].host, host) || r.answer[0].typ != typ || !bytes.Equal(r.answer[0].data, expected) {
						t.Fatal("wrong address", r)
					}
				}
				check(v4, 1, []byte{127, 0, 0, 1}, s.ID == "dns-mx-ipv4")
				check(v6, 28, []byte{15: 1}, s.ID == "dns-mx-ipv6")
				got[play.QMXNoAddress] = len(v4.answer)+len(v6.answer) == 0
			}
			c.check(s, got)
		})
	}
}
