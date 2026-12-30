// SPDX-License-Identifier: Apache-2.0 OR MIT

package dns_test

import (
	"bytes"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios/dns"
)

// Each TXT record is one value, even when it has several strings.
func (c client) txt(host string) (string, int, bool) {
	c.t.Helper()
	r := c.ask(host, 16)
	if len(r.answer) == 0 {
		return "", 0, false
	}
	alias := r.answer[0].typ == 5
	if alias {
		if !strings.EqualFold(r.answer[0].host, host) {
			c.t.Fatal("wrong alias owner")
		}
		b := bytes.NewBuffer(r.answer[0].data)
		host = readName(c.t, b)
		if b.Len() != 0 || host != "policy."+shop {
			c.t.Fatal("bad CNAME", host)
		}
		direct := c.ask(host, 16)
		if len(r.answer) != 2 || len(direct.answer) != 1 || !bytes.Equal(r.answer[1].data, direct.answer[0].data) {
			c.t.Fatal("CNAME target does not agree")
		}
		r.answer = r.answer[1:]
	}
	if len(r.answer) != 1 || r.answer[0].typ != 16 || !strings.EqualFold(r.answer[0].host, host) {
		c.t.Fatal("expected TXT at", host)
	}
	b := bytes.NewBuffer(r.answer[0].data)
	var text strings.Builder
	count := 0
	for b.Len() > 0 {
		n := int(take(c.t, b, 1)[0])
		text.Write(take(c.t, b, n))
		count++
	}
	return text.String(), count, alias
}

func TestPolicy(t *testing.T) {
	for _, s := range dns.All() {
		if s.Number < 730 || s.Number >= 740 {
			continue
		}
		t.Run(s.ID, func(t *testing.T) {
			c := open(t, s)
			sts, n, alias := c.txt("_MTA-STS." + shop)
			reports, m, _ := c.txt("_sMtP._TLS." + shop)
			if alias != (s.ID == "dns-policy-sts") {
				t.Fatal("expected alias only on the STS only case")
			}
			if n == 0 || m == 0 || (strings.HasPrefix(sts, "v=") && n < 2) || (strings.HasPrefix(reports, "v=") && m < 2) {
				t.Fatal("expected unrelated or split TXT records")
			}
			if sts != "site verification" && sts != "v=STSv1; id=20261230" {
				t.Fatal(sts)
			}
			if reports != "site verification" && reports != "v=TLSRPTv1; rua=mailto:reports@"+shop {
				t.Fatal(reports)
			}
			c.check(s, map[play.Question]bool{
				play.QMTASTS: strings.HasPrefix(sts, "v=STSv1;"),
				play.QTLSRPT: strings.HasPrefix(reports, "v=TLSRPTv1;"),
			})
		})
	}
}

func TestAbsentSelectorOnRepeat(t *testing.T) {
	for _, s := range dns.All() {
		if s.ID != "dns-dkim-absent" {
			continue
		}
		// The runner reuses the factory for every attempt.
		for attempt := 1; attempt <= 2; attempt++ {
			c := open(t, s)
			if value, _, _ := c.txt("mail._domainkey." + shop); value != "" {
				t.Fatalf("attempt %d: mail unexpectedly has a key", attempt)
			}
			if value, _, _ := c.txt("other._domainkey." + shop); value == "" {
				t.Fatalf("attempt %d: missing key at other", attempt)
			}
		}
		return
	}
	t.Fatal("missing dns-dkim-absent")
}

func TestDKIM(t *testing.T) {
	for _, s := range dns.All() {
		if s.Number < 740 || s.Number >= 750 {
			continue
		}
		t.Run(s.ID, func(t *testing.T) {
			c := open(t, s)
			host := "MaiL._domainkey." + shop
			q := question(host, 16, true)
			b := c.udp(q, false)
			if len(b) < 12 || (b[2]&2 != 0) != (s.ID == "dns-dkim-tcp") {
				t.Fatal("unexpected truncation", b)
			}
			if b[2]&2 != 0 && (!bytes.Equal(b[6:10], []byte{0, 0, 0, 0}) || len(b) != len(q)) {
				t.Fatal("expected only the question and OPT")
			}
			value, n, _ := c.txt(host)
			got := map[play.Question]bool{play.QDKIM: value != ""}
			if value == "" {
				if c.ask(host, 16).code != 3 {
					t.Fatal("expected missing selector")
				}
				value, n, _ = c.txt("other._domainkey." + shop)
			}
			data, ok := strings.CutPrefix(value, "v=DKIM1; k=rsa; p=")
			if !ok || n < 2 {
				t.Fatal("expected a split DKIM key")
			}
			der, err := base64.StdEncoding.DecodeString(data)
			if err != nil {
				t.Fatal(err)
			}
			pub, err := x509.ParsePKIXPublicKey(der)
			if err != nil {
				t.Fatal(err)
			}
			k, ok := pub.(*rsa.PublicKey)
			if !ok || (k.N.BitLen() != 1024 && k.N.BitLen() != 2048) {
				t.Fatal("unexpected RSA modulus")
			}
			if got[play.QDKIM] {
				got[play.QDKIMShort] = k.N.BitLen() < 2048
			}
			c.check(s, got)
		})
	}
}
