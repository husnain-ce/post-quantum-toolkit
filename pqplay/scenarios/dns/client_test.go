// SPDX-License-Identifier: Apache-2.0 OR MIT

package dns_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios/dns"
)

// This client uses only the public handler interface. Keep the wire
// parser, question names and record numbers independent of the server.
const shop = "shop.example.test"

type client struct {
	t    *testing.T
	udp  func([]byte, bool) []byte
	dial func() (net.Conn, error)
	mail func() (net.Conn, error)
	lab  *play.Lab
}

func serve(t *testing.T, h play.Handler) func() (net.Conn, error) {
	ctx, cancel := context.WithCancel(t.Context())
	ln := play.NewMemory()
	done := make(chan struct{})
	go func() { defer close(done); play.ServeListener(ctx, ln, h) }()
	t.Cleanup(func() { cancel(); <-done })
	return ln.Dial
}

func open(t *testing.T, s play.Scenario) client {
	t.Helper()
	lab, err := play.NewLab()
	if err != nil {
		t.Fatal(err)
	}
	handler, err := s.New(lab)
	if err != nil {
		t.Fatal(err)
	}
	h := handler.(*play.DNSHandler)
	c := client{t: t, udp: h.Reply, dial: serve(t, h), lab: lab}
	if h.Mail != nil {
		c.mail = serve(t, h.Mail)
	}
	return c
}

func question(host string, typ uint16, edns bool) []byte {
	var b bytes.Buffer
	b.Write([]byte{0xab, 0xcd, 1, 0x20, 0, 1, 0, 0, 0, 0, 0, 0})
	for label := range strings.SplitSeq(host, ".") {
		b.WriteByte(byte(len(label)))
		b.WriteString(label)
	}
	b.WriteByte(0)
	binary.Write(&b, binary.BigEndian, typ)
	b.Write([]byte{0, 1})
	if edns {
		b.Bytes()[11] = 1
		b.Write([]byte{0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0})
	}
	return b.Bytes()
}

func (c client) tcp(q []byte) []byte {
	c.t.Helper()
	conn, err := c.dial()
	if err != nil {
		c.t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := binary.Write(conn, binary.BigEndian, uint16(len(q))); err != nil {
		c.t.Fatal(err)
	}
	if _, err := conn.Write(q); err != nil {
		c.t.Fatal(err)
	}
	var n uint16
	if err := binary.Read(conn, binary.BigEndian, &n); err != nil {
		c.t.Fatal(err)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(conn, b); err != nil {
		c.t.Fatal(err)
	}
	return b
}

type rr struct {
	host string
	typ  uint16
	data []byte
}

type response struct {
	code              byte
	answer, authority []rr
}

func take(t *testing.T, b *bytes.Buffer, n int) []byte {
	t.Helper()
	if b.Len() < n {
		t.Fatal("short DNS message")
	}
	return b.Next(n)
}

func readName(t *testing.T, b *bytes.Buffer) string {
	t.Helper()
	var parts []string
	for {
		n := int(take(t, b, 1)[0])
		if n == 0 {
			return strings.Join(parts, ".")
		}
		if n > 63 {
			t.Fatal("expected uncompressed name")
		}
		parts = append(parts, string(take(t, b, n)))
	}
}

func decode(t *testing.T, q, msg []byte) response {
	t.Helper()
	b := bytes.NewBuffer(msg)
	var hdr [6]uint16
	if err := binary.Read(b, binary.BigEndian, &hdr); err != nil {
		t.Fatal(err)
	}
	flags := hdr[1]
	code := byte(flags & 15)
	if hdr[0] != 0xabcd || flags&0xfbf0 != 0x8100 || (flags&1024 != 0) != (code == 0 || code == 3) || hdr[2] != 1 || hdr[5] != uint16(q[11]) {
		t.Fatalf("bad reply header %x", hdr)
	}
	end := len(q) - int(q[11])*11
	if !bytes.Equal(take(t, b, end-12), q[12:end]) {
		t.Fatal("question changed")
	}
	read := func(n uint16) (out []rr) {
		for range n {
			host := readName(t, b)
			var h struct {
				Typ, Class uint16
				TTL        uint32
				Length     uint16
			}
			if err := binary.Read(b, binary.BigEndian, &h); err != nil || h.Class != 1 || h.TTL != 300 {
				t.Fatal("bad RR", h, err)
			}
			out = append(out, rr{host, h.Typ, take(t, b, int(h.Length))})
		}
		return out
	}
	r := response{code, read(hdr[3]), read(hdr[4])}
	var opt []byte
	if hdr[5] == 1 {
		opt = []byte{0, 0, 41, 4, 208, 0, 0, q[end+7] & 128, 0, 0, 0}
	}
	if !bytes.Equal(b.Bytes(), opt) {
		t.Fatalf("bad additional section %x", b.Bytes())
	}
	return r
}

func (c client) ask(host string, typ uint16) response {
	c.t.Helper()
	q := question(host, typ, true)
	b := c.udp(q, false)
	if len(b) > 1232 || len(b) < 12 {
		c.t.Fatalf("bad UDP size %d", len(b))
	}
	if b[2]&2 != 0 {
		b = c.tcp(q)
	}
	r := decode(c.t, q, b)
	if r.code != 0 && r.code != 3 {
		c.t.Fatalf("unexpected DNS error %d", r.code)
	}
	if r.code == 3 && len(r.answer) > 0 {
		c.t.Fatal("unexpected answer for absent name")
	}
	if len(r.answer) == 0 && (len(r.authority) == 0 || r.authority[0].typ != 6) {
		c.t.Fatal("missing negative SOA")
	}
	return r
}

func (c client) check(s play.Scenario, got map[play.Question]bool) {
	c.t.Helper()
	if len(got) != len(s.Facts) {
		c.t.Fatalf("observed %v, stated %v", got, s.Facts)
	}
	for _, f := range s.Facts {
		b, ok := got[f.Question]
		want := play.No
		if b {
			want = play.Yes
		}
		if !ok || f.Answer != want {
			c.t.Errorf("observed %v, stated %+v", got, f)
		}
	}
}

func TestCAA(t *testing.T) {
	for _, s := range dns.All() {
		if !strings.HasPrefix(s.ID, "dns-caa-") {
			continue
		}
		t.Run(s.ID, func(t *testing.T) {
			c := open(t, s)
			has := func(host string) bool {
				r := c.ask(host, 257)
				if r.code != 0 {
					t.Fatal("CAA owner does not exist")
				}
				if len(r.answer) == 0 {
					return false
				}
				a := r.answer[0]
				if a.typ != 257 || !strings.EqualFold(a.host, host) || !bytes.Equal(a.data, append([]byte{0, 5}, "issueca.example.test"...)) {
					t.Fatal(a)
				}
				return true
			}
			child, parent := has("Shop.Example.TEST"), has("EXAMPLE.test")
			c.check(s, map[play.Question]bool{play.QCAA: child || parent, play.QCAAInherited: !child && parent})
		})
	}
}

func TestFailureTwins(t *testing.T) {
	pair := dns.All()[3:5]
	one, two := open(t, pair[0]), open(t, pair[1])
	for i, s := range pair {
		f := s.Facts[0]
		if len(s.Facts) != 1 || f.Question != play.QCAA || f.Answer != play.Unknown || !strings.Contains(f.Why, pair[1-i].ID) {
			t.Fatal(f)
		}
	}
	for _, host := range []string{shop, "example.test", "mx." + shop} {
		for _, typ := range []uint16{257, 1, 6, 255} {
			q := question(host, typ, true)
			want := one.udp(q, false)
			r := decode(t, q, want)
			if r.code != 2 || len(r.answer)+len(r.authority) != 0 || !bytes.Equal(want, two.udp(q, false)) || !bytes.Equal(want, one.tcp(q)) || !bytes.Equal(want, two.tcp(q)) {
				t.Fatal("twins must both return SERVFAIL")
			}
		}
	}
}

func TestAuthority(t *testing.T) {
	c := open(t, dns.All()[0])
	for _, tc := range []struct {
		host string
		typ  uint16
		code byte
		soa  string
	}{
		{shop, 6, 0, ""}, {shop, 28, 0, shop}, {shop, 43, 0, "example.test"},
		{"absent." + shop, 1, 3, shop}, {"otherexample.test", 1, 5, ""},
	} {
		q := question(tc.host, tc.typ, false)
		b := c.udp(q, false)
		if !bytes.Equal(b, c.tcp(q)) {
			t.Fatal("different TCP reply")
		}
		r := decode(t, q, b)
		if r.code != tc.code {
			t.Fatal(tc, r)
		}
		if tc.soa != "" && (len(r.authority) != 1 || r.authority[0].host != tc.soa || r.authority[0].typ != 6 || len(r.answer) != 0) {
			t.Fatal(tc, r)
		}
		if tc.typ == 6 && (len(r.answer) != 1 || r.answer[0].typ != 6 || r.answer[0].host != shop) {
			t.Fatal(tc, r)
		}
	}
	q := question(shop, 257, true)
	for i := range q {
		if c.udp(q[:i], false) != nil {
			t.Fatalf("accepted short query at %d", i)
		}
	}
}
