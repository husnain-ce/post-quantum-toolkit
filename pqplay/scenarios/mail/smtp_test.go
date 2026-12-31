// SPDX-License-Identifier: Apache-2.0 OR MIT

package mail

import (
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func serve(t *testing.T, id string) (*play.Memory, *play.Lab) {
	t.Helper()
	lab, err := play.NewLab()
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range All() {
		if s.ID != id {
			continue
		}
		h, err := s.New(lab)
		if err != nil {
			t.Fatal(err)
		}
		m := play.NewMemory()
		done := make(chan struct{})
		go func() {
			play.ServeListener(t.Context(), m, h)
			close(done)
		}()
		t.Cleanup(func() { <-done })
		return m, lab
	}
	t.Fatalf("missing scenario %s", id)
	return nil, nil
}

type client struct {
	raw  net.Conn
	smtp *textproto.Conn
}

func dial(t *testing.T, m *play.Memory) *client {
	t.Helper()
	c, err := m.Dial()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return &client{c, textproto.NewConn(c)}
}

func (c *client) command(t *testing.T, line string, want int) string {
	t.Helper()
	if line != "" {
		if err := c.smtp.PrintfLine("%s", line); err != nil {
			t.Fatal(err)
		}
	}
	_, msg, err := c.smtp.ReadResponse(want)
	if err != nil {
		t.Fatalf("%q expected %d, got %v", line, want, err)
	}
	return msg
}

func (c *client) closed(t *testing.T) {
	t.Helper()
	if line, err := c.smtp.ReadLine(); !errors.Is(err, io.EOF) {
		t.Fatalf("expected close, got %q, %v", line, err)
	}
}

func hasStartTLS(msg string) bool {
	_, extensions, _ := strings.Cut(msg, "\n")
	for line := range strings.SplitSeq(extensions, "\n") {
		if strings.EqualFold(line, "STARTTLS") {
			return true
		}
	}
	return false
}

func (c *client) hello(t *testing.T, name string, advertised bool) string {
	t.Helper()
	msg := c.command(t, "eHlO "+name, 250)
	if hasStartTLS(msg) != advertised {
		t.Fatalf("EHLO %s got %q, want STARTTLS advertised = %v", name, msg, advertised)
	}
	return msg
}

func (c *client) encrypt(t *testing.T, lab *play.Lab) {
	t.Helper()
	secure := tls.Client(c.raw, &tls.Config{ServerName: play.Host, RootCAs: lab.Pool()})
	if err := secure.Handshake(); err != nil {
		t.Fatal(err)
	}
	c.smtp = textproto.NewConn(secure)
}

func TestSMTPOrder(t *testing.T) {
	m, lab := serve(t, "mail-hybrid")
	c := dial(t, m)
	c.command(t, "", 220)
	c.command(t, "nOoP", 250)
	c.command(t, "STARTTLS", 503)
	c.command(t, "MAIL FROM:<>", 503)
	c.command(t, "EHLO", 501)
	if msg := c.command(t, "HELO sender.test", 250); strings.Contains(msg, "\n") || strings.Contains(msg, "STARTTLS") {
		t.Fatalf("HELO gave extensions: %q", msg)
	}
	c.command(t, "STARTTLS", 503)
	c.command(t, "MAIL FROM:<>", 550)
	c.hello(t, "sender.test", true)
	c.command(t, "HELO sender.test", 250)
	c.command(t, "STARTTLS", 503)
	c.hello(t, "sender.test", true)
	c.command(t, "STARTTLS extra", 501)
	c.command(t, "RSET", 250)
	c.command(t, "sTaRtTlS", 220)
	c.encrypt(t, lab)
	// The old EHLO must have been forgotten. There is no second banner.
	c.command(t, "MAIL FROM:<>", 503)
	if msg := c.hello(t, "sender.test", false); !strings.HasSuffix(msg, "\nHELP") {
		t.Fatalf("missing capabilities after TLS: %q", msg)
	}
	c.command(t, "STARTTLS", 503)
	c.command(t, "MAIL FROM:<sender@sender.test>", 550)
	c.command(t, "RCPT TO:<user@receiver.test>", 503)
	c.command(t, "DATA", 503)
	c.command(t, "RSET", 250)
	c.command(t, "NOOP", 250)
	c.command(t, "QUIT", 221)
	c.closed(t)
}

func TestDiscardInputBeforeUpgrade(t *testing.T) {
	m, lab := serve(t, "mail-hybrid")
	for _, early := range []string{"QUIT\r\n", strings.Repeat("NOOP\r\n", 2000), string(listedOnly(t))} {
		c := dial(t, m)
		c.command(t, "", 220)
		c.hello(t, "sender.test", true)
		// Even a complete ClientHello sent before 220 must be forgotten.
		if _, err := io.WriteString(c.raw, "STARTTLS\r\n"+early); err != nil {
			t.Fatal(err)
		}
		c.command(t, "", 220)
		c.encrypt(t, lab)
		c.hello(t, "sender.test", false)
		c.command(t, "QUIT", 221)
	}
}

func TestGreetingAndExtensions(t *testing.T) {
	for _, id := range []string{"mail-multiline", "mail-lowercase", "mail-offer-again", "mail-ehlo-name"} {
		t.Run(id, func(t *testing.T) {
			m, lab := serve(t, id)
			c := dial(t, m)
			banner := c.command(t, "", 220)
			if strings.Contains(banner, "\n") != (id == "mail-multiline") {
				t.Fatalf("unexpected greeting %q", banner)
			}
			c.hello(t, "sender.test", true)
			for _, literal := range []string{"[192.0.2.1]", "[IPv6:2001:db8::1]"} {
				c.hello(t, literal, id != "mail-ehlo-name")
				if id == "mail-ehlo-name" {
					c.command(t, "STARTTLS", 502)
				}
			}
			msg := c.hello(t, "sender.test", true)
			if strings.Contains(msg, "\nstarttls") != (id == "mail-lowercase") {
				t.Fatalf("unexpected case in %q", msg)
			}
			c.command(t, "STARTTLS", 220)
			c.encrypt(t, lab)
			c.hello(t, "sender.test", id == "mail-offer-again")
			c.command(t, "STARTTLS", 503)
			c.command(t, "NOOP", 250)
			c.command(t, "QUIT", 221)
		})
	}
}

func TestTemporaryGreetingIsPerRun(t *testing.T) {
	for range 2 {
		m, _ := serve(t, "mail-421")
		c := dial(t, m)
		c.command(t, "", 421)
		c.closed(t)
		for range 2 {
			c = dial(t, m)
			c.command(t, "", 220)
			c.hello(t, "sender.test", true)
			c.command(t, "QUIT", 221)
		}
	}
}

func TestSlowGreeting(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m, _ := serve(t, "mail-slow")
		early := dial(t, m)
		if err := early.smtp.PrintfLine("EHLO sender.test"); err != nil {
			t.Fatal(err)
		}
		early.closed(t)
		start := time.Now()
		c := dial(t, m)
		c.command(t, "", 220)
		if elapsed := time.Since(start); elapsed != 3*time.Second {
			t.Fatalf("greeting took %v", elapsed)
		}
		c.hello(t, "sender.test", true)
		c.command(t, "QUIT", 221)
	})
}

func TestDiscardInputBeforeRefusal(t *testing.T) {
	m, _ := serve(t, "mail-454")
	c := dial(t, m)
	c.command(t, "", 220)
	c.hello(t, "sender.test", true)
	if _, err := io.WriteString(c.raw, "STARTTLS\r\nQUIT\r\n"); err != nil {
		t.Fatal(err)
	}
	c.command(t, "", 454)
	c.command(t, "NOOP", 250)
	c.command(t, "QUIT", 221)
}

func TestCommandsAndLineLimits(t *testing.T) {
	m, _ := serve(t, "mail-plain")
	c := dial(t, m)
	c.command(t, "", 220)
	c.command(t, "EHLO one.test two.test", 501)
	c.command(t, "MAIL FROM:<>", 503)
	if msg := c.hello(t, "sender.test", false); !strings.HasSuffix(msg, "\nHELP") {
		t.Fatalf("missing HELP in %q", msg)
	}
	c.command(t, "HELP", 214)
	c.command(t, "VRFY user", 550)
	c.command(t, "UNKNOWN", 500)
	c.command(t, "QUIT extra", 501)
	c.command(t, "RSET extra", 501)
	c.command(t, "MAIL", 501)
	c.command(t, "MAIL FROM:<>", 550)
	c.command(t, "NOOP "+strings.Repeat("a", 505), 250) // exactly 512 bytes with CRLF
	c.command(t, "NOOP "+strings.Repeat("a", 506), 500)
	c.closed(t)
	for _, line := range []string{"NOOP\n", "NOOP\rQUIT\r\n"} {
		c = dial(t, m)
		c.command(t, "", 220)
		if _, err := io.WriteString(c.raw, line); err != nil {
			t.Fatal(err)
		}
		c.command(t, "", 500)
		c.closed(t)
	}
}
