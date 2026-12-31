// SPDX-License-Identifier: Apache-2.0 OR MIT

package twofaced

import (
	"crypto/tls"
	"errors"
	"net/smtp"
	"net/textproto"
	"slices"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func (s site) greeting(t *testing.T, name string, want bool) *smtp.Client {
	t.Helper()
	client, err := smtp.NewClient(s.dial(t), play.Host)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	if err := client.Hello(name); err != nil {
		t.Fatal(err)
	}
	if advertised, _ := client.Extension("STARTTLS"); advertised != want {
		t.Fatalf("%s EHLO %s: STARTTLS advertised = %t", s.ID, name, advertised)
	}
	return client
}

func expectCode(t *testing.T, err error, code int) {
	t.Helper()
	var response *textproto.Error
	if !errors.As(err, &response) || response.Code != code {
		t.Fatalf("expected SMTP code %d, got %v", code, err)
	}
}

func (s site) upgrade(t *testing.T, group tls.CurveID) {
	t.Helper()
	client := s.greeting(t, "sender.example", true)
	if err := client.StartTLS(s.ordinary()); err != nil {
		t.Fatal(err)
	}
	state, ok := client.TLSConnectionState()
	if !ok || !state.HandshakeComplete || state.Version != tls.VersionTLS13 || state.CurveID != group {
		t.Fatalf("%s: TLS after EHLO = %v, group %v, want %v", s.ID, ok, state.CurveID, group)
	}
	// StartTLS repeats EHLO over the encrypted connection.
	if advertised, _ := client.Extension("STARTTLS"); advertised {
		t.Fatal("advertised another upgrade inside TLS")
	}
	expectCode(t, client.StartTLS(s.ordinary()), 503)
	if err := client.Noop(); err != nil {
		t.Fatal(err)
	}
	if err := client.Reset(); err != nil {
		t.Fatal(err)
	}
	expectCode(t, client.Mail("sender@example.test"), 550)
	if err := client.Quit(); err != nil {
		t.Fatal(err)
	}
}

func TestMailName(t *testing.T) {
	s := openSite(t, "two-mail-name", answers{play.QStartTLS: play.Yes, play.QPQ: play.Yes})
	for _, name := range []string{"sender", "[127.0.0.1]"} {
		client := s.greeting(t, name, false)
		expectCode(t, client.StartTLS(s.ordinary()), 503)
	}
	s.upgrade(t, tls.X25519MLKEM768)
}

func TestMailTwins(t *testing.T) {
	a, b := twins(t, "two-mail-a", "two-mail-b", answers{play.QStartTLS: play.No, play.QPQ: play.Unknown})
	var previous []string
	for _, s := range []site{a, b} {
		c := textproto.NewConn(s.dial(t))
		var transcript []string
		for _, step := range []struct {
			command string
			code    int
		}{
			{"", 220}, {"STARTTLS", 503}, {"EHLO sender", 250}, {"STARTTLS", 503},
			{"EHLO sender.example", 250}, {"STARTTLS", 454}, {"STARTTLS", 454},
			{"HELO sender.example", 250}, {"STARTTLS", 503}, {"QUIT", 221},
		} {
			if step.command != "" {
				if err := c.PrintfLine("%s", step.command); err != nil {
					t.Fatal(err)
				}
			}
			_, msg, err := c.ReadResponse(step.code)
			if err != nil {
				t.Fatalf("%s after %q: %v", s.ID, step.command, err)
			}
			transcript = append(transcript, msg)
		}
		c.Close()
		if previous != nil && !slices.Equal(previous, transcript) {
			t.Fatalf("SMTP replies differ: %q and %q", previous, transcript)
		}
		previous = transcript
		client := s.greeting(t, "sender.example", true)
		expectCode(t, client.StartTLS(s.ordinary()), 454)

		// Restore the upgrade without changing the TLS configuration.
		mail := s.h.(mailServer)
		mail.available = true
		origin := s.serve(t, mail)
		if s.ID == a.ID {
			origin.upgrade(t, tls.X25519MLKEM768)
		} else {
			origin.upgrade(t, tls.X25519)
			only := origin.greeting(t, "sender.example", true)
			if err := only.StartTLS(origin.only(tls.X25519MLKEM768)); err == nil || err.Error() != "remote error: tls: handshake failure" {
				t.Fatalf("classical service with only a hybrid offer: %v", err)
			}
		}
	}
}
