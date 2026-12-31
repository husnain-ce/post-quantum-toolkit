// SPDX-License-Identifier: Apache-2.0 OR MIT

package verify

import (
	"bufio"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func mail(capabilities, reply string, handler play.HandlerFunc) play.HandlerFunc {
	return func(c net.Conn) {
		io.WriteString(c, "220-mail\r\n220 ready\r\n")
		r := bufio.NewReader(c)
		if line, _ := r.ReadString('\n'); line != "EHLO localhost\r\n" && line != "EHLO sender.example\r\n" {
			return
		}
		io.WriteString(c, capabilities)
		if line, _ := r.ReadString('\n'); line != "STARTTLS\r\n" {
			return
		}
		io.WriteString(c, reply)
		if handler != nil {
			handler(c)
		}
	}
}

func TestStartTLS(t *testing.T) {
	lab := labFor(t)
	const offer = "250-mail\r\n250-sTaRtTlS\r\n250 SIZE 3000\r\n"
	const ready = "220 Go ahead\r\n"
	cfg := config(t, lab, play.CertSpec{})
	o := observe(t, lab, play.SMTP, mail(offer, ready, server(cfg)))
	want(t, o, Yes, play.QStartTLS, play.QTLS13, play.QTLS12, play.QPQ, play.QPQDefault, play.QCertName)
	want(t, o, No, play.QCertWeakKey, play.QPQOnly)
	for _, tc := range []struct {
		name, ehlo, reply string
		want              Answer
	}{
		{"absent", "250-mail\r\n250 XSTARTTLS\r\n", "", No},
		{"refused", offer, "502 not implemented\r\n", No},
		{"repeated 454", offer, "454 try later\r\n", No},
		{"no handshake", offer, ready, NoAnswer},
		{"bad continuation", "250-mail\r\n550 STARTTLS\r\n", "", NoAnswer},
	} {
		t.Run(tc.name, func(t *testing.T) {
			o := observe(t, lab, play.SMTP, mail(tc.ehlo, tc.reply, nil))
			want(t, o, tc.want, play.QStartTLS)
			want(t, o, NoAnswer, play.QPQ, play.QCertName, play.QTLS13)
		})
	}
}

func TestQualifiedSender(t *testing.T) {
	lab := labFor(t)
	h := server(config(t, lab, play.CertSpec{}, tls.X25519MLKEM768))
	var bare, dotted atomic.Bool
	o := observe(t, lab, play.SMTP, func(c net.Conn) {
		io.WriteString(c, "220 ready\r\n")
		r := bufio.NewReader(c)
		switch line, _ := r.ReadString('\n'); line {
		case "EHLO localhost\r\n":
			bare.Store(true)
			io.WriteString(c, "250 localhost\r\n")
		case "EHLO sender.example\r\n":
			dotted.Store(true)
			io.WriteString(c, "250-mail\r\n250 STARTTLS\r\n")
			if line, _ := r.ReadString('\n'); line == "STARTTLS\r\n" {
				io.WriteString(c, "220 ready\r\n")
				h(c)
			}
		}
	})
	if !bare.Load() || !dotted.Load() {
		t.Fatal("expected both sender names")
	}
	want(t, o, Yes, play.QStartTLS, play.QPQ, play.QPQDefault)
}

func TestUpgradeFailure(t *testing.T) {
	lab := labFor(t)
	const offer = "250-mail\r\n250 STARTTLS\r\n"
	cfg := config(t, lab, play.CertSpec{})
	cfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return nil, errors.New("unavailable")
	}
	o := observe(t, lab, play.SMTP, mail(offer, "220 ready\r\n", server(cfg)))
	want(t, o, No, play.QStartTLS)
	want(t, o, NoAnswer, play.QPQ, play.QPQDefault, play.QTLS13)
	var attempts atomic.Int32
	o = observe(t, lab, play.SMTP, func(c net.Conn) {
		if attempts.Add(1) == 1 {
			mail(offer, "454 try later\r\n", nil)(c)
		}
	})
	want(t, o, NoAnswer, play.QStartTLS)
}

func TestSMTPReplyBounds(t *testing.T) {
	for _, s := range []string{"250 STARTTLS\n", strings.Repeat("250-x\r\n", 100) + "250 STARTTLS\r\n", "250 " + strings.Repeat("A", 5000) + "\r\n"} {
		if _, _, err := smtpReply(bufio.NewReader(strings.NewReader(s))); err == nil {
			t.Fatal("accepted incomplete or overlong reply")
		}
	}
}

func TestMailWithoutTLSStopsAfterRepeatedEHLO(t *testing.T) {
	lab := labFor(t)
	o := observe(t, lab, play.SMTP, mail("250-mail\r\n250 PIPELINING\r\n", "", nil))
	if o[play.QStartTLS].No != 4 || len(o[play.QTLS13].Trace) == 0 {
		t.Fatalf("unexpected replies %+v", o)
	}
}
