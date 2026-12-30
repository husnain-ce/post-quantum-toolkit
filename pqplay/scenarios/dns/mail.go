// SPDX-License-Identifier: Apache-2.0 OR MIT

package dns

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"net"
	"strings"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

const (
	mx       = 15
	tlsa     = 52
	mailHost = "mx." + domain
)

func mailExchange(z *zone, address bool) {
	z.add(domain, mx, append([]byte{0, 10}, name("MX."+domain)...))
	if address {
		z.add(mailHost, a, []byte{127, 0, 0, 1})
	}
}

func withTLSA(mode string) setup {
	return func(z *zone, lab *play.Lab) (play.Handler, error) {
		mailExchange(z, true)
		spec := play.CertSpec{Names: []string{mailHost}}
		leaf, err := lab.Cert(spec)
		if err != nil {
			return nil, err
		}
		if mode != "absent" {
			association := leaf
			if mode == "stale" {
				association, err = lab.Cert(spec)
				if err != nil {
					return nil, err
				}
			}
			// DANE-EE, full certificate, SHA-256 (RFC 6698).
			sum := sha256.Sum256(association.Certificate[0])
			z.add("_25._tcp."+mailHost, tlsa, append([]byte{3, 0, 1}, sum[:]...))
		}
		return smtp(&tls.Config{Certificates: []tls.Certificate{leaf}}), nil
	}
}

// Only the SMTP conversation needed to see the certificate. No delivery.
func smtp(cfg *tls.Config) play.Handler {
	return play.HandlerFunc(func(c net.Conn) {
		io.WriteString(c, "220 "+mailHost+" ESMTP\r\n")
		r := bufio.NewReader(c)
		secure := false
		for range 12 {
			line, err := r.ReadSlice('\n')
			if err != nil {
				return
			}
			fields := strings.Fields(string(line))
			if len(fields) == 0 {
				return
			}
			switch strings.ToUpper(fields[0]) {
			case "EHLO":
				if secure {
					io.WriteString(c, "250 "+mailHost+"\r\n")
				} else {
					io.WriteString(c, "250-"+mailHost+"\r\n250 STARTTLS\r\n")
				}
			case "STARTTLS":
				if secure {
					return
				}
				io.WriteString(c, "220 Ready for TLS\r\n")
				conn := tls.Server(c, cfg)
				if conn.Handshake() != nil {
					return
				}
				c = conn
				r.Reset(c)
				secure = true
			case "QUIT":
				io.WriteString(c, "221 Bye\r\n")
				if conn, ok := c.(*tls.Conn); ok {
					// Let the peer send its close notification before closing TCP.
					conn.CloseWrite()
					conn.Read(make([]byte, 1))
				}
				return
			default:
				io.WriteString(c, "502 Command not supported\r\n")
			}
		}
	})
}

func mxRecord(kind string) setup {
	return func(z *zone, _ *play.Lab) (play.Handler, error) {
		if kind == "null" {
			z.add(domain, mx, []byte{0, 0, 0})
			return nil, nil
		}
		mailExchange(z, kind == "ipv4")
		switch kind {
		case "empty":
			z.add(mailHost, txt, text("mail host"))
		case "ipv6":
			z.add(mailHost, 28, net.IPv6loopback)
		}
		return nil, nil
	}
}
