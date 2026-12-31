// SPDX-License-Identifier: Apache-2.0 OR MIT

package tlswire

import (
	"crypto/tls"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"net"
	"strings"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

const (
	hybrid = tls.X25519MLKEM768
	draft  = tls.CurveID(0x6399) // withdrawn X25519Kyber768Draft00
)

type serveFunc func(net.Conn, *tls.Config)

type server struct {
	groups  []tls.CurveID
	serve   serveFunc
	certs   func(*play.Lab) ([]tls.Certificate, error)
	tls12   bool
	tickets bool
}

func (s server) start(lab *play.Lab) (play.Handler, error) {
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: s.groups, SessionTicketsDisabled: !s.tickets,
	}
	if s.tls12 {
		cfg.MinVersion = tls.VersionTLS12
	}
	if len(cfg.CurvePreferences) == 0 {
		cfg.CurvePreferences = []tls.CurveID{hybrid, tls.X25519}
	}
	if s.certs != nil {
		certs, err := s.certs(lab)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = certs
	} else {
		cert, err := lab.Cert(play.CertSpec{})
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	if s.serve == nil {
		s.serve = handshake
	}
	return play.HandlerFunc(func(c net.Conn) { s.serve(c, cfg) }), nil
}

func handshake(c net.Conn, cfg *tls.Config) {
	conn := tls.Server(c, cfg)
	if conn.Handshake() == nil {
		conn.CloseWrite()
	}
}

// Go treats CurvePreferences as a set. Limit it to the chosen group on
// this connection, so its own preference order cannot override the choice.
func choose(pick func(hello) tls.CurveID) serveFunc {
	return front(func(c net.Conn, cfg *tls.Config, h hello) bool {
		group := pick(h)
		if group == 0 {
			refuse(c)
			return false
		}
		cfg.CurvePreferences = []tls.CurveID{group}
		return true
	})
}

func shareOnly(h hello) tls.CurveID {
	if h.sent(hybrid) {
		return hybrid
	}
	return tls.X25519
}

// A request can be genuine evidence of a retry without being evidence of
// a working exchange. The only working route here goes to X25519.
func failedRetry(group tls.CurveID) serveFunc {
	return front(func(c net.Conn, cfg *tls.Config, h hello) bool {
		if h.tls13 && h.keyShare && h.suite != 0 && h.lists(group) && !h.sent(group) {
			if _, err := c.Write(retryMessage(h, group)); err == nil {
				if _, err := readHello(c, true); err == nil {
					refuse(c)
				}
			}
			return false
		}
		cfg.CurvePreferences = []tls.CurveID{tls.X25519}
		return true
	})
}

func rejectGREASE(c net.Conn, _ *tls.Config, h hello) bool {
	if h.grease {
		refuse(c)
		return false
	}
	return true
}

func byName(c net.Conn, cfg *tls.Config) {
	local := cfg.Clone()
	local.GetConfigForClient = func(info *tls.ClientHelloInfo) (*tls.Config, error) {
		if strings.EqualFold(info.ServerName, play.Host) {
			return cfg, nil
		}
		fallback := cfg.Clone()
		fallback.CurvePreferences = []tls.CurveID{tls.X25519}
		return fallback, nil
	}
	handshake(c, local)
}

func signatureChoices(lab *play.Lab) ([]tls.Certificate, error) {
	ec, err := lab.Cert(play.CertSpec{})
	if err != nil {
		return nil, err
	}
	rsa, err := lab.Cert(play.CertSpec{Key: "rsa2048"})
	if err != nil {
		return nil, err
	}
	// crypto/tls selects the compatible certificate from the client's
	// signature schemes and, in TLS 1.2, its cipher suites.
	return []tls.Certificate{ec, rsa}, nil
}

// Increase the encoded length without inventing intermediates or sending
// duplicate certificates. Both certificates belong to the same trust path.
func largeChain(lab *play.Lab) ([]tls.Certificate, error) {
	names := []string{play.Host}
	for i := range 2000 {
		names = append(names, fmt.Sprintf("host-%04d.example.invalid", i))
	}
	leaf, err := lab.Cert(play.CertSpec{Names: names})
	if err != nil {
		return nil, err
	}
	root, _ := pem.Decode(lab.CAPEM())
	if root == nil {
		return nil, fmt.Errorf("missing lab authority")
	}
	leaf.Certificate = append(leaf.Certificate, root.Bytes)
	return []tls.Certificate{leaf}, nil
}

func split(records bool) serveFunc {
	return func(c net.Conn, cfg *tls.Config) {
		handshake(&splitConn{Conn: c, records: records}, cfg)
	}
}

type splitConn struct {
	net.Conn
	records, done bool
}

// crypto/tls writes complete records, sometimes several in one Write.
// Change only the leading plaintext ServerHello, never protected records.
func (c *splitConn) Write(p []byte) (int, error) {
	if c.done || len(p) < 6 || p[0] != 22 || p[5] != 2 {
		return c.Conn.Write(p)
	}
	c.done = true
	end := 5 + int(binary.BigEndian.Uint16(p[3:5]))
	if end > len(p) || end <= 45 {
		return c.Conn.Write(p)
	}
	if !c.records {
		// Split inside the record header and the ServerHello random.
		// TCP can coalesce these writes again.
		sent := 0
		for _, part := range [][]byte{p[:2], p[2:19], p[19:]} {
			n, err := c.Conn.Write(part)
			sent += n
			if err != nil {
				return sent, err
			}
		}
		return sent, nil
	}
	out := make([]byte, 0, len(p)+10)
	for _, part := range [][]byte{p[5:7], p[7:45], p[45:end]} {
		out = append(out, p[:3]...)
		out = binary.BigEndian.AppendUint16(out, uint16(len(part)))
		out = append(out, part...)
	}
	if _, err := c.Conn.Write(append(out, p[end:]...)); err != nil {
		return 0, err
	}
	return len(p), nil
}
