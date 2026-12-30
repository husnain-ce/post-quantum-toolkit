// SPDX-License-Identifier: Apache-2.0 OR MIT

package play

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"sync"
	"time"
)

// Host is the name scanners are given. Certificates cover it by default.
const Host = "localhost"

// Lab holds what scenarios share: a certificate authority made at start and
// kept in memory only.
type Lab struct {
	caKey  *ecdsa.PrivateKey
	caCert *x509.Certificate

	mu   sync.Mutex
	keys map[string]crypto.Signer // one key per kind: RSA keys are slow to make
}

// NewLab makes a lab with a fresh authority.
func NewLab() (*Lab, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	t := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Playground test authority, not for real use"},
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(30 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
	if err != nil {
		return nil, err
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &Lab{caKey: key, caCert: ca, keys: map[string]crypto.Signer{}}, nil
}

// CAPEM is the authority's certificate, for scanners that take one.
func (l *Lab) CAPEM() []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: l.caCert.Raw})
}

// Pool trusts the lab's authority.
func (l *Lab) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(l.caCert)
	return p
}

// CertSpec describes a certificate. The zero value is a good one: P-256,
// for Host and the loopback addresses, valid now.
type CertSpec struct {
	Key                 string // p256 (default), p384, rsa1024, rsa2048, ed25519
	Names               []string
	NotBefore, NotAfter time.Time
	SelfSigned          bool
}

// Cert makes a certificate from the lab's authority.
func (l *Lab) Cert(s CertSpec) (tls.Certificate, error) {
	key, err := l.key(s.Key)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100))
	if err != nil {
		return tls.Certificate{}, err
	}
	t := &x509.Certificate{SerialNumber: serial, DNSNames: s.Names, NotBefore: s.NotBefore, NotAfter: s.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if len(s.Names) == 0 {
		t.DNSNames, t.IPAddresses = []string{Host}, []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	}
	t.Subject = pkix.Name{CommonName: t.DNSNames[0]}
	if t.NotBefore.IsZero() {
		t.NotBefore = time.Now().Add(-time.Hour)
	}
	if t.NotAfter.IsZero() {
		t.NotAfter = time.Now().Add(20 * 24 * time.Hour)
	}
	parent, signer := l.caCert, crypto.Signer(l.caKey)
	if s.SelfSigned {
		parent, signer = t, key
	}
	der, err := x509.CreateCertificate(rand.Reader, t, parent, key.Public(), signer)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func (l *Lab) key(kind string) (k crypto.Signer, err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if k := l.keys[kind]; k != nil {
		return k, nil
	}
	switch kind {
	case "", "p256":
		k, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "p384":
		k, err = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "rsa1024", "rsa2048":
		bits := 2048
		if kind == "rsa1024" {
			bits = 1024
		}
		k, err = rsa.GenerateKey(rand.Reader, bits)
	case "ed25519":
		_, k, err = ed25519.GenerateKey(rand.Reader)
	default:
		err = fmt.Errorf("unknown key kind %q", kind)
	}
	if err == nil {
		l.keys[kind] = k
	}
	return k, err
}

// Running is a set of scenarios that are listening.
type Running struct {
	Targets []Target
	dns     []*DNSLab
	stop    context.CancelFunc
	wg      sync.WaitGroup
}

// Target is where a scanner is pointed for one scenario. For DNS, Host is
// the name to ask about, Port serves UDP and TCP, and MailPort is the SMTP
// port of the mail host, or zero when the scenario has none.
type Target struct {
	Scenario Scenario `json:"scenario"`
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	MailPort int      `json:"mail_port,omitempty"`
}

// maxConns bounds the open connections of one scenario.
const maxConns = 256

// Start listens for every scenario on 127.0.0.1, at base plus its number
// (base 0: any free port), until ctx ends or Stop is called.
func Start(ctx context.Context, lab *Lab, list []Scenario, base int) (*Running, error) {
	return start(ctx, lab, list, base, net.Listen, net.ListenPacket)
}

// Tests supply in-memory streams and datagrams for the same startup path.
func start(ctx context.Context, lab *Lab, list []Scenario, base int,
	listen func(string, string) (net.Listener, error),
	packet func(string, string) (net.PacketConn, error)) (*Running, error) {
	ctx, cancel := context.WithCancel(ctx)
	r := &Running{stop: cancel}
	// Reserve all fixed ports before asking for any ephemeral mail ports.
	// The pending list costs one entry per companion and keeps target order.
	type companion struct {
		index int
		mail  Handler
	}
	var pending []companion
	for i, s := range list {
		h, err := s.New(lab)
		if err != nil {
			r.Stop()
			return nil, fmt.Errorf("%s: %w", s.ID, err)
		}
		port := 0
		if base > 0 {
			port = base + s.Number
		}
		if s.Protocol == DNS {
			d, ok := h.(*DNSHandler)
			if !ok {
				r.Stop()
				return nil, fmt.Errorf("%s: a DNS scenario needs a DNSHandler", s.ID)
			}
			if port != 0 && d.Mail != nil {
				pending = append(pending, companion{i, d.Mail})
				d = &DNSHandler{Reply: d.Reply}
			}
			l, err := startDNS(ctx, d, port, listen, packet)
			// A free TCP port can be taken for UDP by someone else.
			for tries := 1; err != nil && port == 0 && tries < 10; tries++ {
				l, err = startDNS(ctx, d, port, listen, packet)
			}
			if err != nil {
				r.Stop()
				return nil, fmt.Errorf("%s: %w", s.ID, err)
			}
			r.dns = append(r.dns, l)
			r.Targets = append(r.Targets, Target{s, DNSName, l.Port, l.MailPort})
			continue
		}
		ln, err := listen("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
		if err != nil {
			r.Stop()
			return nil, fmt.Errorf("%s: %w", s.ID, err)
		}
		r.Targets = append(r.Targets, Target{Scenario: s, Host: Host, Port: ln.Addr().(*net.TCPAddr).Port})
		r.wg.Go(func() { ServeListener(ctx, ln, h) })
	}
	for _, c := range pending {
		t := &r.Targets[c.index]
		port, err := startMail(ctx, &r.wg, c.mail, listen)
		if err != nil {
			r.Stop()
			return nil, fmt.Errorf("%s: %w", t.Scenario.ID, err)
		}
		t.MailPort = port
	}
	return r, nil
}

// Stop closes every listener and connection and waits for the handlers.
func (r *Running) Stop() {
	r.stop()
	for _, l := range r.dns {
		l.Stop()
	}
	r.wg.Wait()
}

// ServeListener serves h on ln until ctx ends. Tests pass an in-memory
// listener.
func ServeListener(ctx context.Context, ln net.Listener, h Handler) {
	var wg sync.WaitGroup
	defer wg.Wait()
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	slots := make(chan struct{}, maxConns)
	for {
		c, err := ln.Accept()
		if err != nil {
			if stopped(ctx, err) {
				return
			}
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			c.Close()
			continue
		}
		wg.Go(func() {
			defer func() { <-slots }()
			defer c.Close()
			cut := context.AfterFunc(ctx, func() { c.Close() })
			defer cut()
			c.SetDeadline(time.Now().Add(60 * time.Second))
			h.Serve(c)
		})
	}
}

// stopped reports whether a listener is finished. Anything else, such as
// running out of file descriptors, passes. Giving up on it would leave an
// open port that never answers, and a scanner would be blamed for that.
func stopped(ctx context.Context, err error) bool {
	if ctx.Err() != nil || errors.Is(err, net.ErrClosed) || errors.Is(err, io.EOF) {
		return true
	}
	select {
	case <-ctx.Done():
		return true
	case <-time.After(20 * time.Millisecond):
		return false
	}
}
