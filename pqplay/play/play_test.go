// SPDX-License-Identifier: Apache-2.0 OR MIT

package play

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"
)

func hybridServer(l *Lab) (Handler, error) {
	cert, err := l.Cert(CertSpec{})
	if err != nil {
		return nil, err
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	return HandlerFunc(func(c net.Conn) {
		s := tls.Server(c, cfg)
		if s.Handshake() == nil {
			io.Copy(io.Discard, s)
		}
	}), nil
}

func TestHandshakeThroughMemory(t *testing.T) {
	lab, err := NewLab()
	if err != nil {
		t.Fatal(err)
	}
	h, err := hybridServer(lab)
	if err != nil {
		t.Fatal(err)
	}
	m := NewMemory()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { ServeListener(ctx, m, h); close(done) }()
	raw, err := m.Dial()
	if err != nil {
		t.Fatal(err)
	}
	c := tls.Client(raw, &tls.Config{RootCAs: lab.Pool(), ServerName: Host})
	if err := c.Handshake(); err != nil {
		t.Fatal(err)
	}
	if g := c.ConnectionState().CurveID; g != tls.X25519MLKEM768 {
		t.Errorf("group %v", g)
	}
	cancel() // with a connection still open
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the server did not stop")
	}
}

// tired is a listener that fails once, as when file descriptors run out.
type tired struct {
	net.Listener
	failed bool
}

func (l *tired) Accept() (net.Conn, error) {
	if !l.failed {
		l.failed = true
		return nil, errors.New("too many open files")
	}
	return l.Listener.Accept()
}

func TestServerSurvivesAFailedAccept(t *testing.T) {
	m := NewMemory()
	h := HandlerFunc(func(c net.Conn) { c.Write([]byte("here")) })
	go ServeListener(t.Context(), &tired{Listener: m}, h)
	c, err := m.Dial()
	if err != nil {
		t.Fatal(err)
	}
	c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if b, err := io.ReadAll(c); err != nil || string(b) != "here" {
		t.Errorf("%q %v", b, err)
	}
}

func TestMemoryConn(t *testing.T) {
	m := NewMemory()
	go func() {
		c, _ := m.Accept()
		c.Write([]byte("sent before close"))
		c.Close()
	}()
	c, err := m.Dial()
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(c); err != nil || string(b) != "sent before close" {
		t.Errorf("%q %v", b, err)
	}
	go func() { m.Accept() }()
	c, _ = m.Dial()
	c.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	if _, err := c.Read(make([]byte, 1)); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Errorf("deadline: %v", err)
	}
	m.Close()
	if _, err := m.Dial(); !errors.Is(err, net.ErrClosed) {
		t.Errorf("closed listener: %v", err)
	}
}

func TestCheckFindsMistakes(t *testing.T) {
	good := Scenario{Number: 101, ID: "config-hybrid", Family: "config", Title: "t", Teaches: "t", Protocol: TLS, New: hybridServer,
		Facts: []Fact{{QPQ, Yes, "it chooses X25519MLKEM768"}}}
	if errs := Check([]Scenario{good}); len(errs) != 0 {
		t.Fatal(errs)
	}
	for name, change := range map[string]func(*Scenario){
		"range":          func(s *Scenario) { s.Number = 301 },
		"family":         func(s *Scenario) { s.Family = "other" },
		"id":             func(s *Scenario) { s.ID = "Config Hybrid" },
		"no facts":       func(s *Scenario) { s.Facts = nil },
		"wrong protocol": func(s *Scenario) { s.Facts = []Fact{{QSSHPQ, Yes, "why"}} },
		"no reason":      func(s *Scenario) { s.Facts = []Fact{{QPQ, Yes, ""}} },
		"twice":          func(s *Scenario) { s.Facts = append(s.Facts, s.Facts[0]) },
	} {
		s := good
		change(&s)
		if len(Check([]Scenario{s})) == 0 {
			t.Errorf("%s: not noticed", name)
		}
	}
	if len(Check([]Scenario{good, good})) == 0 {
		t.Error("a repeated scenario was not noticed")
	}
}
