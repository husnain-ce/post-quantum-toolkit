// SPDX-License-Identifier: Apache-2.0 OR MIT

package play

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

type memoryTCP struct {
	*Memory
	port int
}

func (m memoryTCP) Addr() net.Addr { return &net.TCPAddr{Port: m.port} }

// Each write in this test fits in one packet.
type memoryUDP struct{ net.Conn }

func (m memoryUDP) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := m.Read(b)
	return n, m.RemoteAddr(), err
}
func (m memoryUDP) WriteTo(b []byte, addr net.Addr) (int, error) {
	if addr != m.RemoteAddr() {
		return 0, errors.New("wrong destination")
	}
	return m.Write(b)
}

func TestDNSLab(t *testing.T) {
	tcp, mail := NewMemory(), NewMemory()
	server, client := net.Pipe()
	defer client.Close()
	client.SetDeadline(time.Now().Add(5 * time.Second))
	calls := 0
	listen := func(network, addr string) (net.Listener, error) {
		calls++
		if network != "tcp4" || addr != "127.0.0.1:0" {
			t.Fatal(network, addr)
		}
		if calls == 1 {
			return memoryTCP{tcp, 11001}, nil
		}
		return memoryTCP{mail, 11002}, nil
	}
	packet := func(network, addr string) (net.PacketConn, error) {
		if network != "udp4" || addr != "127.0.0.1:11001" {
			t.Fatal(network, addr)
		}
		return memoryUDP{server}, nil
	}
	h := &DNSHandler{
		Reply: func(q []byte, stream bool) []byte {
			if stream {
				return append(q, 'T')
			}
			return append(q, 'U')
		},
		Mail: HandlerFunc(func(c net.Conn) { io.WriteString(c, "220") }),
	}
	l, err := startDNS(t.Context(), h, 0, listen, packet)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Stop()
	if l.Port != 11001 || l.MailPort != 11002 {
		t.Fatal(l.Port, l.MailPort)
	}
	check := func(c net.Conn, q, want string) {
		t.Helper()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if q != "" {
			if _, err := io.WriteString(c, q); err != nil {
				t.Fatal(err)
			}
		}
		b := make([]byte, len(want))
		if _, err := io.ReadFull(c, b); err != nil || string(b) != want {
			t.Fatalf("got %q, %v", b, err)
		}
	}
	check(client, "q", "qU")
	c, err := tcp.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	check(c, "\x00\x01a\x00\x01b", "\x00\x02aT\x00\x02bT")
	m, err := mail.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	check(m, "", "220")
	l.Stop()
	for _, ln := range []*Memory{tcp, mail} {
		if _, err := ln.Dial(); !errors.Is(err, net.ErrClosed) {
			t.Error("listener still open")
		}
	}
	if _, err := client.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
		t.Error("packet listener still open", err)
	}
}

func TestDNSLabStartupFailure(t *testing.T) {
	for _, failed := range []string{"tcp", "udp", "mail"} {
		t.Run(failed, func(t *testing.T) {
			fail := errors.New(failed)
			tcp := NewMemory()
			server, client := net.Pipe()
			defer server.Close()
			defer client.Close()
			listen := func(_, addr string) (net.Listener, error) {
				if failed == "tcp" || addr == "127.0.0.1:0" {
					return nil, fail
				}
				return memoryTCP{tcp, 11001}, nil
			}
			packet := func(_, _ string) (net.PacketConn, error) {
				if failed == "udp" {
					return nil, fail
				}
				return memoryUDP{server}, nil
			}
			_, err := startDNS(t.Context(), &DNSHandler{Mail: HandlerFunc(func(net.Conn) {})}, 11001, listen, packet)
			if !errors.Is(err, fail) {
				t.Fatal(err)
			}
			if failed != "tcp" {
				select {
				case <-tcp.done:
				default:
					t.Error("TCP listener left open")
				}
			}
		})
	}
}

func TestDNSLabWithoutMail(t *testing.T) {
	tcp := NewMemory()
	server, client := net.Pipe()
	defer client.Close()
	listen := func(network, addr string) (net.Listener, error) {
		if network != "tcp4" || addr != "127.0.0.1:10700" {
			t.Fatal(network, addr)
		}
		return memoryTCP{tcp, 10700}, nil
	}
	packet := func(network, addr string) (net.PacketConn, error) {
		if network != "udp4" || addr != "127.0.0.1:10700" {
			t.Fatal(network, addr)
		}
		return memoryUDP{server}, nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	h := &DNSHandler{Reply: func([]byte, bool) []byte { return nil }}
	l, err := startDNS(ctx, h, 10700, listen, packet)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Stop()
	if l.Port != 10700 || l.MailPort != 0 {
		t.Fatal("unexpected ports", l.Port, l.MailPort)
	}
	conn, err := tcp.Dial()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	cancel()
	for _, c := range []net.Conn{conn, client} {
		c.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := c.Read(make([]byte, 1)); !errors.Is(err, io.EOF) {
			t.Fatal("listener left open", err)
		}
	}
}
