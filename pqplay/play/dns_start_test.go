// SPDX-License-Identifier: Apache-2.0 OR MIT

package play

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// A base in the ephemeral range puts the next fixed address among the
// kernel's choices for the companion mail host. Simulate first free.
func TestMailPortCannotTakeLaterScenario(t *testing.T) {
	dns := Scenario{ID: "dns-mail", Protocol: DNS, Number: 720, New: func(*Lab) (Handler, error) {
		return &DNSHandler{Mail: HandlerFunc(func(c net.Conn) { io.WriteString(c, "220") })}, nil
	}}
	other := Scenario{ID: "dns-other", Protocol: DNS, Number: 721, New: func(*Lab) (Handler, error) {
		return &DNSHandler{}, nil
	}}
	for _, list := range [][]Scenario{{dns, other}, {other, dns}} {
		used := map[int]*Memory{}
		listen := func(_, addr string) (net.Listener, error) {
			tcp, err := netip.ParseAddrPort(addr)
			if err != nil {
				t.Fatal(err)
			}
			port := int(tcp.Port())
			if port == 0 {
				for port = 50721; used[port] != nil; port++ {
				}
			}
			if used[port] != nil {
				return nil, errors.New("address in use")
			}
			used[port] = NewMemory()
			return memoryTCP{used[port], port}, nil
		}
		packet := func(_, _ string) (net.PacketConn, error) {
			server, client := net.Pipe()
			t.Cleanup(func() { client.Close() })
			return memoryUDP{server}, nil
		}
		r, err := start(t.Context(), nil, list, 50000, listen, packet)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(r.Stop)
		for i, target := range r.Targets {
			wantMail := 0
			if list[i].ID == dns.ID {
				wantMail = 50722
			}
			if target.Scenario.ID != list[i].ID || target.Port != 50000+list[i].Number ||
				target.MailPort != wantMail {
				t.Fatalf("unexpected target %+v", target)
			}
		}
		c, err := used[50722].Dial()
		if err != nil {
			t.Fatal(err)
		}
		c.SetDeadline(time.Now().Add(5 * time.Second))
		b, err := io.ReadAll(c)
		c.Close()
		if err != nil || string(b) != "220" {
			t.Fatalf("mail greeting %q, %v", b, err)
		}
		r.Stop()
		for port, listener := range used {
			select {
			case <-listener.done:
			default:
				t.Errorf("port %d still open", port)
			}
		}
	}
}

func startMemoryDNS(t *testing.T, s Scenario) (*Running, *Memory, *Memory, net.Conn) {
	t.Helper()
	tcp, mail := NewMemory(), NewMemory()
	server, client := net.Pipe()
	t.Cleanup(func() { client.Close() })
	count := 0
	listen := func(network, addr string) (net.Listener, error) {
		if network != "tcp4" || addr != "127.0.0.1:0" {
			t.Fatal(network, addr)
		}
		count++
		if count == 1 {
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
	r, err := start(t.Context(), nil, []Scenario{s}, 0, listen, packet)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Stop)
	return r, tcp, mail, client
}

// Start serves a DNS scenario over UDP and TCP on one port, with its mail host.
func TestStartServesDNS(t *testing.T) {
	echo := func(q []byte, tcp bool) []byte {
		if tcp {
			return append([]byte("tcp:"), q...)
		}
		return append([]byte("udp:"), q...)
	}
	greet := HandlerFunc(func(c net.Conn) { io.WriteString(c, "220 hello\r\n") })
	s := Scenario{ID: "dns-x", Protocol: DNS, New: func(*Lab) (Handler, error) { return &DNSHandler{Reply: echo, Mail: greet}, nil }}
	r, tcp, mail, udp := startMemoryDNS(t, s)
	target := r.Targets[0]
	if target.Host != DNSName || target.Port != 11001 || target.MailPort != 11002 {
		t.Fatalf("%+v", target)
	}
	dial := func(m *Memory) net.Conn {
		c, err := m.Dial()
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	read := func(c net.Conn, send []byte, n int) string {
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		if len(send) > 0 {
			if _, err := c.Write(send); err != nil {
				t.Fatal(err)
			}
		}
		got := make([]byte, n)
		if _, err := io.ReadFull(c, got); err != nil {
			t.Fatal(err)
		}
		return string(got)
	}
	if got := read(udp, []byte("q"), 5); got != "udp:q" {
		t.Errorf("udp: %q", got)
	}
	if got := read(dial(tcp), append(binary.BigEndian.AppendUint16(nil, 1), 'q'), 7); got != "\x00\x05tcp:q" {
		t.Errorf("tcp: %q", got)
	}
	if got := read(dial(mail), nil, 3); got != "220" {
		t.Errorf("mail: %q", got)
	}
	r.Stop()
	if c, err := mail.Dial(); err == nil {
		c.Close()
		t.Error("the mail port is still open")
	}
}

func TestStartRefusesOtherHandlers(t *testing.T) {
	s := Scenario{ID: "dns-x", Protocol: DNS, New: func(*Lab) (Handler, error) { return HandlerFunc(func(net.Conn) {}), nil }}
	if r, err := Start(t.Context(), nil, []Scenario{s}, 0); err == nil {
		r.Stop()
		t.Fatal("accepted a DNS scenario without a DNSHandler")
	}
}

// Stop returns only when the DNS handlers have finished.
func TestStopWaitsForDNS(t *testing.T) {
	started := make(chan struct{})
	var finished atomic.Bool
	slow := func([]byte, bool) []byte {
		close(started)
		time.Sleep(200 * time.Millisecond)
		finished.Store(true)
		return nil
	}
	s := Scenario{ID: "dns-x", Protocol: DNS, New: func(*Lab) (Handler, error) { return &DNSHandler{Reply: slow}, nil }}
	r, _, _, c := startMemoryDNS(t, s)
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte("q")); err != nil {
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("no query arrived")
	}
	r.Stop()
	if !finished.Load() {
		t.Error("Stop returned while a handler was running")
	}
}
