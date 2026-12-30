// SPDX-License-Identifier: Apache-2.0 OR MIT

package play

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync"
)

const DNS Protocol = "dns"

// DNSName is the name that the DNS scenarios are about. Its parent zone is
// example.test and the same server answers for both.
const DNSName = "shop.example.test"

// DNSHandler answers one datagram with Reply(query, false). Serve accepts
// length-prefixed DNS over TCP. Mail, when present, speaks SMTP with STARTTLS.
type DNSHandler struct {
	Reply func(query []byte, tcp bool) []byte
	Mail  Handler
}

// Serve supports several questions on one connection.
func (h *DNSHandler) Serve(c net.Conn) {
	var size [2]byte
	for {
		if _, err := io.ReadFull(c, size[:]); err != nil {
			return
		}
		q := make([]byte, binary.BigEndian.Uint16(size[:]))
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		a := h.Reply(q, true)
		if len(a) == 0 || len(a) > 65535 {
			return
		}
		frame := binary.BigEndian.AppendUint16(nil, uint16(len(a)))
		if _, err := c.Write(append(frame, a...)); err != nil {
			return
		}
	}
}

// DNSLab serves DNS on Port (UDP and TCP). MailPort is zero unless the
// scenario has a companion SMTP server. Both addresses are on 127.0.0.1.
type DNSLab struct {
	Port, MailPort int
	stop           context.CancelFunc
	wg             sync.WaitGroup
}

// Stop closes all sockets and waits for the handlers.
func (l *DNSLab) Stop() {
	l.stop()
	l.wg.Wait()
}

// StartDNS serves a DNS scenario on port (zero chooses a free port).
// Use the same handler for both transports and its companion mail host.
func StartDNS(ctx context.Context, h *DNSHandler, port int) (*DNSLab, error) {
	return startDNS(ctx, h, port, net.Listen, net.ListenPacket)
}

func startDNS(ctx context.Context, h *DNSHandler, port int,
	listen func(string, string) (net.Listener, error),
	packet func(string, string) (net.PacketConn, error)) (*DNSLab, error) {
	address := func(p int) string { return net.JoinHostPort("127.0.0.1", strconv.Itoa(p)) }
	tcp, err := listen("tcp4", address(port))
	if err != nil {
		return nil, err
	}
	port = tcp.Addr().(*net.TCPAddr).Port
	udp, err := packet("udp4", address(port))
	if err != nil {
		tcp.Close()
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	lab := &DNSLab{Port: port, stop: cancel}
	lab.wg.Go(func() { ServeListener(ctx, tcp, h) })
	lab.wg.Go(func() {
		defer udp.Close()
		stop := context.AfterFunc(ctx, func() { udp.Close() })
		defer stop()
		buf := make([]byte, 65535)
		for {
			n, peer, err := udp.ReadFrom(buf)
			if err != nil {
				if stopped(ctx, err) {
					return
				}
				continue
			}
			if a := h.Reply(buf[:n], false); len(a) != 0 {
				udp.WriteTo(a, peer)
			}
		}
	})
	if h.Mail != nil {
		lab.MailPort, err = startMail(ctx, &lab.wg, h.Mail, listen)
		if err != nil {
			lab.Stop()
			return nil, err
		}
	}
	return lab, nil
}

func startMail(ctx context.Context, wg *sync.WaitGroup, h Handler, listen func(string, string) (net.Listener, error)) (int, error) {
	mail, err := listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	wg.Go(func() { ServeListener(ctx, mail, h) })
	return mail.Addr().(*net.TCPAddr).Port, nil
}
