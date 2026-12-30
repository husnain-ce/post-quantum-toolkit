// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package network holds TLS servers behind networks that lose, delay and
// limit connections. Each call to Scenario.New starts a separate sequence.
package network

import (
	"crypto/tls"
	"io"
	"net"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

type origin func(tls.Certificate) play.Handler

func server(cert tls.Certificate, groups ...tls.CurveID) play.Handler {
	cfg := &tls.Config{
		Certificates:           []tls.Certificate{cert},
		MinVersion:             tls.VersionTLS12,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       groups,
		SessionTicketsDisabled: true,
	}
	return play.HandlerFunc(func(c net.Conn) {
		s := tls.Server(c, cfg)
		if s.Handshake() == nil {
			io.Copy(io.Discard, s)
		}
	})
}

func hybrid(cert tls.Certificate) play.Handler {
	return server(cert, tls.X25519MLKEM768, tls.X25519, tls.CurveP256)
}

func classical(cert tls.Certificate) play.Handler {
	return server(cert, tls.X25519, tls.CurveP256)
}

func hybridWithShare(cert tls.Certificate) play.Handler {
	h, x := hybrid(cert), classical(cert)
	return onHello(func(hello []byte) play.Handler {
		if offersHybrid(hello) {
			return h
		}
		return x
	})
}

// The two machines present the same certificate.
func pool(useClassical func(uint64) bool) origin {
	return func(cert tls.Certificate) play.Handler {
		return route(useClassical, classical(cert))(hybrid(cert))
	}
}

func scenario(number int, id, title, teaches string, backend origin, wrap obstacle, facts []play.Fact) play.Scenario {
	return play.Scenario{
		Number: number, ID: id, Family: "net", Protocol: play.TLS,
		Title: title, Teaches: teaches, Facts: facts,
		New: func(l *play.Lab) (play.Handler, error) {
			cert, err := l.Cert(play.CertSpec{})
			if err != nil {
				return nil, err
			}
			h := backend(cert)
			if wrap != nil {
				h = wrap(h)
			}
			return h, nil
		},
	}
}

func twin(number int, id, other, title, teaches string, backend origin, wrap obstacle, facts func(string) []play.Fact) play.Scenario {
	s := scenario(number, id, title, teaches, backend, wrap, facts(other))
	s.Twin = other
	return s
}

// A full X25519MLKEM768 share alone takes 1,216 bytes. Even with no
// session ID, the fixed fields, cipher, groups, versions and key_share
// framing take a valid TLS 1.3 ClientHello over 1,280. A 1,400 byte limit
// would let a compact offer through. Count handshake bytes, not records.
const helloLimit = 1280

type conditions struct {
	quiet, packet, window, slow time.Duration
	maxHello                    int
	beforeBusy                  uint64
}

// All returns this family's scenarios.
func All() []play.Scenario {
	return scenarios(conditions{
		quiet: 500 * time.Millisecond, packet: 400 * time.Millisecond,
		window: time.Second, slow: 3 * time.Second,
		maxHello: helloLimit, beforeBusy: 0,
	})
}

func scenarios(d conditions) []play.Scenario {
	quiet := silence(d.quiet)
	drop, cut := over(d.maxHello, quiet), over(d.maxHello, closeNow)
	total := func(n uint64, refused play.Handler) obstacle {
		return route(func(i uint64) bool { return i > n }, refused)
	}
	return []play.Scenario{
		twin(300, "net-drop-hybrid", "net-drop-classical", "Large hellos lost in silence, hybrid server",
			"A box drops hellos over 1,280 bytes. A small hello can list X25519MLKEM768 and get X25519, but sending the full hybrid share makes the hello too large.",
			hybridWithShare, drop, sizeFacts),
		twin(301, "net-drop-classical", "net-drop-hybrid", "Large hellos lost in silence, classical server",
			"Silence after a large offer looks the same with either server behind the box. A timeout alone cannot settle support.",
			classical, drop, sizeFacts),
		twin(302, "net-cut-hybrid", "net-cut-classical", "Large hellos cut off, hybrid server",
			"A box closes the connection on hellos over 1,280 bytes. The close can hide a working hybrid server.",
			hybridWithShare, cut, sizeFacts),
		twin(303, "net-cut-classical", "net-cut-hybrid", "Large hellos cut off, classical server",
			"The connection closes before the server sees a large hello. The close reveals nothing about which groups the server accepts.",
			classical, cut, sizeFacts),
		scenario(304, "net-late-packet", "A delayed second packet",
			"A hello over 1,400 bytes takes an extra 400 milliseconds to arrive. A short timeout can make only the hybrid exchange look unavailable.",
			hybrid, delayOver(1400, d.packet), hybridFacts()),
		scenario(305, "net-window-close", "Four connections a second, then a close",
			"After four connections the rest close at once until the second ends. Spacing out the same offers reveals what the server accepts.",
			hybrid, limit(4, d.window, closeNow), hybridFacts()),
		scenario(306, "net-window-silent", "Four connections a second, then silence",
			"The network leaves excess connections unanswered for half a second. A run of timeouts can reflect the rate of testing.",
			hybrid, limit(4, d.window, quiet), hybridFacts()),
		scenario(307, "net-window-alert", "Four connections a second, then an alert",
			"An overloaded gateway sends the same error for any excess offer. Even a working classical offer can get that alert.",
			classical, limit(4, d.window, busy), classicalFacts()),
		scenario(308, "net-total", "Forty connections in all",
			"Only connections 1 to 40 reach TLS. Tests left until the end may say more about the allowance than about the server.",
			hybrid, total(40, closeNow), hybridFacts()),
		scenario(309, "net-opening-loss", "Connection one is lost",
			"A single attempt sees a closed connection. Repeating the same offer reveals a working hybrid service.",
			hybrid, route(func(i uint64) bool { return i == 1 }, closeNow), hybridFacts()),
		scenario(310, "net-third-loss", "Every third connection is lost",
			"Repeating tests in batches of three can hide the same answer every time. A different order separates loss from refusal.",
			classical, route(func(i uint64) bool { return i%3 == 0 }, closeNow), classicalFacts()),
		scenario(311, "net-slow", "Three seconds per handshake",
			"Every answer takes three seconds, even for a small hello. A short timeout can hide all the server's capabilities.",
			hybrid, delayOver(0, d.slow), hybridFacts()),
		scenario(312, "net-alternate", "Two machines taking turns",
			"A classical machine and a hybrid machine take turns. A browser's choice of group depends on which machine it reaches.",
			pool(func(i uint64) bool { return i%2 == 1 }), nil, supportFacts()),
		scenario(313, "net-runs", "Sixteen connections on each machine",
			"Sixteen classical connections precede sixteen hybrid ones, then the cycle repeats. A short run can miss half the pool.",
			pool(func(i uint64) bool { return (i-1)/16%2 == 0 }), nil, supportFacts()),
		scenario(314, "net-replaced", "A machine replaced after eight connections",
			"A hybrid machine takes over from a classical one and stays. Repeating an early test can reveal a change during the run.",
			pool(func(i uint64) bool { return i <= 8 }), nil, supportFacts()),
		twin(315, "net-busy-hybrid", "net-busy-classical", "Busy gateway, hybrid server",
			"The gateway always sends a fatal internal error. This alert cannot say which groups would work if the gateway recovered.",
			hybrid, total(d.beforeBusy, busy), busyFacts),
		twin(316, "net-busy-classical", "net-busy-hybrid", "Busy gateway, classical server",
			"Even a small classical hello gets the same error. No offer reaches the server behind the gateway.",
			classical, total(d.beforeBusy, busy), busyFacts),
	}
}
