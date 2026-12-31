// SPDX-License-Identifier: Apache-2.0 OR MIT

package network

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/cryptobyte"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

type client struct {
	t    *testing.T
	lab  *play.Lab
	m    *play.Memory
	stop func()
}

func start(t *testing.T, s play.Scenario) client {
	t.Helper()
	lab, err := play.NewLab()
	if err != nil {
		t.Fatal(err)
	}
	h, err := s.New(lab)
	if err != nil {
		t.Fatal(err)
	}
	m := play.NewMemory()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		play.ServeListener(ctx, m, h)
		close(done)
	}()
	stop := func() {
		cancel()
		<-done
	}
	t.Cleanup(stop)
	return client{t, lab, m, stop}
}

func (c client) dial() net.Conn {
	c.t.Helper()
	raw, err := c.m.Dial()
	if err != nil {
		c.t.Fatal(err)
	}
	raw.SetDeadline(time.Now().Add(10 * time.Second))
	return raw
}

type offer struct {
	min, max uint16
	groups   []tls.CurveID
}

func tls13(groups ...tls.CurveID) offer {
	return offer{tls.VersionTLS13, tls.VersionTLS13, groups}
}

var (
	browser    = offer{tls.VersionTLS12, tls.VersionTLS13, []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}}
	tls12      = offer{tls.VersionTLS12, tls.VersionTLS12, []tls.CurveID{tls.X25519}}
	xOnly      = tls13(tls.X25519)
	pOnly      = tls13(tls.CurveP256)
	hybridOnly = tls13(tls.X25519MLKEM768)
	// Go 1.27 also recognises MLKEM1024 (514 in crypto/tls/common.go).
	pqOnly = tls13(tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024, 514)
)

type reply string

const (
	x        reply = "X25519"
	p        reply = "P-256"
	h        reply = "X25519MLKEM768"
	closed   reply = "closed without a reply"
	refusal  reply = "handshake_failure"
	internal reply = "internal_error"
	retry    reply = "retry for X25519MLKEM768"
)

// Keep the actual alert bytes. An EOF, a TLS refusal and a gateway
// error are different observations, even though all fail the handshake.
type recording struct {
	net.Conn
	in bytes.Buffer
}

func (r *recording) Read(p []byte) (int, error) {
	n, err := r.Conn.Read(p)
	r.in.Write(p[:n])
	return n, err
}

func (c client) handshake(o offer, change func(net.Conn) net.Conn) reply {
	c.t.Helper()
	raw := c.dial()
	defer raw.Close()
	if change != nil {
		raw = change(raw)
	}
	r := &recording{Conn: raw}
	conn := tls.Client(r, &tls.Config{
		RootCAs: c.lab.Pool(), ServerName: play.Host,
		MinVersion: o.min, MaxVersion: o.max,
		CurvePreferences: o.groups,
	})
	if err := conn.Handshake(); err != nil {
		switch {
		case bytes.Equal(r.in.Bytes(), []byte{21, 3, 3, 0, 2, 2, 40}):
			return refusal
		case bytes.Equal(r.in.Bytes(), []byte{21, 3, 3, 0, 2, 2, 80}):
			return internal
		case r.in.Len() == 0 && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe)):
			return closed
		}
		c.t.Fatalf("%v: unexpected handshake error %v, received %x", o.groups, err, r.in.Bytes())
	}
	state := conn.ConnectionState()
	if !state.HandshakeComplete || len(state.VerifiedChains) == 0 || state.PeerCertificates[0].VerifyHostname(play.Host) != nil {
		c.t.Fatal("missing verified handshake for localhost")
	}
	if state.Version != o.max {
		c.t.Fatalf("TLS version %x, want %x", state.Version, o.max)
	}
	switch state.CurveID {
	case tls.X25519:
		return x
	case tls.CurveP256:
		return p
	case tls.X25519MLKEM768:
		return h
	}
	c.t.Fatalf("unexpected group %v", state.CurveID)
	return ""
}

func (c client) connect(groups offer) reply {
	c.t.Helper()
	return c.handshake(groups, nil)
}

// TLS 1.3, listing both groups but sending just the classical share.
// crypto/tls normally sends the hybrid share when the group is listed.
func listedHello(t *testing.T, size int) []byte {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var random [32]byte
	rand.Read(random[:])
	var b cryptobyte.Builder
	b.AddUint8(1)
	b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(tls.VersionTLS12)
		b.AddBytes(random[:])
		b.AddUint8(0)
		b.AddUint16(2)
		b.AddUint16(tls.TLS_AES_128_GCM_SHA256)
		b.AddBytes([]byte{1, 0})
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddBytes([]byte{0, 43, 0, 3, 2, 3, 4}) // supported_versions
			b.AddBytes([]byte{0, 13, 0, 4, 0, 2})    // signature_algorithms
			b.AddUint16(uint16(tls.ECDSAWithP256AndSHA256))
			b.AddBytes([]byte{0, 10, 0, 6, 0, 4}) // supported_groups
			b.AddUint16(uint16(tls.X25519MLKEM768))
			b.AddUint16(uint16(tls.X25519))
			b.AddBytes([]byte{0, 51, 0, 38, 0, 36}) // key_share
			b.AddUint16(uint16(tls.X25519))
			b.AddUint16(32)
			b.AddBytes(key.PublicKey().Bytes())
			if size > 0 {
				// RFC 7685 padding. The fields above occupy 114 bytes.
				b.AddUint16(21)
				b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
					b.AddBytes(make([]byte, size-114-4))
				})
			}
		})
	})
	msg := b.BytesOrPanic()
	if size > 0 && len(msg) != size {
		t.Fatalf("ClientHello length %d, want %d", len(msg), size)
	}
	return msg
}

func record(msg []byte) []byte {
	header := binary.BigEndian.AppendUint16([]byte{22, 3, 1}, uint16(len(msg)))
	return append(header, msg...)
}

func (c client) listed(size int) reply {
	c.t.Helper()
	raw := c.dial()
	defer raw.Close()
	if _, err := raw.Write(record(listedHello(c.t, size))); errors.Is(err, io.ErrClosedPipe) {
		return closed
	} else if err != nil {
		c.t.Fatal(err)
	}
	var header [5]byte
	if _, err := io.ReadFull(raw, header[:]); errors.Is(err, io.EOF) {
		return closed
	} else if err != nil {
		c.t.Fatal(err)
	}
	msg := make([]byte, binary.BigEndian.Uint16(header[3:]))
	if _, err := io.ReadFull(raw, msg); err != nil {
		c.t.Fatal(err)
	}
	if header[0] == 21 && bytes.Equal(msg, []byte{2, 80}) {
		return internal
	}
	var body, sid, extensions cryptobyte.String
	var random []byte
	s := cryptobyte.String(msg)
	if header[0] != 22 || len(msg) == 0 || msg[0] != 2 || !s.Skip(1) ||
		!s.ReadUint24LengthPrefixed(&body) || !body.Skip(2) || !body.ReadBytes(&random, 32) ||
		!body.ReadUint8LengthPrefixed(&sid) || !body.Skip(3) || !body.ReadUint16LengthPrefixed(&extensions) {
		c.t.Fatalf("expected ServerHello, got %x", msg)
	}
	// RFC 8446 section 4.1.3, also crypto/tls.helloRetryRequestRandom.
	isRetry := bytes.Equal(random, []byte{
		0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
		0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
	})
	for !extensions.Empty() {
		var kind, group uint16
		var data, key cryptobyte.String
		if !extensions.ReadUint16(&kind) || !extensions.ReadUint16LengthPrefixed(&data) {
			c.t.Fatal("incomplete server extension")
		}
		if kind != 51 || !data.ReadUint16(&group) {
			continue
		}
		if isRetry && tls.CurveID(group) == tls.X25519MLKEM768 && data.Empty() {
			return retry
		}
		if !isRetry && tls.CurveID(group) == tls.X25519 && data.ReadUint16LengthPrefixed(&key) && len(key) == 32 {
			return x
		}
	}
	c.t.Fatalf("unexpected key share in %x", msg)
	return ""
}
