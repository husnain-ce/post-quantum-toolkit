// SPDX-License-Identifier: Apache-2.0 OR MIT

package mail

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"testing"

	"golang.org/x/crypto/cryptobyte"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// Go sends a hybrid share whenever the client enables this group. To test
// the other case, send a TLS hello with both groups but just one X25519
// share. Only the server's choice is at issue here. Separate clients finish
// the handshakes with each group.
func listedOnly(t *testing.T) []byte {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var random [32]byte
	rand.Read(random[:])
	var hello cryptobyte.Builder
	hello.AddUint8(1) // ClientHello
	hello.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint16(tls.VersionTLS12)
		b.AddBytes(random[:])
		b.AddUint8(0) // no session ID
		b.AddUint16(4)
		b.AddUint16(tls.TLS_AES_128_GCM_SHA256)
		b.AddUint16(tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
		b.AddBytes([]byte{1, 0}) // no compression
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(0) // server_name
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddUint16(uint16(3 + len(play.Host)))
				b.AddUint8(0)
				b.AddUint16(uint16(len(play.Host)))
				b.AddBytes([]byte(play.Host))
			})
			b.AddUint16(43) // supported_versions
			b.AddUint16(5)
			b.AddUint8(4)
			b.AddUint16(tls.VersionTLS13)
			b.AddUint16(tls.VersionTLS12)
			b.AddUint16(13) // signature_algorithms
			b.AddUint16(4)
			b.AddUint16(2)
			b.AddUint16(uint16(tls.ECDSAWithP256AndSHA256))
			b.AddUint16(10) // supported_groups
			b.AddUint16(8)
			b.AddUint16(6)
			b.AddUint16(uint16(tls.X25519MLKEM768))
			b.AddUint16(uint16(tls.X25519))
			b.AddUint16(uint16(tls.CurveP256))
			b.AddUint16(51) // key_share
			b.AddUint16(38)
			b.AddUint16(36)
			b.AddUint16(uint16(tls.X25519))
			b.AddUint16(32)
			b.AddBytes(key.PublicKey().Bytes())
		})
	})
	var record cryptobyte.Builder
	record.AddUint8(22)
	record.AddUint16(tls.VersionTLS12)
	record.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(hello.BytesOrPanic()) })
	return record.BytesOrPanic()
}

func asksForHybrid(t *testing.T, c *client) bool {
	t.Helper()
	defer c.raw.Close()
	if _, err := c.raw.Write(listedOnly(t)); err != nil {
		t.Fatal(err)
	}

	var header [5]byte
	if _, err := io.ReadFull(c.raw, header[:]); err != nil || header[0] != 22 {
		t.Fatalf("expected TLS handshake record, got %x, %v", header, err)
	}
	body := make(cryptobyte.String, binary.BigEndian.Uint16(header[3:]))
	if _, err := io.ReadFull(c.raw, body); err != nil {
		t.Fatal(err)
	}
	var msg, session, extensions cryptobyte.String
	var random [32]byte
	var suite uint16
	if body.Empty() || body[0] != 2 || !body.Skip(1) || !body.ReadUint24LengthPrefixed(&msg) ||
		!msg.Skip(2) || !msg.CopyBytes(random[:]) || !msg.ReadUint8LengthPrefixed(&session) ||
		!msg.ReadUint16(&suite) || !msg.Skip(1) || !msg.ReadUint16LengthPrefixed(&extensions) {
		t.Fatal("expected ServerHello or HelloRetryRequest")
	}
	// RFC 8446 section 4.1.3 distinguishes a retry by this random.
	retry := random == [32]byte{
		0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11,
		0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
		0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e,
		0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
	}
	if !retry && suite == tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 {
		return false // TLS 1.2
	}
	for !extensions.Empty() {
		var id, group uint16
		var data, share cryptobyte.String
		if !extensions.ReadUint16(&id) || !extensions.ReadUint16LengthPrefixed(&data) {
			t.Fatal("incomplete extension")
		}
		if id != 51 {
			continue
		}
		if !data.ReadUint16(&group) {
			t.Fatal("missing selected group")
		}
		if retry && tls.CurveID(group) == tls.X25519MLKEM768 && data.Empty() {
			return true
		}
		if !retry && tls.CurveID(group) == tls.X25519 && data.ReadUint16LengthPrefixed(&share) && len(share) == 32 {
			return false
		}
		t.Fatalf("unexpected group %d, retry = %v", group, retry)
	}
	t.Fatal("no TLS 1.3 key share or request")
	return false
}

// Split the ClientHello across records without changing any handshake
// bytes. The ordinary Go client must still finish with the hybrid group.
type splitHello struct {
	net.Conn
	done bool
}

func (c *splitHello) Write(p []byte) (int, error) {
	if c.done || len(p) < 10 || p[0] != 22 {
		return c.Conn.Write(p)
	}
	c.done = true
	var out bytes.Buffer
	for _, fragment := range [][]byte{p[5:9], p[9:]} {
		out.Write(p[:3])
		out.Write(binary.BigEndian.AppendUint16(nil, uint16(len(fragment))))
		out.Write(fragment)
	}
	_, err := c.Conn.Write(out.Bytes())
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

func TestHybridShareInLaterRecord(t *testing.T) {
	m, lab := serve(t, "mail-no-retry")
	c := upgrade(t, m)
	wire := &splitHello{Conn: c.raw}
	secure := tls.Client(wire, &tls.Config{
		ServerName: play.Host, RootCAs: lab.Pool(),
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	})
	if err := secure.Handshake(); err != nil {
		t.Fatal(err)
	}
	if !wire.done || secure.ConnectionState().CurveID != tls.X25519MLKEM768 {
		t.Fatal("expected the hybrid share in the second record to be used")
	}
}
