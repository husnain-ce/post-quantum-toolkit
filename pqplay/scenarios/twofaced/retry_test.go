// SPDX-License-Identifier: Apache-2.0 OR MIT

package twofaced

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"io"
	"testing"

	"golang.org/x/crypto/cryptobyte"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// Go's TLS client always sends a share for X25519MLKEM768 if it lists it.
// Make a TLS 1.3 ClientHello with both groups but only an X25519 share
// (RFC 8446 §§4.1.2, 4.2.7 and 4.2.8).
func listedOnly(t *testing.T) []byte {
	t.Helper()
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var random [32]byte
	rand.Read(random[:])
	var b cryptobyte.Builder
	b.AddUint8(22) // handshake record
	b.AddUint16(tls.VersionTLS12)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(1) // ClientHello
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(tls.VersionTLS12)
			b.AddBytes(random[:])
			b.AddUint8(0) // no session ID
			b.AddUint16(2)
			b.AddUint16(tls.TLS_AES_128_GCM_SHA256)
			b.AddBytes([]byte{1, 0}) // null compression
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddBytes([]byte{0, 43, 0, 3, 2}) // supported_versions
				b.AddUint16(tls.VersionTLS13)
				b.AddBytes([]byte{0, 13, 0, 4, 0, 2}) // signature_algorithms
				b.AddUint16(uint16(tls.ECDSAWithP256AndSHA256))
				b.AddBytes([]byte{0, 10, 0, 6, 0, 4}) // supported_groups
				b.AddUint16(uint16(tls.X25519MLKEM768))
				b.AddUint16(uint16(tls.X25519))
				b.AddBytes([]byte{0, 51, 0, 38, 0, 36}) // key_share
				b.AddUint16(uint16(tls.X25519))
				b.AddUint16(32)
				b.AddBytes(key.PublicKey().Bytes())
			})
		})
	})
	return b.BytesOrPanic()
}

func TestRetryThenClose(t *testing.T) {
	s := openSite(t, "two-retry-close", answers{play.QPQRetry: play.Yes, play.QPQDefault: play.Yes, play.QPQOnly: play.No})
	s.connect(t, s.ordinary(), tls.VersionTLS13, tls.X25519MLKEM768)
	s.connect(t, s.only(tls.X25519), tls.VersionTLS13, tls.X25519)

	c := s.dial(t)
	defer c.Close()
	if _, err := c.Write(listedOnly(t)); err != nil {
		t.Fatal(err)
	}
	// One complete HelloRetryRequest followed by EOF. There is only one
	// possible cipher, no session ID to echo and no cookie (RFC 8446 §4.1.4).
	const want = "1603030038020000340303" +
		"cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c" +
		"00130100000c002b000203040033000211ec" // TLS 1.3, X25519MLKEM768
	got, err := io.ReadAll(io.LimitReader(c, 1024))
	if err != nil || hex.EncodeToString(got) != want {
		t.Fatalf("expected hybrid retry and EOF, got %x, %v", got, err)
	}
}
