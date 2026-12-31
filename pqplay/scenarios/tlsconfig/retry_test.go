// SPDX-License-Identifier: Apache-2.0 OR MIT

package tlsconfig_test

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"slices"

	"golang.org/x/crypto/cryptobyte"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func (c client) listedGroups(got map[play.Question]bool) {
	hybrids := []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		c.t.Fatal(err)
	}
	group, retry := c.reply(append(hybrids, tls.X25519), key.PublicKey().Bytes(), got[play.QTLS13])
	got[play.QPQRetry] = retry && slices.Contains(hybrids, group)
	if got[play.QTLS13] && !got[play.QPQRetry] && (retry || group != tls.X25519) {
		c.t.Fatalf("expected a hybrid retry or an X25519 share, got %s (retry %t)", group, retry)
	}

	// An empty share list lets a server request the sole listed group
	// (RFC 8446 section 4.2.8). Check that this works for a known group
	// before relying on a handshake_failure for the excluded ones.
	if got[play.QTLS13] {
		requested, again := c.reply([]tls.CurveID{group}, nil, true)
		if !again || requested != group {
			c.t.Fatalf("expected a retry for %s, got %s (retry %t)", group, requested, again)
		}
	}
	for q, id := range map[play.Question]tls.CurveID{
		play.QMLKEM1024:  514, // crypto/tls.MLKEM1024 in Go 1.27
		play.QKyberDraft: 0x6399,
	} {
		selected, _ := c.reply([]tls.CurveID{id}, nil, got[play.QTLS13])
		if selected != 0 {
			c.t.Fatalf("expected refusal of group %#x, got a selection of %s", uint16(id), selected)
		}
		got[q] = false
	}
}

// Go's client sends a hybrid share whenever it lists a hybrid. For this
// test send a TLS 1.3 ClientHello with independent group and share lists.
func clientHello(groups []tls.CurveID, x25519 []byte) []byte {
	var extensions cryptobyte.Builder
	extension := func(id uint16, contents cryptobyte.BuilderContinuation) {
		extensions.AddUint16(id)
		extensions.AddUint16LengthPrefixed(contents)
	}
	extension(43, func(b *cryptobyte.Builder) { // supported_versions
		b.AddUint8(2)
		b.AddUint16(tls.VersionTLS13)
	})
	extension(13, func(b *cryptobyte.Builder) { // signature_algorithms
		b.AddUint16(8)
		b.AddUint16(uint16(tls.ECDSAWithP256AndSHA256))
		b.AddUint16(uint16(tls.ECDSAWithP384AndSHA384))
		b.AddUint16(uint16(tls.PSSWithSHA256))
		b.AddUint16(uint16(tls.Ed25519))
	})
	extension(10, func(b *cryptobyte.Builder) { // supported_groups
		b.AddUint16(uint16(2 * len(groups)))
		for _, group := range groups {
			b.AddUint16(uint16(group))
		}
	})
	extension(51, func(b *cryptobyte.Builder) { // key_share
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			if x25519 != nil {
				b.AddUint16(uint16(tls.X25519))
				b.AddUint16(uint16(len(x25519)))
				b.AddBytes(x25519)
			}
		})
	})

	var record cryptobyte.Builder
	record.AddUint8(22) // handshake
	record.AddUint16(tls.VersionTLS12)
	record.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(1) // ClientHello
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(tls.VersionTLS12)
			var random [32]byte
			rand.Read(random[:])
			b.AddBytes(random[:])
			b.AddUint8(0) // session ID
			b.AddUint16(2)
			b.AddUint16(tls.TLS_AES_128_GCM_SHA256)
			b.AddBytes([]byte{1, 0}) // null compression
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				b.AddBytes(extensions.BytesOrPanic())
			})
		})
	})
	return record.BytesOrPanic()
}

// reply reads the initial record from the in-memory Go server. It returns
// group zero only for a fatal handshake_failure or protocol_version alert.
func (c client) reply(groups []tls.CurveID, share []byte, tls13 bool) (tls.CurveID, bool) {
	c.t.Helper()
	raw := c.dial()
	defer raw.Close()
	if _, err := raw.Write(clientHello(groups, share)); err != nil {
		c.t.Fatal(err)
	}
	var header [5]byte
	if _, err := io.ReadFull(raw, header[:]); err != nil {
		c.t.Fatal(err)
	}
	record := make(cryptobyte.String, binary.BigEndian.Uint16(header[3:]))
	if _, err := io.ReadFull(raw, record); err != nil {
		c.t.Fatal(err)
	}
	if header[0] == 21 {
		want := byte(40) // handshake_failure
		if !tls13 {
			want = 70 // protocol_version
		}
		if !slices.Equal(record, []byte{2, want}) {
			c.t.Fatalf("unexpected alert %x for groups %v", record, groups)
		}
		return 0, false
	}

	var hello, session, extensions cryptobyte.String
	var message uint8
	var random []byte
	if header[0] != 22 || !record.ReadUint8(&message) || message != 2 ||
		!record.ReadUint24LengthPrefixed(&hello) || !hello.Skip(2) || !hello.ReadBytes(&random, 32) ||
		!hello.ReadUint8LengthPrefixed(&session) || !hello.Skip(3) || !hello.ReadUint16LengthPrefixed(&extensions) {
		c.t.Fatal("expected a ServerHello or HelloRetryRequest")
	}
	// RFC 8446 section 4.1.3 distinguishes the two messages by Random.
	retry := fmt.Sprintf("%x", random) == "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
	for !extensions.Empty() {
		var id, selected uint16
		var value cryptobyte.String
		if !extensions.ReadUint16(&id) || !extensions.ReadUint16LengthPrefixed(&value) {
			c.t.Fatal("invalid ServerHello extension")
		}
		if id == 51 {
			if !value.ReadUint16(&selected) || selected == 0 || retry != value.Empty() {
				c.t.Fatal("invalid key_share extension")
			}
			return tls.CurveID(selected), retry
		}
	}
	c.t.Fatal("missing key_share extension")
	return 0, false
}
