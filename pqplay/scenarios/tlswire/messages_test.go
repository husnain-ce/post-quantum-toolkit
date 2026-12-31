// SPDX-License-Identifier: Apache-2.0 OR MIT

package tlswire_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"slices"
	"testing"

	"golang.org/x/crypto/cryptobyte"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func record(t *testing.T, r io.Reader) (byte, []byte) {
	t.Helper()
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, binary.BigEndian.Uint16(header[3:]))
	if _, err := io.ReadFull(r, data); err != nil {
		t.Fatal(err)
	}
	return header[0], data
}

func hasServerKeyExchange(t *testing.T, records []byte) bool {
	r := bytes.NewReader(records)
	var messages cryptobyte.String
	for {
		kind, data := record(t, r)
		if kind == 20 { // ChangeCipherSpec ends the plaintext flight.
			break
		}
		if kind != 22 {
			t.Fatalf("unexpected TLS 1.2 record %d", kind)
		}
		messages = append(messages, data...)
	}
	for !messages.Empty() {
		var kind uint8
		var body cryptobyte.String
		if !messages.ReadUint8(&kind) || !messages.ReadUint24LengthPrefixed(&body) {
			t.Fatal("partial TLS 1.2 message")
		}
		if kind == 12 {
			return true
		}
	}
	return false
}

// Read what the Go client actually sent. Its implicit default groups and
// fallback share have changed across Go releases.
func checkOffer(t *testing.T, sent []byte) {
	t.Helper()
	kind, data := record(t, bytes.NewReader(sent))
	body := cryptobyte.String(data)
	var discard, exts cryptobyte.String
	if kind != 22 || !body.Skip(4+2+32) || !body.ReadUint8LengthPrefixed(&discard) ||
		!body.ReadUint16LengthPrefixed(&discard) || !body.ReadUint8LengthPrefixed(&discard) ||
		!body.ReadUint16LengthPrefixed(&exts) || !body.Empty() {
		t.Fatal("missing ClientHello")
	}
	var groups, shares []tls.CurveID
	for !exts.Empty() {
		var id uint16
		var ext, list cryptobyte.String
		if !exts.ReadUint16(&id) || !exts.ReadUint16LengthPrefixed(&ext) {
			t.Fatal("partial client extension")
		}
		if id != 10 && id != 51 {
			continue
		}
		if !ext.ReadUint16LengthPrefixed(&list) {
			t.Fatal("partial client list")
		}
		for !list.Empty() {
			var g uint16
			if !list.ReadUint16(&g) {
				t.Fatal("partial group")
			}
			if id == 10 {
				groups = append(groups, tls.CurveID(g))
			} else {
				if !list.ReadUint16LengthPrefixed(&discard) || discard.Empty() {
					t.Fatal("empty key share")
				}
				shares = append(shares, tls.CurveID(g))
			}
		}
	}
	slices.Sort(groups)
	if !slices.Equal(groups, []tls.CurveID{p, tls.CurveP384, x, h}) || !slices.Equal(shares, []tls.CurveID{h, x}) {
		t.Fatalf("default client listed %v and sent %v", groups, shares)
	}
}

// crypto/tls cannot list X25519MLKEM768 with just an X25519 share.
// For this question we only need the server's plaintext decision.
type offer struct {
	random         [32]byte
	groups         []tls.CurveID
	name           string
	extraExtension uint16
	signature12    tls.SignatureScheme // when set, offer both TLS 1.2 suites
}

func listed() offer {
	o := offer{groups: []tls.CurveID{h, x, p, tls.CurveP384}, name: play.Host}
	rand.Read(o.random[:])
	return o
}

func publicShare(t *testing.T, group tls.CurveID) []byte {
	t.Helper()
	switch group {
	case x, p:
		curve := ecdh.X25519()
		if group == p {
			curve = ecdh.P256()
		}
		key, err := curve.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return key.PublicKey().Bytes()
	case h:
		key, err := mlkem.GenerateKey768()
		if err != nil {
			t.Fatal(err)
		}
		return append(key.EncapsulationKey().Bytes(), publicShare(t, x)...)
	case pure:
		key, err := mlkem.GenerateKey1024()
		if err != nil {
			t.Fatal(err)
		}
		return key.EncapsulationKey().Bytes()
	default:
		t.Fatalf("cannot send a share for %v", group)
		return nil
	}
}

var session = []byte("test session")

func (o offer) send(t *testing.T, c net.Conn, group tls.CurveID) {
	t.Helper()
	var exts cryptobyte.Builder
	add := func(id uint16, data []byte) {
		exts.AddUint16(id)
		exts.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(data) })
	}
	if o.name != "" {
		var name cryptobyte.Builder
		name.AddUint16(uint16(len(o.name) + 3))
		name.AddUint8(0)
		name.AddUint16(uint16(len(o.name)))
		name.AddBytes([]byte(o.name))
		add(0, name.BytesOrPanic())
	}
	var groups, suites cryptobyte.Builder
	groups.AddUint16(uint16(2 * len(o.groups)))
	for _, g := range o.groups {
		groups.AddUint16(uint16(g))
	}
	add(10, groups.BytesOrPanic())
	if o.signature12 != 0 {
		suites.AddUint16(tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
		suites.AddUint16(tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
		add(11, []byte{1, 0}) // uncompressed point format
		add(13, binary.BigEndian.AppendUint16([]byte{0, 2}, uint16(o.signature12)))
	} else {
		suites.AddUint16(tls.TLS_AES_256_GCM_SHA384)
		add(43, []byte{2, 3, 4})          // TLS 1.3
		add(13, []byte{0, 4, 4, 3, 8, 4}) // ECDSA P-256 and RSA-PSS with SHA-256
		var shares cryptobyte.Builder
		shares.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			if group != 0 {
				share := publicShare(t, group)
				b.AddUint16(uint16(group))
				b.AddUint16(uint16(len(share)))
				b.AddBytes(share)
			}
		})
		add(51, shares.BytesOrPanic())
	}
	if o.extraExtension != 0 {
		add(o.extraExtension, nil)
	}
	var b cryptobyte.Builder
	b.AddBytes([]byte{22, 3, 3})
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(1)
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(tls.VersionTLS12)
			b.AddBytes(o.random[:])
			b.AddUint8(uint8(len(session)))
			b.AddBytes(session)
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(suites.BytesOrPanic()) })
			b.AddBytes([]byte{1, 0})
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(exts.BytesOrPanic()) })
		})
	})
	if _, err := c.Write(b.BytesOrPanic()); err != nil {
		t.Fatal(err)
	}
}

// Keep both suites available and vary just the signature scheme. In TLS
// 1.2 the certificate is visible before the client completes the exchange.
func TestSignatureChoice(t *testing.T) {
	f := start(t, newLab(t), 209, nil)
	o := listed()
	o.groups = []tls.CurveID{p}
	for sig, want := range map[tls.SignatureScheme]x509.PublicKeyAlgorithm{
		tls.ECDSAWithP256AndSHA256: x509.ECDSA, tls.PSSWithSHA256: x509.RSA,
	} {
		o.signature12 = sig
		c := f.dial(t)
		defer c.Close()
		o.send(t, c, 0)
		var messages flight
		messages.next(t, c, 2) // ServerHello
		body := messages.next(t, c, 11)
		var chain, leaf cryptobyte.String
		if !body.ReadUint24LengthPrefixed(&chain) || !chain.ReadUint24LengthPrefixed(&leaf) {
			t.Fatal("partial Certificate")
		}
		cert, err := x509.ParseCertificate(leaf)
		if err != nil {
			t.Fatal(err)
		}
		if cert.PublicKeyAlgorithm != want {
			t.Fatalf("%v: got %v, want %v", sig, cert.PublicKeyAlgorithm, want)
		}
	}
}

type reply struct {
	group tls.CurveID
	retry bool
}

// A handshake can span records, and a record can hold several handshakes.
type flight struct{ pending cryptobyte.String }

func (f *flight) next(t *testing.T, c net.Conn, want uint8) cryptobyte.String {
	t.Helper()
	for {
		msg := f.pending
		var typ uint8
		var body cryptobyte.String
		if msg.ReadUint8(&typ) && msg.ReadUint24LengthPrefixed(&body) {
			if typ != want || body.Empty() {
				t.Fatalf("expected handshake %d, got %d (%d bytes)", want, typ, len(body))
			}
			f.pending = msg
			return body
		}
		kind, data := record(t, c)
		if kind == 20 && bytes.Equal(data, []byte{1}) {
			continue
		}
		if kind == 21 && len(f.pending) == 0 && bytes.Equal(data, []byte{2, 40}) {
			return nil
		}
		if kind != 22 {
			t.Fatalf("unexpected record %d: %x", kind, prefix(data, 16))
		}
		f.pending = append(f.pending, data...)
	}
}

// An empty reply means a fatal handshake_failure alert, never EOF.
func readReply(t *testing.T, c net.Conn) reply {
	t.Helper()
	var messages flight
	body := messages.next(t, c, 2)
	if body == nil {
		return reply{}
	}
	var id, extensions cryptobyte.String
	var random []byte
	var suite, version uint16
	if !body.ReadUint16(&version) || version != tls.VersionTLS12 || !body.ReadBytes(&random, 32) ||
		!body.ReadUint8LengthPrefixed(&id) || !bytes.Equal(id, session) ||
		!body.ReadUint16(&suite) || suite != tls.TLS_AES_256_GCM_SHA384 ||
		!body.Skip(1) || !body.ReadUint16LengthPrefixed(&extensions) || !body.Empty() {
		t.Fatal("invalid ServerHello or wrong session ID or cipher suite")
	}
	out := reply{retry: hex.EncodeToString(random) == "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"}
	for !extensions.Empty() {
		var typ, g uint16
		var value, key cryptobyte.String
		if !extensions.ReadUint16(&typ) || !extensions.ReadUint16LengthPrefixed(&value) {
			t.Fatal("invalid ServerHello extension")
		}
		switch typ {
		case 43:
			if !value.ReadUint16(&version) || !value.Empty() {
				t.Fatal("missing selected version")
			}
		case 51:
			if !value.ReadUint16(&g) || (!out.retry && (!value.ReadUint16LengthPrefixed(&key) || key.Empty())) || !value.Empty() {
				t.Fatal("invalid server key share")
			}
			out.group = tls.CurveID(g)
		}
	}
	if version != tls.VersionTLS13 || out.group == 0 {
		t.Fatal("missing TLS 1.3 version or group")
	}
	return out
}

func checkRetry(t *testing.T, f fixture, number int) tls.CurveID {
	t.Helper()
	o := listed()
	want := reply{h, true}
	switch number {
	case 200, 202:
		want = reply{x, false}
	case 203:
		want = reply{p, true}
	case 205:
		o.groups = append(o.groups, oldDraft)
		want = reply{oldDraft, true}
	case 213:
		want = reply{}
	case 214, 215:
		o.groups = append(o.groups, pure)
		want = reply{pure, true}
	}
	c := f.dial(t)
	defer c.Close()
	o.send(t, c, x)
	got := readReply(t, c)
	if got != want {
		t.Fatalf("only X25519 share: got %+v, want %+v", got, want)
	}
	if !got.retry {
		return 0
	}
	if got.group == oldDraft {
		// The request settles pq.retry. Go has no share for the draft.
		return got.group
	}
	if _, err := c.Write([]byte{20, 3, 3, 0, 1, 1}); err != nil {
		t.Fatal(err)
	}
	o.send(t, c, got.group)
	after := reply{got.group, false}
	if number == 204 {
		after = reply{}
	}
	if got := readReply(t, c); got != after {
		t.Fatalf("after retry: got %+v, want %+v", got, after)
	}
	return got.group
}
