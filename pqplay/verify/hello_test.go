// SPDX-License-Identifier: Apache-2.0 OR MIT

package verify

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"testing"

	"golang.org/x/crypto/cryptobyte"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// Decode the offers independently, including both vector lengths, and
// check that a listed group without a share really is on the wire.
func TestWireOffers(t *testing.T) {
	for _, tc := range []struct {
		groups []tls.CurveID
		share  tls.CurveID
	}{
		{[]tls.CurveID{0x6399}, 0x6399},
		{[]tls.CurveID{0x0201}, 0x0201},
		{[]tls.CurveID{0x0202}, 0x0202},
		{[]tls.CurveID{tls.X25519MLKEM768, tls.X25519}, tls.X25519},
	} {
		msg, err := clientHello(tc.groups, tc.share)
		if err != nil {
			t.Fatal(err)
		}
		var record, body, suites, compression, extensions cryptobyte.String
		s := cryptobyte.String(msg)
		if !s.Skip(3) || !s.ReadUint16LengthPrefixed(&record) || !s.Empty() ||
			!record.Skip(1) || !record.ReadUint24LengthPrefixed(&body) || !record.Empty() ||
			!body.Skip(35) || !body.ReadUint16LengthPrefixed(&suites) || !body.ReadUint8LengthPrefixed(&compression) ||
			!body.ReadUint16LengthPrefixed(&extensions) || !body.Empty() {
			t.Fatal("bad ClientHello")
		}
		var ids []tls.CurveID
		var key cryptobyte.String
		for !extensions.Empty() {
			var id uint16
			var ext, list cryptobyte.String
			if !extensions.ReadUint16(&id) || !extensions.ReadUint16LengthPrefixed(&ext) {
				t.Fatal("bad extension")
			}
			if id != 10 && id != 51 {
				continue
			}
			if !ext.ReadUint16LengthPrefixed(&list) || !ext.Empty() {
				t.Fatal("bad list")
			}
			for !list.Empty() {
				var g uint16
				if !list.ReadUint16(&g) {
					t.Fatal("bad group")
				}
				if id == 10 {
					ids = append(ids, tls.CurveID(g))
				} else if tls.CurveID(g) != tc.share || !list.ReadUint16LengthPrefixed(&key) || !list.Empty() {
					t.Fatal("wrong share")
				}
			}
		}
		if !slices.Equal(ids, tc.groups) {
			t.Fatalf("listed %v want %v", ids, tc.groups)
		}
		if tc.share == 0x0202 {
			if _, err := mlkem.NewEncapsulationKey1024(key); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if tc.share != 0x0201 {
			if len(key) < 32 {
				t.Fatal("no X25519 public key")
			}
			if _, err := ecdh.X25519().NewPublicKey(key[:32]); err != nil {
				t.Fatal(err)
			}
			key = key[32:]
		}
		if tc.share != tls.X25519 {
			if _, err := mlkem.NewEncapsulationKey768(key); err != nil {
				t.Fatal(err)
			}
		} else if len(key) != 0 {
			t.Fatal("extra key material")
		}
	}
}

func record(typ byte, payload []byte) []byte {
	h := binary.BigEndian.AppendUint16([]byte{typ, 3, 3}, uint16(len(payload)))
	return append(h, payload...)
}

func selection(group uint16, size int) []byte {
	share := binary.BigEndian.AppendUint16(nil, group)
	share = binary.BigEndian.AppendUint16(share, uint16(size))
	share = append(share, make([]byte, size)...)
	ext := []byte{0, 43, 0, 2, 3, 4, 0, 51}
	ext = binary.BigEndian.AppendUint16(ext, uint16(len(share)))
	ext = append(ext, share...)
	body := append([]byte{3, 3}, make([]byte, 32)...)
	body = append(body, 0, 0x13, 1, 0)
	body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
	body = append(body, ext...)
	return append(binary.BigEndian.AppendUint16([]byte{2, 0}, uint16(len(body))), body...)
}

func TestFragmentedSelectionDoesNotProveAcceptance(t *testing.T) {
	for _, tc := range []struct {
		id   tls.CurveID
		q    play.Question
		size int
	}{
		{0x6399, play.QKyberDraft, 1120},
		{0x0201, play.QMLKEM768, 1088},
	} {
		msg := selection(uint16(tc.id), tc.size)
		recs := append(record(22, msg[:2]), record(22, msg[2:])...)
		got, err := readReply(bytes.NewReader(recs))
		if err != nil || got.group != tc.id || got.retry {
			t.Fatalf("selection %+v, %v", got, err)
		}
		dial := serve(t, play.HandlerFunc(func(c net.Conn) {
			var h [5]byte
			if _, err := io.ReadFull(c, h[:]); err != nil {
				return
			}
			io.CopyN(io.Discard, c, int64(binary.BigEndian.Uint16(h[3:])))
			c.Write(recs)
		}))
		c, err := dial()
		if err != nil {
			t.Fatal(err)
		}
		a, detail := wireCheck(tc.q, []tls.CurveID{tc.id}, tc.id).ask(c, nil)
		c.Close()
		if a != NoAnswer || !bytes.Contains([]byte(detail), []byte("ServerHello")) {
			t.Fatalf("got %s %s", a, detail)
		}
	}
}

func TestInvalidRepliesAndAlerts(t *testing.T) {
	hello := selection(29, 32)
	for _, msg := range [][]byte{
		hello[:len(hello)-1], selection(29, 31), {1, 0, 0, 1, 1}, {2, 0, 0, 1, 0},
	} {
		if _, err := readReply(bytes.NewReader(record(22, msg))); err == nil {
			t.Fatal("bad reply accepted")
		}
	}
	for _, typ := range []byte{40, 70, 80} {
		_, err := readReply(bytes.NewReader(record(21, []byte{2, typ})))
		if !errors.Is(err, tls.AlertError(typ)) || refusal(err) != (typ != 80) {
			t.Fatalf("alert %d, %v", typ, err)
		}
	}
}
