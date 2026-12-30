// SPDX-License-Identifier: Apache-2.0 OR MIT

package dns_test

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"testing"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
	"github.com/husnain-ce/post-quantum-toolkit/pqplay/scenarios/dns"
)

// Canonical owner for the single child zone. DNSSEC tests reconstruct
// the signed data from responses, without the server's serialiser.
const owner = "\x04shop\x07example\x04test\x00"

func tag(key []byte) uint16 {
	sum := 0
	for i, b := range key {
		if i%2 == 0 {
			sum += int(b) * 256
		} else {
			sum += int(b)
		}
	}
	return uint16(sum%65536 + sum/65536)
}

func verifySet(t *testing.T, set []rr, typ uint16, key []byte) {
	t.Helper()
	if len(set) != 2 || set[0].host != shop || set[1].host != shop || set[0].typ != typ || set[1].typ != 46 {
		t.Fatalf("missing signed set %d: %v", typ, set)
	}
	var h struct {
		Covers             uint16
		Alg, Labels        byte
		TTL, Expiry, Start uint32
		Tag                uint16
	}
	b := bytes.NewBuffer(set[1].data)
	if err := binary.Read(b, binary.BigEndian, &h); err != nil {
		t.Fatal(err)
	}
	now := uint32(time.Now().Unix())
	if h.Covers != typ || h.Alg != key[3] || h.Labels != 3 || h.TTL != 300 || h.Expiry <= now || h.Start >= now || h.Tag != tag(key) || readName(t, b) != shop {
		t.Fatal("invalid RRSIG", h)
	}
	var msg bytes.Buffer
	msg.Write(set[1].data[:len(set[1].data)-b.Len()])
	msg.WriteString(owner)
	binary.Write(&msg, binary.BigEndian, []uint16{typ, 1, 0, 300, uint16(len(set[0].data))})
	msg.Write(set[0].data)
	switch h.Alg {
	case 15:
		if len(key) != 36 || !ed25519.Verify(key[4:], msg.Bytes(), b.Bytes()) {
			t.Fatal("bad Ed25519 signature")
		}
	case 5:
		if len(key) != 264 || !bytes.Equal(key[4:8], []byte{3, 1, 0, 1}) {
			t.Fatal("bad RSA public key")
		}
		pub := rsa.PublicKey{N: new(big.Int).SetBytes(key[8:]), E: 65537}
		sum := sha1.Sum(msg.Bytes())
		if err := rsa.VerifyPKCS1v15(&pub, crypto.SHA1, sum[:], b.Bytes()); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatal("unexpected algorithm", h.Alg)
	}
}

func TestDNSSEC(t *testing.T) {
	for _, s := range dns.All() {
		if s.Number < 710 || s.Number >= 720 {
			continue
		}
		t.Run(s.ID, func(t *testing.T) {
			c := open(t, s)
			keys := c.ask(shop, 48)
			ds := c.ask(shop, 43)
			if ds.code != 0 || keys.code != 0 {
				t.Fatal("missing delegation")
			}
			got := map[play.Question]bool{play.QDNSSECSigned: len(keys.answer) > 0, play.QDNSSECDS: len(ds.answer) > 0}
			if len(ds.answer) == 0 && (len(ds.authority) != 1 || ds.authority[0].host != "example.test") {
				t.Fatal("DS denial must be from parent")
			}
			if len(keys.answer) == 0 {
				if len(c.ask(shop, 46).answer) != 0 || len(ds.answer) != 0 {
					t.Fatal("unexpected RRSIG or DS")
				}
				c.check(s, got)
				return
			}
			key := keys.answer[0].data
			if len(key) < 5 || !bytes.Equal(key[:3], []byte{1, 1, 3}) {
				t.Fatal("bad zone key")
			}
			got[play.QDNSSECRSASHA1] = key[3] == 5
			verifySet(t, keys.answer, 48, key)
			for _, typ := range []uint16{2, 6, 47} {
				verifySet(t, c.ask(shop, typ).answer, typ, key)
			}
			negative := c.ask("absent."+shop, 1)
			if negative.code != 3 || len(negative.authority) != 4 {
				t.Fatal("expected signed denial")
			}
			verifySet(t, negative.authority[:2], 6, key)
			verifySet(t, negative.authority[2:], 47, key)
			if !bytes.Equal(negative.authority[2].data, []byte(owner+"\x00\x07\x22\x00\x00\x00\x00\x03\x80")) {
				t.Fatal("wrong NSEC chain")
			}
			if len(ds.answer) > 0 {
				d := ds.answer[0]
				digest := sha256.Sum256(append([]byte(owner), key...))
				if len(ds.answer) != 1 || d.typ != 43 || d.host != shop || len(d.data) != 36 || binary.BigEndian.Uint16(d.data) != tag(key) || d.data[2] != key[3] || d.data[3] != 2 || !bytes.Equal(d.data[4:], digest[:]) {
					t.Fatal("DS does not match key")
				}
			}
			q := question(shop, 48, false)
			plain := decode(t, q, c.udp(q, false))
			if len(plain.answer) != 1 || !bytes.Equal(plain.answer[0].data, key) {
				t.Fatal("expected only the key without DO")
			}
			// EDNS alone does not request the signatures.
			q = question(shop, 48, true)
			q[len(q)-4] = 0
			plain = decode(t, q, c.udp(q, false))
			if len(plain.answer) != 1 || !bytes.Equal(plain.answer[0].data, key) {
				t.Fatal("EDNS without DO returned a signature")
			}
			if key[3] == 5 {
				q = question(shop, 48, true)
				q[len(q)-8], q[len(q)-7] = 2, 0 // 512 byte UDP limit with DO
				if b := c.udp(q, false); len(b) > 512 || b[2]&2 == 0 || !bytes.Equal(b[6:10], make([]byte, 4)) {
					t.Fatal("large DNSKEY answer must truncate")
				}
				verifySet(t, decode(t, q, c.tcp(q)).answer, 48, key)
			}
			c.check(s, got)
		})
	}
}
