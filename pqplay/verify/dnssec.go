// SPDX-License-Identifier: Apache-2.0 OR MIT

package verify

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"math/big"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// RFC 4034 Appendix B, for algorithms 5 and 15.
func dnsKeyTag(key []byte) uint16 {
	var sum uint32
	for i, v := range key {
		if i%2 == 0 {
			sum += uint32(v) << 8
		} else {
			sum += uint32(v)
		}
	}
	return uint16(sum + (sum >> 16))
}

// RFC 4034 section 3. The zone has one record per set, no wildcards
// and canonical (lower-case, uncompressed) names in the SOA data.
func verifiedSet(set dnsSet, key []byte) bool {
	r, s := set.record, set.signature
	if r.owner != shop || s.owner != shop || len(key) < 5 || !bytes.Equal(key[:3], []byte{1, 1, 3}) {
		return false
	}
	b := s.data
	var covered, tag uint16
	var alg, labels byte
	var ttl, expires, starts uint32
	now := uint32(time.Now().Unix())
	if !b.ReadUint16(&covered) || covered != r.kind || !b.ReadUint8(&alg) || alg != key[3] ||
		!b.ReadUint8(&labels) || labels != 3 || !b.ReadUint32(&ttl) || ttl != r.ttl ||
		!b.ReadUint32(&expires) || !b.ReadUint32(&starts) || now < starts || now >= expires ||
		!b.ReadUint16(&tag) || tag != dnsKeyTag(key) {
		return false
	}
	if signer, ok := readDNSName(&b); !ok || signer != shop {
		return false
	}
	msg := bytes.Clone(s.data[:len(s.data)-len(b)])
	msg = append(msg, dnsName(r.owner)...)
	msg = binary.BigEndian.AppendUint16(msg, covered)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	msg = binary.BigEndian.AppendUint32(msg, ttl)
	msg = binary.BigEndian.AppendUint16(msg, uint16(len(r.data)))
	msg = append(msg, r.data...)
	switch alg {
	case 15:
		return len(key) == 4+ed25519.PublicKeySize && ed25519.Verify(key[4:], msg, b)
	case 5:
		// The RSA fixture uses a three-byte exponent (RFC 3110).
		if len(key) != 264 || !bytes.Equal(key[4:8], []byte{3, 1, 0, 1}) {
			return false
		}
		pub := rsa.PublicKey{N: new(big.Int).SetBytes(key[8:]), E: 65537}
		hash := sha1.Sum(msg)
		return rsa.VerifyPKCS1v15(&pub, crypto.SHA1, hash[:], b) == nil
	}
	return false
}

func (d *dnsClient) dnssec(ctx context.Context, o Observations) {
	keys, keyErr := d.lookup(ctx, shop, typeDNSKEY)
	soa, soaErr := d.lookup(ctx, shop, typeSOA)
	key := keys.record.data
	switch {
	case keyErr != nil || soaErr != nil || soa.record.kind == 0:
		o.add(play.QDNSSECSigned, NoAnswer, "could not read both DNSKEY and SOA replies")
	case keys.record.kind == 0 && soa.signature.kind == 0:
		o.add(play.QDNSSECSigned, No, "no DNSKEY and no signature on the SOA record")
	case verifiedSet(keys, key) && verifiedSet(soa, key):
		alg := "Ed25519"
		if key[3] == 5 {
			alg = "RSA with SHA-1"
		}
		o.add(play.QDNSSECSigned, Yes, alg+" signatures verified on DNSKEY and SOA")
		o.add(play.QDNSSECRSASHA1, answer(key[3] == 5), "both signatures use "+alg)
	default:
		o.add(play.QDNSSECSigned, NoAnswer, "could not verify both DNSKEY and SOA signatures")
	}

	ds, err := d.lookup(ctx, shop, typeDS)
	if err != nil {
		o.add(play.QDNSSECDS, NoAnswer, err.Error())
		return
	}
	if ds.record.kind == 0 {
		o.add(play.QDNSSECDS, No, "the parent returned its SOA without a DS record")
		return
	}
	// Check the link independently of the signatures. The parent itself
	// is unsigned, so this establishes no chain to a trust anchor.
	data := ds.record.data
	digest := sha256.Sum256(append(dnsName(shop), key...))
	if len(key) < 5 || len(data) != 36 || binary.BigEndian.Uint16(data) != dnsKeyTag(key) ||
		data[2] != key[3] || data[3] != 2 || !bytes.Equal(data[4:], digest[:]) {
		o.add(play.QDNSSECDS, NoAnswer, "the DS record could not be matched to the child key")
		return
	}
	o.add(play.QDNSSECDS, Yes, "the key tag, algorithm and SHA-256 digest match the child key")
}
