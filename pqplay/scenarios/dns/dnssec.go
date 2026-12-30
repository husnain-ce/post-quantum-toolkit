// SPDX-License-Identifier: Apache-2.0 OR MIT

package dns

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"strings"
	"time"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

const (
	nsec    = 47
	dnskey  = 48
	rsaSHA1 = 5 // RFC 8624, section 3.1. A legacy signing fixture only.
	edDSA   = 15
)

// RFC 4034 Appendix B. The tag identifies a DNSKEY, it is not a digest.
func keyTag(data []byte) uint16 {
	var sum uint32
	for len(data) >= 2 {
		sum += uint32(be.Uint16(data))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	return uint16(sum + (sum >> 16))
}

func signed(alg byte, withDS bool) setup {
	return func(z *zone, _ *play.Lab) (play.Handler, error) {
		key := []byte{1, 1, 3, alg} // zone key and secure entry point
		var signer crypto.Signer
		if alg == rsaSHA1 {
			k, err := rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				return nil, err
			}
			e := be.AppendUint32(nil, uint32(k.E))
			for e[0] == 0 {
				e = e[1:]
			}
			key = append(key, byte(len(e)))
			key = append(key, e...)
			key = append(key, k.N.Bytes()...)
			signer = k
		} else {
			pub, priv, err := ed25519.GenerateKey(rand.Reader)
			if err != nil {
				return nil, err
			}
			key = append(key, pub...)
			signer = priv
		}
		z.add(domain, dnskey, key)
		tag := keyTag(key)
		if withDS {
			digest := sha256.Sum256(append(name(domain), key...))
			data := append(be.AppendUint16(nil, tag), alg, 2)
			z.add(domain, ds, append(data, digest[:]...))
		}

		// This child consists of its apex alone. Its NSEC wraps back to
		// itself and lists NS, SOA, RRSIG, NSEC and DNSKEY in window zero.
		z.add(domain, nsec, append(name(domain), 0, 7, 0x22, 0, 0, 0, 0, 3, 0x80))
		now := time.Now()
		for _, r := range z.records {
			if r.owner != domain || r.kind == ds {
				continue // DS is parent data.
			}
			// RFC 4034 section 3. Each set has one record, with all
			// names already lower case and no compression or wildcards.
			header := be.AppendUint16(nil, r.kind)
			header = append(header, alg, byte(strings.Count(domain, ".")+1))
			header = be.AppendUint32(header, ttl)
			header = be.AppendUint32(header, uint32(now.Add(30*24*time.Hour).Unix()))
			header = be.AppendUint32(header, uint32(now.Add(-time.Hour).Unix()))
			header = be.AppendUint16(header, tag)
			header = append(header, name(domain)...)
			message := append(header, r.wire()...)
			var hash crypto.Hash
			if alg == rsaSHA1 {
				hash = crypto.SHA1
				sum := sha1.Sum(message)
				message = sum[:]
			}
			signature, err := signer.Sign(rand.Reader, message, hash)
			if err != nil {
				return nil, err
			}
			z.add(domain, rrsig, append(header, signature...))
		}
		return nil, nil
	}
}
