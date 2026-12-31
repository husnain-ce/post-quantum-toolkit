// SPDX-License-Identifier: Apache-2.0 OR MIT

package tlswire

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"net"
	"slices"

	"golang.org/x/crypto/cryptobyte"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

func legacyScenarios() []play.Scenario {
	return []play.Scenario{
		wire(216, "sha1-signature", "SHA-1 on the TLS 1.2 key exchange",
			"The certificate carries a SHA-256 signature. A client limited to RSA with SHA-1 gets a separate SHA-1 signature on the exchange.",
			legacyServer(legacy{sha1: true}),
			yes(play.QSHA1Signature, "The client verifies an RSA signature with SHA-1 on the server's ECDHE parameters.")),
		wire(217, "refuse-sha1", "SHA-1 handshake signatures refused",
			"The server signs with SHA-256 when offered it. A client limited to SHA-1 gets a fatal alert.",
			legacyServer(legacy{}),
			no(play.QSHA1Signature, "The server refuses the offer of RSA with SHA-1 alone.")),
		wire(218, "p224", "Signed secp224r1 parameters",
			"A client offering only secp224r1 gets a signed point on that curve. This group offers less than 128 bits of strength, though the reply alone cannot show that the exchange finishes.",
			legacyServer(legacy{p224: true}),
			yes(play.QSignedP224, "The client verifies the signature and checks that the point lies on secp224r1.")),
		wire(219, "refuse-p224", "No secp224r1 parameters",
			"P-256 still works as on 218. Only the offer limited to secp224r1 reveals the difference.",
			legacyServer(legacy{}),
			no(play.QSignedP224, "The server sends a fatal alert when the only group is secp224r1.")),
		wire(220, "ems", "Extended master secret in TLS 1.2",
			"A client has to offer the extension to see the server echo it. A TLS 1.3 connection cannot answer this question.",
			legacyServer(legacy{}),
			yes(play.QEMS, "The TLS 1.2 ServerHello echoes the extended master secret extension.")),
		wire(221, "no-ems", "No extended master secret in the TLS 1.2 reply",
			"The client offers the extension but the server omits it. The signed server flight shows the reply without completing the exchange.",
			legacyServer(legacy{omitEMS: true}),
			no(play.QEMS, "The TLS 1.2 ServerHello omits the extension even when the client requests it.")),
	}
}

type legacy struct {
	sha1, p224, omitEMS bool
}

func legacyServer(policy legacy) server {
	return server{tls12: true, groups: []tls.CurveID{tls.CurveP256}, serve: front(policy.route),
		certs: func(lab *play.Lab) ([]tls.Certificate, error) {
			cert, err := lab.Cert(play.CertSpec{Key: "rsa2048"})
			return []tls.Certificate{cert}, err
		}}
}

const secp224r1 tls.CurveID = 21 // RFC 4492 section 5.1.1

const legacySuite = tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256

// Ordinary offers go through crypto/tls. For choices it cannot make,
// show only the signed server flight. These questions stop at that
// evidence and never assert completion or derive session keys.
func (l legacy) route(c net.Conn, cfg *tls.Config, h hello) bool {
	if h.tls13 {
		return true
	}
	cfg.MaxVersion = tls.VersionTLS12
	cfg.CipherSuites = []uint16{legacySuite}
	if h.version != tls.VersionTLS12 || !slices.Contains(h.suites, legacySuite) {
		return true
	}
	if h.lists(secp224r1) && !h.lists(tls.CurveP256) {
		if !l.p224 || !slices.Contains(h.signatures, tls.PKCS1WithSHA256) {
			refuse(c)
			return false
		}
		signedFlight(c, cfg.Certificates[0], h, secp224r1, tls.PKCS1WithSHA256, h.ems)
		return false
	}
	if slices.Contains(h.signatures, tls.PKCS1WithSHA1) && !slices.ContainsFunc(h.signatures, func(s tls.SignatureScheme) bool {
		return s == tls.PKCS1WithSHA256 || s == tls.PSSWithSHA256 || s == tls.PKCS1WithSHA384 ||
			s == tls.PSSWithSHA384 || s == tls.PKCS1WithSHA512 || s == tls.PSSWithSHA512
	}) {
		if !l.sha1 || !h.lists(tls.CurveP256) {
			refuse(c)
			return false
		}
		signedFlight(c, cfg.Certificates[0], h, tls.CurveP256, tls.PKCS1WithSHA1, h.ems)
		return false
	}
	if h.ems && l.omitEMS {
		if !h.lists(tls.CurveP256) || !slices.Contains(h.signatures, tls.PKCS1WithSHA256) {
			refuse(c)
			return false
		}
		signedFlight(c, cfg.Certificates[0], h, tls.CurveP256, tls.PKCS1WithSHA256, false)
		return false
	}
	return true
}

// RFC 5246 sections 7.4.1 to 7.4.5 and RFC 4492 section 5.4.
func signedFlight(c net.Conn, cert tls.Certificate, h hello, group tls.CurveID, scheme tls.SignatureScheme, ems bool) {
	curve := elliptic.P256()
	if group == secp224r1 {
		curve = elliptic.P224()
	}
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		return
	}
	point, err := key.PublicKey.Bytes()
	if err != nil {
		return
	}
	var params cryptobyte.Builder
	params.AddUint8(3) // named_curve
	params.AddUint16(uint16(group))
	params.AddUint8LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(point) })
	encoded := params.BytesOrPanic()
	random := make([]byte, 32)
	rand.Read(random)
	hash := crypto.SHA256
	if scheme == tls.PKCS1WithSHA1 {
		hash = crypto.SHA1
	}
	sig, err := crypto.SignMessage(cert.PrivateKey.(crypto.Signer), rand.Reader, slices.Concat(h.random, random, encoded), hash)
	if err != nil {
		return
	}

	var flight cryptobyte.Builder
	message := func(kind uint8, body cryptobyte.BuilderContinuation) {
		flight.AddUint8(kind)
		flight.AddUint24LengthPrefixed(body)
	}
	message(2, func(b *cryptobyte.Builder) {
		b.AddUint16(tls.VersionTLS12)
		b.AddBytes(random)
		b.AddUint8(0)
		b.AddUint16(legacySuite)
		b.AddUint8(0)
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
			if ems {
				b.AddUint16(23)
				b.AddUint16(0)
			}
		})
	})
	message(11, func(b *cryptobyte.Builder) {
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(cert.Certificate[0]) })
		})
	})
	message(12, func(b *cryptobyte.Builder) {
		b.AddBytes(encoded)
		b.AddUint16(uint16(scheme))
		b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(sig) })
	})
	message(14, func(*cryptobyte.Builder) {})
	var record cryptobyte.Builder
	record.AddUint8(22)
	record.AddUint16(tls.VersionTLS12)
	record.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) { b.AddBytes(flight.BytesOrPanic()) })
	c.Write(record.BytesOrPanic())
}
