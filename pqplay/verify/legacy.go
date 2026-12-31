// SPDX-License-Identifier: Apache-2.0 OR MIT

package verify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"

	"golang.org/x/crypto/cryptobyte"

	"github.com/husnain-ce/post-quantum-toolkit/pqplay/play"
)

// A restricted TLS 1.2 offer for a signed ServerKeyExchange. Only an
// explicit refusal before ServerHello counts against the offered choice.
func signedOffer(q play.Question, group tls.CurveID, scheme tls.SignatureScheme) check {
	return check{q, func(c net.Conn, _ Observations) (Answer, string) {
		random := make([]byte, 32)
		rand.Read(random)
		if _, err := c.Write(hello12(random, group, scheme)); err != nil {
			return NoAnswer, err.Error()
		}
		f := flight{r: c}
		hello, err := f.next(2)
		if err != nil {
			var alert tls.AlertError
			if errors.As(err, &alert) && refusal(alert) {
				return refused, err.Error()
			}
			return NoAnswer, err.Error()
		}
		serverRandom, ems, err := parseHello12(hello)
		if err != nil {
			return NoAnswer, err.Error()
		}
		if err := checkExchange(&f, random, serverRandom, group, scheme); err != nil {
			return NoAnswer, err.Error()
		}
		if q == emsOffer {
			return answer(ems), fmt.Sprintf("TLS 1.2 ServerHello, extended master secret present: %t", ems)
		}
		return Yes, fmt.Sprintf("verified TLS 1.2 %s signature on group %d", scheme, uint16(group))
	}}
}

func hello12(random []byte, group tls.CurveID, scheme tls.SignatureScheme) []byte {
	var b cryptobyte.Builder
	b.AddUint8(22)
	b.AddUint16(tls.VersionTLS10)
	b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
		b.AddUint8(1)
		b.AddUint24LengthPrefixed(func(b *cryptobyte.Builder) {
			b.AddUint16(tls.VersionTLS12)
			b.AddBytes(random)
			b.AddUint8(0)
			b.AddUint16(2)
			b.AddUint16(tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)
			b.AddBytes([]byte{1, 0})
			b.AddUint16LengthPrefixed(func(b *cryptobyte.Builder) {
				extension(b, 0, serverName)
				extension(b, 10, func(b *cryptobyte.Builder) { b.AddUint16(2); b.AddUint16(uint16(group)) })
				extension(b, 11, func(b *cryptobyte.Builder) { b.AddBytes([]byte{1, 0}) })
				extension(b, 13, func(b *cryptobyte.Builder) { b.AddUint16(2); b.AddUint16(uint16(scheme)) })
				// Keep the lab authority's certificate signature separate.
				extension(b, 50, func(b *cryptobyte.Builder) { b.AddUint16(2); b.AddUint16(uint16(tls.ECDSAWithP256AndSHA256)) })
				extension(b, 23, func(*cryptobyte.Builder) {})
			})
		})
	})
	return b.BytesOrPanic()
}

func parseHello12(s cryptobyte.String) ([]byte, bool, error) {
	var version, suite uint16
	var random []byte
	var session, exts cryptobyte.String
	var compression uint8
	if !s.ReadUint16(&version) || version != tls.VersionTLS12 || !s.ReadBytes(&random, 32) ||
		!s.ReadUint8LengthPrefixed(&session) || len(session) > 32 || !s.ReadUint16(&suite) || suite != tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 ||
		!s.ReadUint8(&compression) || compression != 0 || (!s.Empty() && !s.ReadUint16LengthPrefixed(&exts)) || !s.Empty() {
		return nil, false, badReply
	}
	seen := map[uint16]bool{}
	for !exts.Empty() {
		var id uint16
		var data cryptobyte.String
		if !exts.ReadUint16(&id) || seen[id] || !exts.ReadUint16LengthPrefixed(&data) || id == 43 || id == 23 && !data.Empty() {
			return nil, false, badReply
		}
		seen[id] = true
	}
	return random, seen[23], nil
}

func checkExchange(f *flight, client, server []byte, group tls.CurveID, scheme tls.SignatureScheme) error {
	body, err := f.next(11)
	if err != nil {
		return err
	}
	var chain, der cryptobyte.String
	if !body.ReadUint24LengthPrefixed(&chain) || !body.Empty() || !chain.ReadUint24LengthPrefixed(&der) {
		return badReply
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	params, err := f.next(12)
	if err != nil {
		return err
	}
	s := params
	var typ uint8
	var curve, sig uint16
	var point, signature cryptobyte.String
	if !s.ReadUint8(&typ) || typ != 3 || !s.ReadUint16(&curve) || curve != uint16(group) || !s.ReadUint8LengthPrefixed(&point) {
		return badReply
	}
	params = params[:len(params)-len(s)]
	if !s.ReadUint16(&sig) || sig != uint16(scheme) || !s.ReadUint16LengthPrefixed(&signature) || !s.Empty() {
		return badReply
	}
	namedCurve := elliptic.P256()
	if group == 21 {
		namedCurve = elliptic.P224()
	}
	if _, err := ecdsa.ParseUncompressedPublicKey(namedCurve, point); err != nil {
		return err
	}
	algorithm := x509.SHA256WithRSA
	if scheme == tls.PKCS1WithSHA1 {
		algorithm = x509.SHA1WithRSA
	}
	return leaf.CheckSignature(algorithm, slices.Concat(client, server, []byte(params)), signature)
}
