// SPDX-License-Identifier: Apache-2.0 OR MIT

package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"hash"
	"math/big"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/keys"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

// wrapByHand follows Appendix A of the specification, from ML-KEM and the curve
// up. It shows that the appendix says the same as the HPKE library. With its own
// share, it can also be a dishonest sender, whose secret fits the wrong bytes.
func wrapByHand(k *keys.Public, info, fileKey []byte, share shareFunc) (enc, wrapped []byte) {
	var secret []byte
	kem, kdf := 0x0042, 2
	h := sha512.New384
	switch k.Suite.Number() {
	case 1:
		kem, kdf, h = 0x647a, 1, sha256.New
		ss, ct := must(mlkem.NewEncapsulationKey768(k.Bytes[:1184])).Encapsulate()
		ssX, ctX := share(ecdh.X25519(), k.Bytes[1184:])
		label := []byte{0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c}
		sum := sha3.Sum256(join(ss, ssX, ctX, k.Bytes[1184:], label))
		enc, secret = join(ct, ctX), sum[:]
	case 2:
		kem = 0x0051
		ss, ct := must(mlkem.NewEncapsulationKey1024(k.Bytes[:1568])).Encapsulate()
		ssT, ctT := share(ecdh.P384(), k.Bytes[1568:])
		sum := sha3.Sum256(join(ss, ssT, ctT, k.Bytes[1568:], []byte("MLKEM1024-P384")))
		enc, secret = join(ct, ctT), sum[:]
	case 3:
		secret, enc = must(mlkem.NewEncapsulationKey1024(k.Bytes)).Encapsulate()
	}
	key, nonce := schedule(h, join([]byte("HPKE"), u16(kem), u16(kdf), u16(2)), secret, info)
	gcm := must(cipher.NewGCM(must(aes.NewCipher(key))))
	return enc, gcm.Seal(nil, nonce, fileKey, nil)
}

// shareFunc makes the classical half: the shared secret and the bytes to send.
type shareFunc func(curve ecdh.Curve, public []byte) (secret, share []byte)

func exchange(curve ecdh.Curve, public []byte) (secret, share []byte) {
	fresh := must(curve.GenerateKey(rand.Reader))
	return must(fresh.ECDH(must(curve.NewPublicKey(public)))), fresh.PublicKey().Bytes()
}

func zeroShare(ecdh.Curve, []byte) (secret, share []byte) {
	return make([]byte, 32), make([]byte, 32)
}

// highBitShare is an honest share with the top bit set. X25519 ignores the bit.
func highBitShare(curve ecdh.Curve, public []byte) (secret, share []byte) {
	secret, share = exchange(curve, public)
	share[31] |= 0x80
	return secret, share
}

// unreducedShare is the base point 9, written as 9 + p. The result of the
// exchange is then the recipient's own public key.
func unreducedShare(_ ecdh.Curve, public []byte) (secret, share []byte) {
	share = bytes.Repeat([]byte{0xff}, 32)
	share[0], share[31] = 0xed+9, 0x7f
	return public, share
}

// hybridPointShare writes the point with the prefix 06 or 07 of old standards.
func hybridPointShare(curve ecdh.Curve, public []byte) (secret, share []byte) {
	secret, share = exchange(curve, public)
	share[0] = 6 | share[96]&1
	return secret, share
}

func schedule(h func() hash.Hash, suiteID, secret, info []byte) (key, nonce []byte) {
	extract := func(salt []byte, label string, x []byte) []byte {
		return must(hkdf.Extract(h, join([]byte("HPKE-v1"), suiteID, []byte(label), x), salt))
	}
	expand := func(k []byte, label string, x []byte, n int) []byte {
		return must(hkdf.Expand(h, k, string(join(u16(n), []byte("HPKE-v1"), suiteID, []byte(label), x)), n))
	}
	ctx := join([]byte{0}, extract(nil, "psk_id_hash", nil), extract(nil, "info_hash", info))
	s := extract(secret, "secret", nil)
	return expand(s, "key", ctx, 32), expand(s, "base_nonce", ctx, 12)
}

// signature is how to sign a body. The zero value of every field means the
// right value, so a case names only what it gets wrong.
type signature struct {
	fileContext  *string // C
	mldsaContext *string // the context string that ML-DSA gets
	ecdsaHash    func([]byte) []byte
}

var labels = map[uint16]string{1: "COMPSIG-MLDSA65-Ed25519-SHA512", 2: "COMPSIG-MLDSA87-ECDSA-P384-SHA512"}

// message returns the bytes that ML-DSA signs and its context string.
func (g signature) message(s suites.Suite, body []byte) (message []byte, context string) {
	c := v + " file"
	if g.fileContext != nil {
		c = *g.fileContext
	}
	digest := sha512.Sum512(body)
	if s.Number() == 3 {
		message, context = join([]byte(v+" pure-1024"), digest[:]), c
	} else {
		context = labels[s.Number()]
		message = join([]byte("CompositeAlgorithmSignatures2025"+context), []byte{byte(len(c))}, []byte(c), digest[:])
	}
	if g.mldsaContext != nil {
		context = *g.mldsaContext
	}
	return message, context
}

func (g signature) sign(k *keys.Secret, body []byte) []byte {
	s, seed := k.Public.Suite, k.Seed()
	message, context := g.message(s, body)
	params := mldsa.MLDSA87()
	if s.Number() == 1 {
		params = mldsa.MLDSA65()
	}
	first := must(must(mldsa.NewPrivateKey(params, seed[:32])).Sign(nil, message, &mldsa.Options{Context: context}))
	switch s.Number() {
	case 1:
		return join(first, ed25519.Sign(ed25519.NewKeyFromSeed(seed[32:]), message))
	case 2:
		return join(first, g.signP384(seed[32:], message))
	}
	return first
}

func order() *big.Int { return new(big.Int).Set(elliptic.P384().Params().N) }

func (g signature) signP384(seed, message []byte) []byte {
	sum := sha512.Sum384(message)
	digest := sum[:]
	if g.ecdsaHash != nil {
		digest = g.ecdsaHash(message)
	}
	r, s, err := ecdsa.Sign(rand.Reader, must(ecdsa.ParseRawPrivateKey(elliptic.P384(), seed)), digest)
	must(r, err)
	// n - s is the other valid form. Either may come out of the library.
	if other := new(big.Int).Sub(order(), s); other.Cmp(s) < 0 {
		s = other
	}
	return join(number(r), number(s))
}

func number(n *big.Int) []byte { return n.FillBytes(make([]byte, 48)) }
