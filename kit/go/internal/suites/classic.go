// SPDX-License-Identifier: Apache-2.0 OR MIT

package suites

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha512"
	"math/big"
)

type ed25519Half struct{}

func (ed25519Half) publicKey(seed []byte) ([]byte, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errInvalid
	}
	return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey), nil
}

// checkPublicKey looks at the length only. The specification lists no other
// check for Ed25519, and a key that is no point fails at every signature.
func (ed25519Half) checkPublicKey(public []byte) error {
	if len(public) != ed25519.PublicKeySize {
		return errInvalid
	}
	return nil
}

func (ed25519Half) sign(seed, message []byte) ([]byte, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, errInvalid
	}
	return ed25519.Sign(ed25519.NewKeyFromSeed(seed), message), nil
}

func (ed25519Half) verify(public, message, signature []byte) error {
	if len(public) != ed25519.PublicKeySize || !ed25519.Verify(public, message, signature) {
		return errInvalid
	}
	return nil
}

// scalarSize is the length of a P-384 number.
const scalarSize = 48

// halfOrder is (n - 1) / 2 for the P-384 group order n, which is odd.
var halfOrder = new(big.Int).Rsh(elliptic.P384().Params().N, 1)

type p384Half struct{}

func (p384Half) publicKey(seed []byte) ([]byte, error) {
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), seed)
	if err != nil {
		return nil, err
	}
	return k.PublicKey.Bytes()
}

func (p384Half) checkPublicKey(public []byte) error {
	_, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), public)
	return err
}

func (p384Half) sign(seed, message []byte) ([]byte, error) {
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), seed)
	if err != nil {
		return nil, err
	}
	digest := sha512.Sum384(message)
	for {
		r, s, err := ecdsa.Sign(rand.Reader, k, digest[:])
		if err != nil {
			return nil, err
		}
		// About half of all signatures have a large s. The reader refuses
		// those, so draw again.
		if s.Cmp(halfOrder) > 0 {
			continue
		}
		out := make([]byte, 2*scalarSize)
		r.FillBytes(out[:scalarSize])
		s.FillBytes(out[scalarSize:])
		return out, nil
	}
}

func (p384Half) verify(public, message, signature []byte) error {
	k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), public)
	if err != nil || len(signature) != 2*scalarSize {
		return errInvalid
	}
	r := new(big.Int).SetBytes(signature[:scalarSize])
	s := new(big.Int).SetBytes(signature[scalarSize:])
	if r.Sign() == 0 || r.Cmp(elliptic.P384().Params().N) >= 0 {
		return errInvalid
	}
	if s.Sign() == 0 || s.Cmp(halfOrder) > 0 {
		return errInvalid
	}
	digest := sha512.Sum384(message)
	if !ecdsa.Verify(k, digest[:], r, s) {
		return errInvalid
	}
	return nil
}
