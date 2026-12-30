// SPDX-License-Identifier: Apache-2.0 OR MIT

package suites

import (
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha512"
)

// identity holds what the rest of the program may know about a suite.
type identity struct {
	number uint16
	name   string
	sizes  Sizes
}

func (i identity) Number() uint16 { return i.number }
func (i identity) Name() string   { return i.name }
func (i identity) Sizes() Sizes   { return i.sizes }

// signing is the signature half of a suite: a composite, or ML-DSA alone.
type signing interface {
	Sign(seed, body []byte) ([]byte, error)
	Verify(verificationKey, body, signature []byte) error
	publicKey(seed []byte) ([]byte, error)
	checkPublicKey(public []byte) error
}

// base puts the shared parts together. A suite embeds it and adds the checks
// that only it needs.
type base struct {
	identity
	wrapping
	signing
	schedule
}

func (b base) PublicKey(use Use, seed []byte) ([]byte, error) {
	if use == Signing {
		return b.signing.publicKey(seed)
	}
	return b.wrapping.publicKey(seed)
}

func (b base) CheckPublicKey(use Use, public []byte) error {
	if use == Signing {
		return b.signing.checkPublicKey(public)
	}
	return b.wrapping.checkPublicKey(public)
}

type hybridX25519 struct{ base }

func newHybridX25519() *hybridX25519 {
	return &hybridX25519{base{
		identity{1, "hybrid-x25519", Sizes{
			DecryptionSeed: 32, EncryptionKey: 1216, Encapsulation: 1120,
			SigningSeed: 32 + 32, VerificationKey: 1952 + 32, Signature: 3309 + 64,
			Tag: 32,
		}},
		wrapping{hpke.MLKEM768X25519(), hpke.HKDFSHA256(), 1120},
		composite{mldsa.MLDSA65(), "COMPSIG-MLDSA65-Ed25519-SHA512", ed25519Half{}},
		schedule{sha256.New},
	}}
}

func (s *hybridX25519) CheckPublicKey(use Use, public []byte) error {
	if err := s.base.CheckPublicKey(use, public); err != nil {
		return err
	}
	if use == Signing {
		return nil
	}
	return checkX25519(public[mlkem.EncapsulationKeySize768:])
}

// Unwrap looks at the X25519 part of enc first. It is a public key too, and the
// library would accept a second spelling of it.
func (s *hybridX25519) Unwrap(seed, info, enc, wrapped []byte) ([]byte, error) {
	if len(enc) != s.wrapping.enc {
		return nil, errInvalid
	}
	if err := checkX25519(enc[mlkem.CiphertextSize768:]); err != nil {
		return nil, err
	}
	return s.wrapping.Unwrap(seed, info, enc, wrapped)
}

type hybridP384 struct{ base }

func newHybridP384() *hybridP384 {
	return &hybridP384{base{
		identity{2, "hybrid-p384", Sizes{
			DecryptionSeed: 32, EncryptionKey: 1665, Encapsulation: 1665,
			SigningSeed: 32 + 48, VerificationKey: 2592 + 97, Signature: 4627 + 96,
			Tag: 48,
		}},
		wrapping{hpke.MLKEM1024P384(), hpke.HKDFSHA384(), 1665},
		composite{mldsa.MLDSA87(), "COMPSIG-MLDSA87-ECDSA-P384-SHA512", p384Half{}},
		schedule{sha512.New384},
	}}
}

func (s *hybridP384) PublicKey(use Use, seed []byte) ([]byte, error) {
	if use == Encryption {
		if err := checkP384Seed(seed); err != nil {
			return nil, err
		}
	}
	return s.base.PublicKey(use, seed)
}

type pure1024 struct{ base }

func newPure1024() *pure1024 {
	return &pure1024{base{
		identity{3, "pure-1024", Sizes{
			DecryptionSeed: 64, EncryptionKey: 1568, Encapsulation: 1568,
			SigningSeed: 32, VerificationKey: 2592, Signature: 4627,
			Tag: 48,
		}},
		wrapping{hpke.MLKEM1024(), hpke.HKDFSHA384(), 1568},
		alone{mldsa.MLDSA87()},
		schedule{sha512.New384},
	}}
}
