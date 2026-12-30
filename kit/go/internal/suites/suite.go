// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package suites is the only code that calls cryptography. It offers the three
// suites of the specification behind one interface and knows nothing about
// files, policies or the text form of keys.
package suites

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
)

// Use says what a key is for.
type Use int

const (
	Encryption Use = iota
	Signing
)

const (
	FileKeySize = 32
	WrappedSize = FileKeySize + 16
)

// Sizes gives the length in bytes of every part that depends on the suite.
type Sizes struct {
	DecryptionSeed  int
	EncryptionKey   int
	Encapsulation   int
	SigningSeed     int
	VerificationKey int
	Signature       int
	Tag             int
}

// Suite is one fixed set of algorithms. The errors of its methods are for the
// caller's decision only. They must not reach the user, because they could say
// which step of a check failed.
type Suite interface {
	Number() uint16
	Name() string
	Sizes() Sizes

	// PublicKey returns the public half for a seed, or an error if the seed
	// is not valid.
	PublicKey(use Use, seed []byte) ([]byte, error)
	// CheckPublicKey applies the checks of section 3.2.
	CheckPublicKey(use Use, public []byte) error

	// Wrap encrypts a file key for one recipient.
	Wrap(encryptionKey, info, fileKey []byte) (enc, wrapped []byte, err error)
	// Unwrap is the reverse of Wrap.
	Unwrap(seed, info, enc, wrapped []byte) ([]byte, error)

	// Sign signs the body of a file.
	Sign(seed, body []byte) ([]byte, error)
	// Verify returns nil only if every part of the signature is valid.
	Verify(verificationKey, body, signature []byte) error

	// Derive returns the header tag and the cipher for the records.
	Derive(fileKey, header []byte) (tag []byte, records *Records, err error)
}

var errInvalid = errors.New("invalid")

// all is in the order of the suite numbers. The entries are pointers, so that
// two suites can be compared with ==.
var all = []Suite{newHybridX25519(), newHybridP384(), newPure1024()}

// All returns the suites in the order of their numbers.
func All() []Suite { return append([]Suite(nil), all...) }

// ByNumber finds a suite by the number a file carries.
func ByNumber(number uint16) (Suite, bool) {
	for _, s := range all {
		if s.Number() == number {
			return s, true
		}
	}
	return nil, false
}

// ByName finds a suite by its name in keys and policies.
func ByName(name string) (Suite, bool) {
	for _, s := range all {
		if s.Name() == name {
			return s, true
		}
	}
	return nil, false
}

// GenerateKey draws each signing component separately. Keep the public
// half from the seed check so the caller does not have to derive it again.
func GenerateKey(s Suite, use Use) (seed, public []byte, err error) {
	// A seed is refused with a chance near 2^-190. Several refusals in a row
	// mean that the runtime cannot make this kind of key at all.
	sizes := s.Sizes()
	for range 4 {
		if use == Signing {
			seed = Random(mldsa.PrivateKeySize)
			if extra := sizes.SigningSeed - mldsa.PrivateKeySize; extra > 0 {
				seed = append(seed, Random(extra)...)
			}
		} else {
			seed = Random(sizes.DecryptionSeed)
		}
		if public, err = s.PublicKey(use, seed); err == nil {
			return seed, public, nil
		}
	}
	return nil, nil, err
}

// Random returns n bytes from the system's random generator.
func Random(n int) []byte {
	b := make([]byte, n)
	rand.Read(b) // never fails: the runtime stops the program instead
	return b
}

// Fingerprint is SHA-256 over the parts, one after the other. Identifiers and
// the check bytes of a key use it.
func Fingerprint(parts ...[]byte) [32]byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return [32]byte(h.Sum(nil))
}
