// SPDX-License-Identifier: Apache-2.0 OR MIT

// Package keys holds typed keys, their text form and their identifiers.
package keys

import (
	"encoding/binary"

	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/rules"
	"github.com/husnain-ce/post-quantum-toolkit/kit/go/internal/suites"
)

const (
	publicEncryption   = "public-encryption"
	secretDecryption   = "secret-decryption"
	publicVerification = "public-verification"
	secretSigning      = "secret-signing"
)

func publicWord(use suites.Use) string {
	if use == suites.Signing {
		return publicVerification
	}
	return publicEncryption
}

func secretWord(use suites.Use) string {
	if use == suites.Signing {
		return secretSigning
	}
	return secretDecryption
}

// Public is a checked public key.
type Public struct {
	Suite suites.Suite
	Use   suites.Use
	ID    [32]byte
	Bytes []byte
}

// Secret is a secret key. The seed sits behind a function, because the fmt
// package and test helpers print the unexported fields of a struct but cannot
// look inside a function.
type Secret struct {
	Public *Public
	seed   func() []byte
}

// Seed gives the secret itself. The caller must not change or keep it.
func (s *Secret) Seed() []byte { return s.seed() }

func Generate(suite suites.Suite, use suites.Use) (*Secret, error) {
	seed, public, err := suites.GenerateKey(suite, use)
	if err != nil {
		return nil, rules.Errorf(rules.Failed, "This system could not make a key for the suite.")
	}
	return newSecret(suite, use, seed, public), nil
}

func newSecret(suite suites.Suite, use suites.Use, seed, public []byte) *Secret {
	return &Secret{
		Public: &Public{Suite: suite, Use: use, ID: identifier(suite, use, public), Bytes: public},
		seed:   func() []byte { return seed },
	}
}

func identifier(suite suites.Suite, use suites.Use, public []byte) [32]byte {
	word := " recipient"
	if use == suites.Signing {
		word = " signer"
	}
	prefix := binary.BigEndian.AppendUint16([]byte(rules.Version+word), suite.Number())
	return suites.Fingerprint(prefix, public)
}
